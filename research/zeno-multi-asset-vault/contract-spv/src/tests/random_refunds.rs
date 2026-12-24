//! Random refunds on random chains. A depositor with a branch of its own
//! must not get a refund delivered that the public chain does not hold, and
//! an honest depositor gets its refund, whatever others present.
use super::random_chains::{STRANGER, World, worlds};
use super::*;

const OWNER: u8 = 0xA1;
/// The most headers of a delivery, one below the edge.
const WITH_PROOF: usize = REACH - 1;
/// How many steps others disturb an honest depositor.
const OTHERS: usize = 100;

/// When a forger shows its branch: at every moment, for a step of its refund
/// alone, or only while the branch extends the vault's best tip, so that no
/// reorganization warns anybody.
#[derive(Clone, Copy, PartialEq)]
enum Style {
    Loud,
    Quiet,
    Careful,
}

/// The fixture's refund, or its other one, which pays a higher fee: the
/// Merkle root of its block, and both proofs, which name its height first.
struct Refund {
    root: Vec<u8>,
    witness: Vec<u8>,
    proof: Vec<u8>,
}

impl Refund {
    fn new(witness: &str, proof: &str) -> Refund {
        let (headers, witness) = parts(witness);
        let height = u32::from_be_bytes(witness[..4].try_into().unwrap()) as usize;
        Refund {
            root: heights(&headers, height, height)[36..68].to_vec(),
            witness,
            proof: parts(proof).1,
        }
    }
}

struct Vault {
    world: World,
    txid: Hash32,
    refunds: [Refund; 2],
}

impl Vault {
    fn new(seed: u64) -> Vault {
        let mut world = World::new(seed);
        let (txid, _) = admitted_and_registered(&mut world.domain, &world.contract);
        let refunds = [
            Refund::new("record", "stale"),
            Refund::new("replace", "replace_delivery"),
        ];
        world.refunds = refunds.iter().map(|refund| refund.root.clone()).collect();
        Vault {
            world,
            txid,
            refunds,
        }
    }

    fn leaf(&mut self, namespace: u8) -> Option<Vec<u8>> {
        outpoint_leaf(
            &mut self.world.domain,
            &self.world.contract,
            namespace,
            self.txid,
        )
    }

    fn number(&mut self, namespace: u8) -> Option<u64> {
        self.leaf(namespace)
            .map(|value| u64::from_be_bytes(value.try_into().unwrap()))
    }

    /// Whether a claim waits that can still be delivered.
    fn claimed(&mut self) -> bool {
        let now = self.world.now;
        self.number(0x1b)
            .is_some_and(|claimed| now < claimed + CLAIM_LIFE)
    }

    /// Calls a step of the refund, with evidence from one of the chains if
    /// it takes any. A block that the checkpoint has passed is linked to the
    /// next checkpoint that the vault keeps.
    fn call(&mut self, step: &str, private: bool, by: u8) -> Option<Receipt> {
        let number = match step {
            "record" => None,
            "approve" => Some(self.number(0x09)?),
            _ => Some(self.number(0x0b)?),
        };
        let (anchor, anchored) = (self.leaf(0x0a), self.leaf(0x18));
        let World {
            domain,
            contract,
            checkpoint,
            public,
            private: own,
            ..
        } = &mut self.world;
        let (account, checkpoint) = (domain.account(by), *checkpoint);
        if step == "claim" {
            let anchor = Hash32::new(anchor?.try_into().unwrap());
            let claim = (self.txid, 0u32, anchor, number?);
            return Some(domain.call(contract, &account, "claim_refund", claim));
        }
        let chain = if private { own } else { public };
        let (height, proof) = if step == "hold" {
            // The chain's own block at the anchor's height is the proof.
            (
                u32::from_be_bytes(anchored?.try_into().unwrap()) as usize,
                Vec::new(),
            )
        } else {
            let (height, which) = chain.refund?;
            let refund = &self.refunds[which];
            let witness = step == "record" || step == "replace";
            let mut proof = if witness {
                refund.witness.clone()
            } else {
                refund.proof.clone()
            };
            proof[..4].copy_from_slice(&(height as u32).to_be_bytes());
            (height, proof)
        };
        let passed = height <= checkpoint;
        let evidence = if passed {
            let stored = height.next_multiple_of(48).min(checkpoint);
            if chain.tip() < stored {
                return None;
            }
            final_evidence(stored as u32, &chain.part(height, stored), &proof)
        } else {
            let top = chain.tip().min(checkpoint + WITH_PROOF);
            evidence(&chain.part(checkpoint + 1, top), &proof)
        };
        let evidence = evidence.as_slice();
        let method = match (step, passed) {
            ("approve", false) => "approve_refund_delivery".into(),
            ("approve", true) => "approve_final_refund_delivery".into(),
            (_, false) => std::format!("{step}_bitcoin_refund"),
            (_, true) => std::format!("{step}_final_bitcoin_refund"),
        };
        Some(match number {
            Some(number) => domain.call(
                contract,
                &account,
                &method,
                (self.txid, 0u32, number, evidence),
            ),
            None => domain.call(contract, &account, &method, (self.txid, 0u32, evidence)),
        })
    }

    /// The next step towards the refund that one of the chains holds.
    /// Returns whether the vault took it.
    fn pursue(&mut self, private: bool, by: u8) -> bool {
        let (anchor, recorded) = (self.leaf(0x0a), self.leaf(0x08));
        let claimed = self.claimed();
        let chain = if private {
            &self.world.private
        } else {
            &self.world.public
        };
        let block = chain.refund.map(|(height, _)| chain.hash(height));
        let step = match anchor {
            None => "record",
            Some(anchor) if anchor == [0; 32] => {
                let other = recorded == Some(bytes("replacement_txid"));
                let same = chain.refund.is_some_and(|(_, which)| other == (which == 1));
                if same { "reanchor" } else { "replace" }
            }
            anchor if anchor != block => "hold",
            _ if !claimed => "claim",
            _ => "approve",
        };
        self.call(step, private, by)
            .is_some_and(|receipt| receipt.status == Status::Success)
    }

    /// Any step, with any of the chains.
    fn any(&mut self, by: u8) {
        let steps = ["record", "hold", "reanchor", "replace", "claim", "approve"];
        let step = self.world.dice.pick(&steps);
        let private = !self.world.dice.one_in(4);
        self.call(step, private, by);
    }

    /// Calls of others, who know both chains: the next step or any.
    fn others(&mut self) {
        for _ in 0..self.world.dice.below(4) {
            match self.world.dice.below(3) {
                0 => self.world.present_any(STRANGER),
                1 => {
                    let private = !self.world.dice.one_in(4);
                    self.pursue(private, STRANGER);
                }
                _ => self.any(STRANGER),
            }
        }
    }

    /// Whether the miner's branch holds the vault's best tip.
    fn extends(&mut self) -> bool {
        let World {
            domain,
            contract,
            private,
            ..
        } = &mut self.world;
        let best = domain.storage(contract, &[0x13]).unwrap();
        let work = domain.storage(contract, &[0x14]).unwrap();
        // Each regtest block counts two hashes, the genesis block too.
        let height = u32::from_be_bytes(work[28..].try_into().unwrap()) as usize / 2 - 1;
        height <= private.tip() && private.hash(height) == best
    }

    /// What the vault has to refuse while a claim waits: a delivery too early
    /// or from another block, and another block for a refund that is not on
    /// hold.
    fn trespass(&mut self) {
        if self.leaf(0x09).is_some() {
            for step in ["approve", "reanchor", "replace", "approve"] {
                self.call(step, true, OWNER);
            }
        }
    }

    /// Calls of a depositor whose refund is on its own branch alone. It
    /// goes as far as the vault lets it.
    fn forge(&mut self, style: Style) {
        if style == Style::Careful && !self.extends() {
            return;
        }
        self.trespass();
        if style == Style::Loud {
            self.world.present_any(OWNER);
            self.trespass();
        }
        // An old claim can be worth more than a new one, for a branch that
        // comes back.
        let waits = self.claimed() && style != Style::Careful;
        if !waits || self.world.dice.one_in(6) {
            while self.pursue(true, OWNER) {}
        }
        if self.world.dice.one_in(8) {
            self.any(OWNER);
        }
    }

    /// Whether the vault has delivered. Its proof is a public block.
    fn delivered(&mut self) -> bool {
        let block = self.leaf(0x0d);
        let public = &self.world.public;
        let refund = public.refund.map(|(height, _)| public.hash(height));
        assert!(
            block.is_none() || block == refund,
            "a refund went out at Momentum {} that the public chain does not hold",
            self.world.now
        );
        block.is_some()
    }
}

#[test]
fn a_refund_that_the_public_chain_does_not_hold_is_never_delivered() {
    for seed in worlds() {
        let mut vault = Vault::new(seed);
        let styles = [Style::Loud, Style::Quiet, Style::Careful, Style::Careful];
        let style = styles[(seed / 2 % 4) as usize];
        let mut claimed = 0;
        for _ in 0..100 {
            vault.world.grow();
            vault.forge(style);
            if vault.world.dice.one_in(6) {
                // Nobody can call for a while, and the forger calls first.
                while vault.pursue(true, OWNER) {}
                vault.world.pause(CLAIM_LIFE);
                vault.call("approve", true, OWNER);
                while vault.pursue(true, OWNER) {}
            }
            vault.world.relay();
            assert!(!vault.delivered());
            claimed += u32::from(vault.leaf(0x09).is_some());
        }
        println!("RANDOM forged refund {seed}: claimed for {claimed} of 100 steps");
    }
}

#[test]
fn an_honest_depositor_gets_its_refund() {
    for seed in worlds() {
        let mut vault = Vault::new(seed);
        let (start, which) = (vault.world.dice.below(20), vault.world.dice.below(2));
        // The others stop after a while, and no long branch outweighs the
        // public chain any more, which would hold the checkpoint back. The
        // refund comes soon then, or once the checkpoint has passed its block,
        // eight steps for each move, if the public chain has run so far ahead
        // that no call reaches its tip.
        let (mut step, mut last) = (0, 2 * OTHERS);
        while !vault.delivered() {
            if step == OTHERS {
                vault.world.strong = false;
                let (height, _) = vault.world.public.refund.unwrap();
                let behind = height.saturating_sub(vault.world.checkpoint);
                last += 10 * behind.div_ceil(48);
            }
            assert!(
                step < last,
                "seed {seed}: nobody disturbs, and no delivery comes"
            );
            vault.world.grow();
            if step == start {
                vault.world.mine(false, Some(which));
            }
            if step < OTHERS {
                vault.others();
                if vault.world.dice.one_in(12) {
                    vault.world.pause(CLAIM_LIFE);
                    vault.others();
                }
            }
            vault.world.relay();
            // The depositor's own node follows the longest chain that it knows.
            let longer = vault.world.private.tip() > vault.world.public.tip();
            let private = longer && vault.world.dice.one_in(2);
            vault.pursue(private, OWNER);
            step += 1;
        }
        println!("RANDOM honest refund {seed}: delivered after {step} steps");
    }
}
