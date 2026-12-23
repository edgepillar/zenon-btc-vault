//! Random blocks, Momentums and calls. A relayer follows one simple rule, a
//! miner with a branch of its own and strangers call what they like, and the
//! checkpoint has to follow the public chain all the same. A seed always
//! leads to the same calls.
//!
//! The miner's branch can outweigh the public chain for a while. In every
//! other world only one of less than eight blocks can, as with a minority of
//! the work. It shares every block that the public chain's proposals name, so
//! nobody can hold the checkpoint back there. In a third of the worlds public
//! blocks are rare, so that a branch stays above the checkpoint for long. In
//! another many come between two calls, so that a payload ends below the
//! public tip, and the miner's branch ties the public chain where it ends.
//! A branch that forks below a full move and gets there first would take the
//! checkpoint. That is a known limit of the vault, for which a miner needs
//! about as much work as all others for more than a day, so no branch does.
//!
//! Now and then nobody can call the vault for a while, as while Settlement
//! pauses its domain. The miner knows when that begins and calls first when
//! it ends. The public chain gets ahead of its branch meanwhile.
use std::collections::BTreeSet;

use super::*;

pub(super) const RELAYER: u8 = 0xC3;
pub(super) const STRANGER: u8 = 0xD4;
/// The most Momentums between two rounds of the relayer.
const INTERVAL: u64 = 8;
/// How long a private branch may outweigh the public chain or tie it. With a
/// step and a round of the relayer that is less than a proposal's delay.
const LUCK: u64 = CHECKPOINT_DELAY - INTERVAL - 2;
const PAYLOAD: usize = 185;

/// The worlds that each test plays: RANDOM_WORLDS of them, from RANDOM_FIRST on.
pub(super) fn worlds() -> std::ops::Range<u64> {
    let number = |name, usual| std::env::var(name).map_or(usual, |value| value.parse().unwrap());
    let first = number("RANDOM_FIRST", 1);
    first..first + number("RANDOM_WORLDS", 6)
}

pub(super) struct Dice(u64);

impl Dice {
    /// A number below `limit`, from a xorshift generator.
    pub(super) fn below(&mut self, limit: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 16) as usize % limit
    }

    pub(super) fn one_in(&mut self, chances: usize) -> bool {
        self.below(chances) == 0
    }

    pub(super) fn pick<T: Copy>(&mut self, from: &[T]) -> T {
        from[self.below(from.len())]
    }
}

pub(super) struct Chain {
    /// Whole headers from height 1.
    headers: Vec<u8>,
    /// The height of the refund that the chain holds, and its number.
    pub(super) refund: Option<(usize, usize)>,
}

impl Chain {
    pub(super) fn tip(&self) -> usize {
        self.headers.len() / 80
    }

    /// The headers of heights `first..=last`, if there are any.
    pub(super) fn part(&self, first: usize, last: usize) -> Vec<u8> {
        if first > last {
            Vec::new()
        } else {
            heights(&self.headers, first, last)
        }
    }

    pub(super) fn hash(&self, height: usize) -> Vec<u8> {
        use sha2::{Digest, Sha256};
        Sha256::digest(Sha256::digest(self.part(height, height))).to_vec()
    }
}

pub(super) struct World {
    pub(super) domain: TestDomain,
    pub(super) contract: Contract,
    pub(super) dice: Dice,
    pub(super) now: u64,
    pub(super) public: Chain,
    pub(super) private: Chain,
    /// The Merkle roots of the blocks that can hold a refund.
    pub(super) refunds: Vec<Vec<u8>>,
    pub(super) checkpoint: usize,
    /// Whether a long branch can outweigh the public chain too.
    strong: bool,
    /// The most public blocks of a step, usually and now and then.
    pace: usize,
    burst: usize,
    /// The last block that both chains share, and how many steps the miner
    /// keeps a branch on average.
    fork: usize,
    keep: usize,
    /// How many blocks the private branch may be ahead, and since when it is
    /// or ties the public chain.
    reach: usize,
    ahead: Option<u64>,
    /// The fewest blocks that the relayer moves the checkpoint, and the
    /// public tip that it has presented last.
    refresh: usize,
    presented: usize,
    /// How many blocks there are, so that no two are the same.
    blocks: u32,
    /// Since when a finalization could have moved the checkpoint.
    due: Option<u64>,
    /// Every checkpoint so far.
    passed: BTreeSet<usize>,
}

impl World {
    pub(super) fn new(seed: u64) -> World {
        let mut domain = domain();
        domain.set_plasma_limit(12_000_000);
        let contract = deploy(&mut domain);
        // The fixture's chain up to the block before its refund.
        let shared = || Chain {
            headers: heights(&parts("record").0, 1, 8),
            refund: None,
        };
        let mut dice = Dice(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        let refresh = dice.pick(&[1, 48]);
        World {
            domain,
            contract,
            dice,
            now: 0,
            public: shared(),
            private: shared(),
            refunds: Vec::new(),
            checkpoint: 0,
            strong: seed % 2 == 0,
            pace: if seed % 3 == 1 { 1 } else { 3 },
            burst: [250, 1, 60][(seed % 3) as usize],
            fork: 8,
            keep: 6,
            reach: 3,
            ahead: None,
            refresh,
            presented: 0,
            blocks: 0,
            due: None,
            passed: BTreeSet::new(),
        }
    }

    /// Mines a block, with one of the refunds if it is to hold one.
    pub(super) fn mine(&mut self, private: bool, refund: Option<usize>) {
        self.blocks += 1;
        let chain = if private {
            &mut self.private
        } else {
            &mut self.public
        };
        let last = &chain.headers[chain.headers.len() - 12..];
        let time = u32::from_le_bytes(last[..4].try_into().unwrap()) + 600 + u32::from(private);
        chain.headers = match refund {
            Some(number) => mine_root(&chain.headers, time, &self.refunds[number]),
            None => mine_at(&chain.headers, time, self.blocks),
        };
        if let Some(number) = refund {
            chain.refund = Some((chain.tip(), number));
        }
    }

    /// Time passes, and both chains grow.
    pub(super) fn grow(&mut self) {
        self.now += 1 + self.dice.below(INTERVAL as usize) as u64;
        at_momentum(&mut self.domain, self.now);
        let most = if self.dice.one_in(12) {
            self.burst
        } else {
            self.pace
        };
        for _ in 0..self.dice.below(most + 1) {
            self.mine(false, None);
        }
        // The highest public block that a call can show.
        let shown = self.public.tip().min(self.checkpoint + PAYLOAD);
        if self.ahead.is_none() && self.dice.one_in(self.keep) {
            // A new branch, which forks at the tip, above every proposal or
            // below some.
            let deepest = self.dice.pick(&[1, 6, 14]);
            let depth = self.dice.below(deepest);
            self.fork = shown.saturating_sub(depth).max(self.checkpoint).max(8);
            self.private = Chain {
                headers: self.public.part(1, self.fork),
                refund: self
                    .public
                    .refund
                    .filter(|(height, _)| *height <= self.fork),
            };
            self.reach = self.dice.pick(&[2, 9]);
            self.keep = self.dice.pick(&[6, 30]);
        }
        let blocks = if self.dice.one_in(2) {
            7 + self.dice.below(3)
        } else {
            self.dice.below(4)
        };
        for _ in 0..blocks {
            let next = self.private.tip() + 1;
            let long = next >= self.fork + 8;
            let mut highest = if long && !self.strong {
                self.presented
            } else {
                shown + self.reach
            };
            if self.fork < self.checkpoint + 48 {
                highest = highest.min(self.checkpoint + PAYLOAD - 1);
            }
            if next > highest {
                break;
            }
            let holds = self.private.refund.is_some() || self.refunds.is_empty();
            let refund = (!holds && self.dice.one_in(2)).then(|| self.dice.below(2));
            self.mine(true, refund);
        }
        if self.private.tip() < self.public.tip() || self.private.tip() == self.fork {
            self.ahead = None;
        } else if self.now >= *self.ahead.get_or_insert(self.now) + LUCK {
            while self.public.tip() <= self.private.tip() {
                self.mine(false, None);
            }
            self.ahead = None;
        }
    }

    /// Nobody can call the vault for more than `least` Momentums.
    pub(super) fn pause(&mut self, least: u64) {
        self.now += least + self.dice.below(400) as u64;
        at_momentum(&mut self.domain, self.now);
        for _ in 0..self.dice.below(20) {
            self.mine(false, None);
        }
        while self.public.tip() <= self.private.tip() {
            self.mine(false, None);
        }
        (self.ahead, self.due) = (None, None);
    }

    /// Calls `method` with a chain's headers above the checkpoint, without
    /// the last `cut` blocks.
    pub(super) fn present(&mut self, method: &str, private: bool, cut: usize, by: u8) {
        let chain = if private { &self.private } else { &self.public };
        let top = (chain.tip() - cut).min(self.checkpoint + PAYLOAD);
        let evidence = evidence(&chain.part(self.checkpoint + 1, top), &[]);
        let account = self.domain.account(by);
        let receipt = self
            .domain
            .call(&self.contract, &account, method, (evidence.as_slice(),));
        assert!(
            receipt.status != Status::ValidationFailed,
            "{method}: {receipt:?}"
        );
        // A finalization that comes too late moves nothing.
        let height = checkpoint_height(&mut self.domain, &self.contract).unwrap_or(0) as usize;
        if height != self.checkpoint {
            self.checkpoint = height;
            self.passed.insert(height);
            self.due = None;
        }
    }

    /// Any of the calls that carry headers only, with any part of a chain. A
    /// finalization has to come just when a delay ends, so it is tried more.
    pub(super) fn present_any(&mut self, by: u8) {
        let calls = ["present_chain", "advance_checkpoint"];
        let method = if self.dice.one_in(2) {
            "finalize_checkpoint"
        } else {
            self.dice.pick(&calls)
        };
        let private = !self.dice.one_in(3);
        let cut = if self.dice.one_in(3) {
            self.dice.below(8)
        } else {
            0
        };
        self.present(method, private, cut, by);
    }

    /// The relayer presents the public chain and finalizes what is due.
    pub(super) fn relay(&mut self) {
        let far = self.public.tip() >= self.checkpoint + 7 + self.refresh;
        let method = if far {
            "advance_checkpoint"
        } else {
            "present_chain"
        };
        self.present(method, false, 0, RELAYER);
        self.presented = self.public.tip().min(self.checkpoint + PAYLOAD);
        self.present("finalize_checkpoint", false, 0, RELAYER);
        self.check();
    }

    fn check(&mut self) {
        let contract = &self.contract;
        let mut stored = |height: usize| {
            let [a, b, c, d] = (height as u32).to_be_bytes();
            self.domain.storage(contract, &[0x1a, a, b, c, d])
        };
        // The checkpoint and every other hash that the vault keeps are the
        // public chain's.
        for height in (48..self.checkpoint).step_by(48).chain([self.checkpoint]) {
            let public = (height > 0).then(|| self.public.hash(height));
            assert_eq!(
                stored(height),
                public,
                "block {height} left the public chain"
            );
        }
        for &height in &self.passed {
            if height != self.checkpoint && height % 48 != 0 {
                assert_eq!(
                    stored(height),
                    None,
                    "block {height} is no checkpoint any more"
                );
            }
        }
        // Each proposal has its leaves, and no other block has any.
        let bits = proposed(&mut self.domain, contract);
        assert!(
            bits.count_ones() <= 8,
            "{} proposals wait",
            bits.count_ones()
        );
        for height in self.checkpoint.saturating_sub(47)..=self.checkpoint + 48 {
            let leaves = proposal_leaves(&mut self.domain, contract, height as u32);
            let waits = height > self.checkpoint && bits >> (height - self.checkpoint - 1) & 1 == 1;
            assert_eq!(
                leaves,
                (waits, waits),
                "the leaves of a proposal at {height}"
            );
        }
        if !self.strong && self.public.tip() >= self.checkpoint + 7 + self.refresh {
            let since = *self.due.get_or_insert(self.now);
            assert!(
                self.now <= since + CHECKPOINT_DELAY + 4 * INTERVAL + LUCK,
                "the checkpoint {} waits since {since}, the public tip is {}",
                self.checkpoint,
                self.public.tip()
            );
        }
    }
}

#[test]
fn whatever_others_present_the_checkpoint_follows_the_public_chain() {
    for seed in worlds() {
        let mut world = World::new(seed);
        for step in 0..100 {
            world.grow();
            if step < 80 {
                for _ in 0..world.dice.below(4) {
                    world.present_any(STRANGER);
                }
                if world.dice.one_in(6) {
                    world.present("advance_checkpoint", true, 0, STRANGER);
                    world.pause(PROPOSAL_LIFE);
                    world.present("finalize_checkpoint", true, 0, STRANGER);
                    world.present_any(STRANGER);
                }
            } else if step == 80 {
                // The others stop, and no world has an excuse any more.
                (world.strong, world.due) = (false, None);
            }
            world.relay();
        }
        println!(
            "RANDOM chains {seed}: checkpoint {} after {} moves, public tip {}, Momentum {}",
            world.checkpoint,
            world.passed.len(),
            world.public.tip(),
            world.now
        );
    }
}
