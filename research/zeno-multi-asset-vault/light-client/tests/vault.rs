//! What is left of the vault's Bitcoin checks when its domain has a light
//! client: one call admits a deposit and one delivers a refund. The checkpoint,
//! the proposals and the claims, holds and anchors of a refund that
//! `../../contract-spv` needs go away, since the client itself waits out the
//! time in which somebody could show a heavier chain.
//!
//! The blocks and transactions are those of the verifier's own tests.

mod common;
#[path = "../../vault-spv/tests/common/mod.rs"]
mod regtest;

use bitcoin::Transaction;
use btc_light_client::{Depth, LightClient, Momentum, Refusal, Rules};
use common::Kept;
use regtest::{compact, encode_witness_proof, tx_proof, Chain, COMMITMENT, CSV_DELAY, VAULT_SATS};
use vault_spv::{
    check_csv_refund, check_funding, split_final_evidence, ChainPoint, Error, FundingTerms,
    Network, RefundTerms, TxProof, WitnessProof, ANCESTOR_TIMES,
};

/// How deep a block must be, and for how many Momentums. The root waits longer
/// than either, so a final block is always enough.
const FUNDING: (u32, u64) = (2, 30);
const REFUND: (u32, u64) = (7, 60);
const RULES: Rules = Rules {
    network: Network::Regtest,
    depth: 20,
    delay: 60,
    patience: 10,
    steps: 8,
    kept: 16,
};

type Bitcoin = LightClient<Kept>;

#[derive(Debug, PartialEq)]
enum Refused {
    Proof(Error),
    /// The block is not deep enough, or not for long enough.
    TooEarly,
    /// The vault is not in the state that the call needs.
    State,
}

impl From<Error> for Refused {
    fn from(error: Error) -> Self {
        Self::Proof(error)
    }
}

struct Vault {
    terms: FundingTerms,
    refund_key: [u8; 32],
    funded: Option<[u8; 32]>,
    delivered: bool,
}

fn settled(bitcoin: &Bitcoin, height: u32, (depth, delay): (u32, u64)) -> Result<(), Refused> {
    match bitcoin.deep_for(height, depth) {
        Some(Depth::Final) => Ok(()),
        Some(Depth::For(time)) if time >= delay => Ok(()),
        _ => Err(Refused::TooEarly),
    }
}

impl Vault {
    fn admit(&mut self, bitcoin: &Bitcoin, evidence: &[u8]) -> Result<(), Refused> {
        if self.funded.is_some() {
            return Err(Refused::State);
        }
        let (top, headers, proof) = split_final_evidence(evidence)?;
        let funding = bitcoin.transaction(top, headers, &TxProof::decode(proof)?)?;
        check_funding(&funding.tx, &self.terms)?;
        settled(bitcoin, funding.height, FUNDING)?;
        self.funded = Some(funding.txid);
        Ok(())
    }

    fn deliver(&mut self, bitcoin: &Bitcoin, evidence: &[u8]) -> Result<(), Refused> {
        let funding_txid = self.funded.ok_or(Refused::State)?;
        if self.delivered {
            return Err(Refused::State);
        }
        let (top, headers, proof) = split_final_evidence(evidence)?;
        let refund = bitcoin.witness(top, headers, &WitnessProof::decode(proof)?)?;
        let terms = RefundTerms {
            funding_txid,
            funding_vout: self.terms.vout,
            funded_value: self.terms.value,
            refund_key: self.refund_key,
            csv_delay: CSV_DELAY,
        };
        check_csv_refund(&refund.tx, &terms)?;
        settled(bitcoin, refund.height, REFUND)?;
        self.delivered = true;
        Ok(())
    }
}

/// A domain with the client, one vault, and the Momentum of its last input.
struct Domain {
    bitcoin: Bitcoin,
    vault: Vault,
    momentum: u64,
}

impl Domain {
    fn new(keys: &regtest::Vault) -> Self {
        let genesis = ChainPoint::genesis(Network::Regtest);
        let below = [genesis.time; ANCESTOR_TIMES];
        Self {
            bitcoin: LightClient::new(RULES, genesis, below, 0, Kept::default()),
            vault: Vault {
                terms: FundingTerms {
                    vout: 0,
                    value: VAULT_SATS,
                    output_key: keys.output_key(),
                    commitment: Some(COMMITMENT),
                },
                refund_key: keys.refund_key(),
                funded: None,
                delivered: false,
            },
            momentum: 0,
        }
    }

    fn now(&self) -> Momentum {
        Momentum {
            height: self.momentum,
            time: u64::MAX / 2,
        }
    }

    /// Lets Momentums pass, with an input in each.
    fn pass(&mut self, momentums: u64) {
        for _ in 0..momentums {
            self.momentum += 1;
            self.bitcoin.tick(self.now());
        }
    }

    /// Relays the blocks of a chain above `height`.
    fn relay(&mut self, chain: &Chain, height: u32) -> Result<(), Refusal> {
        let headers = chain.headers_after(height);
        let parent = headers[4..36].try_into().unwrap();
        self.bitcoin
            .relay(height, &parent, &compact(&headers), self.now())
    }

    fn admit(&mut self, chain: &Chain, funding: &Transaction) -> Result<(), Refused> {
        let txid = funding.compute_txid();
        let evidence = self.evidence(chain, chain.locate(txid).0, tx_proof(chain, txid));
        self.vault.admit(&self.bitcoin, &evidence)
    }

    fn deliver(&mut self, chain: &Chain, refund: &Transaction) -> Result<(), Refused> {
        let txid = refund.compute_txid();
        let proof = encode_witness_proof(chain, txid);
        let evidence = self.evidence(chain, chain.locate(txid).0, proof);
        self.vault.deliver(&self.bitcoin, &evidence)
    }

    /// A proof from a block, with the headers from there up to the next one whose
    /// hash the client has. If it has none, the call refuses a single header.
    fn evidence(&self, chain: &Chain, height: u32, proof: Vec<u8>) -> Vec<u8> {
        let mut next = height..=self.bitcoin.tip().height;
        let top = next.find(|height| self.bitcoin.hash_at(*height).is_some());
        let top = top.unwrap_or(height);
        let count = (top - height + 1) as u16;
        let headers = &chain.headers_after(height - 1)[..80 * usize::from(count)];
        let place = [&top.to_be_bytes()[..], &count.to_be_bytes()].concat();
        [place, headers.to_vec(), proof].concat()
    }
}

/// A vault funded at height 3 and admitted, and the chain up to height 9.
fn funded() -> (Domain, Chain, Transaction, regtest::Vault) {
    let keys = regtest::Vault::new();
    let funding = keys.funding(COMMITMENT);
    let mut domain = Domain::new(&keys);
    let mut chain = Chain::new();
    chain.mine_empty(2, 0);
    chain.mine(vec![regtest::filler(1), funding.clone()], 0);
    domain.relay(&chain, 0).unwrap();
    domain.pass(40);
    assert_eq!(domain.admit(&chain, &funding), Err(Refused::TooEarly));
    chain.mine_empty(1, 0);
    domain.relay(&chain, 3).unwrap();
    domain.pass(29);
    assert_eq!(domain.admit(&chain, &funding), Err(Refused::TooEarly));
    domain.pass(1);
    assert_eq!(domain.admit(&chain, &funding), Ok(()));
    assert_eq!(domain.admit(&chain, &funding), Err(Refused::State));
    chain.mine_empty(5, 0);
    domain.relay(&chain, 4).unwrap();
    (domain, chain, funding, keys)
}

#[test]
fn one_call_delivers_a_refund() {
    let (mut domain, mut chain, funding, keys) = funded();
    let refund = keys.refund(&funding);
    chain.mine(vec![refund.clone(), regtest::filler(2)], 0);
    chain.mine_empty(6, 0);
    let missing = Err(Refused::Proof(Error::BlockNotInChain));
    assert_eq!(domain.deliver(&chain, &refund), missing);
    domain.relay(&chain, 9).unwrap();
    domain.pass(59);
    assert_eq!(domain.deliver(&chain, &refund), Err(Refused::TooEarly));
    domain.pass(1);
    // The funding itself refunds nothing.
    let other = domain.deliver(&chain, &funding);
    assert_eq!(other, Err(Refused::Proof(Error::NotCsvRefund)));
    assert_eq!(domain.deliver(&chain, &refund), Ok(()));
    assert_eq!(domain.deliver(&chain, &refund), Err(Refused::State));
}

#[test]
fn a_private_branch_delivers_nothing_if_somebody_shows_the_public_chain() {
    let (mut domain, chain, funding, keys) = funded();
    let refund = keys.refund(&funding);
    // The miner's branch confirms a refund that the public chain never sees.
    let mut private = chain.clone();
    private.mine(vec![refund.clone(), regtest::filler(2)], 1);
    private.mine_empty(6, 1);
    domain.relay(&private, 9).unwrap();
    domain.pass(59);
    let mut public = chain;
    public.mine_empty(8, 0);
    domain.relay(&public, 9).unwrap();
    domain.pass(1);
    let missing = Err(Refused::Proof(Error::BlockNotInChain));
    assert_eq!(domain.deliver(&private, &refund), missing);
    // The miner overtakes once more, and waits for the whole time again.
    private.mine_empty(2, 1);
    domain.relay(&private, 16).unwrap();
    domain.pass(59);
    assert_eq!(domain.deliver(&private, &refund), Err(Refused::TooEarly));
}

#[test]
fn a_refund_that_moves_to_another_block_needs_only_another_proof() {
    let (mut domain, chain, funding, keys) = funded();
    let refund = keys.refund(&funding);
    let mut old = chain.clone();
    old.mine(vec![refund.clone(), regtest::filler(2)], 0);
    old.mine_empty(6, 0);
    domain.relay(&old, 9).unwrap();
    domain.pass(30);
    // A heavier branch confirms the depositor's refund with a higher fee, so
    // even its txid is another.
    let bumped = keys.refund_with_fee(&funding, 2 * regtest::REFUND_FEE);
    let mut new = chain;
    new.mine_empty(1, 1);
    new.mine(vec![bumped.clone(), regtest::filler(3)], 1);
    new.mine_empty(6, 1);
    domain.relay(&new, 9).unwrap();
    domain.pass(60);
    let missing = Err(Refused::Proof(Error::BlockNotInChain));
    assert_eq!(domain.deliver(&old, &refund), missing);
    assert_eq!(domain.deliver(&new, &bumped), Ok(()));
}

#[test]
fn a_refund_that_the_root_has_passed_still_counts() {
    let (mut domain, mut chain, funding, keys) = funded();
    let refund = keys.refund(&funding);
    chain.mine(vec![refund.clone(), regtest::filler(2)], 0);
    for _ in 0..4 {
        chain.mine_empty(30, 0);
        let known = domain.bitcoin.tip().height;
        domain.relay(&chain, known).unwrap();
        domain.pass(70);
    }
    assert!(domain.bitcoin.root().height > 100);
    // The client keeps the hash of block 16 and not that of block 10, so the
    // proof links seven headers.
    let known = |height| domain.bitcoin.hash_at(height).is_some();
    assert_eq!(
        (9..18).filter(|height| known(*height)).collect::<Vec<_>>(),
        [16]
    );
    assert_eq!(domain.deliver(&chain, &refund), Ok(()));
}
