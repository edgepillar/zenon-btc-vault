//! Runs the vault on the pinned executor. The Bitcoin evidence in `fixture.txt`
//! comes from the verifier's test `probe_fixture.rs`. Signet's headers come from the
//! verifier's `signet.txt` and the miner from the light client's own tests;
//! `check.sh` copies those next to this crate.
//!
//! `check.sh` runs these tests twice: under the gas table of today, and with
//! `INPUT_GAS=2000000` under the starting values of the next one. No call may
//! then use more, as on mainnet.
use std::collections::BTreeMap;

use btc_light_client::{LightClient, Momentum, Rules};
use sha2::{Digest, Sha256};
use vault_spv::{ChainPoint, Network, TxProof, WitnessProof, compact_header, split_evidence};
use zeno_contract::{AssetId, ContractId, Hash32};
use zeno_testing::{Account, Contract, Outbox, Receipt, Status, TestDomain, U256, sha3_256};

use crate::network::{CSV_DELAY, FEE_QSR, FEE_ZNN, ROOT, ROOT_TIMES, RULES};
use crate::vault::VaultError;
use crate::{FILL, LEAST_ROOM, MOST_ROOM, QSR, ZNN};
use miner::{Mined, Random, header_hash, mine};

#[allow(dead_code)]
#[path = "mainnet.rs"]
mod mainnet;
#[path = "../miner.rs"]
mod miner;
#[allow(dead_code)]
#[path = "signet.rs"]
mod signet;

const FIXTURE: &str = include_str!("../fixture.txt");
/// Headers of the public Signet, each after its height and its hash.
const SIGNET: &str = include_str!("../signet.txt");
/// The input that deploys the contract. The fixture's commitment binds the ID
/// that follows from it.
const DEPLOY_INPUT: usize = 20;
/// The time of the first Momentum, 1 January 2026, long after the blocks'.
const CLOCK: u64 = 1_767_225_600;

// vault-spv error indexes that `VaultError::Bitcoin` carries.
const MALFORMED: u8 = 0;
const BLOCK_NOT_IN_CHAIN: u8 = 6;
const MERKLE_MISMATCH: u8 = 9;
const WITNESS_COMMITMENT: u8 = 11;
const FUNDING_MISMATCH: u8 = 12;
const NOT_CSV_REFUND: u8 = 13;
/// The SDK's abort code for a call that writes more than 8 KiB.
const CAP_EXCEEDED: i32 = -4;

fn field(name: &str) -> &'static str {
    let mut lines = FIXTURE.lines().filter_map(|line| line.split_once(' '));
    lines.find(|(key, _)| *key == name).expect("a field").1
}

fn bytes(name: &str) -> Vec<u8> {
    decode(field(name))
}

fn decode(text: &str) -> Vec<u8> {
    let digits = (0..text.len()).step_by(2);
    let byte = |at: usize| u8::from_str_radix(&text[at..at + 2], 16);
    digits.map(|at| byte(at).expect("hex digits")).collect()
}

fn hash(name: &str) -> Hash32 {
    Hash32::new(bytes(name).try_into().expect("32 bytes"))
}

fn bitcoin(reason: u8) -> VaultError {
    VaultError::Bitcoin { reason }
}

/// The gas that an input may use, if `check.sh` runs with the next gas table.
fn input_gas() -> Option<u64> {
    let gas = std::env::var("INPUT_GAS").ok()?;
    Some(gas.parse().expect("a number"))
}

struct Domain {
    domain: TestDomain,
    contract: Contract,
    owner: Account,
    anyone: Account,
    momentum: u64,
    /// The time of the zeroth Momentum.
    clock: u64,
}

impl Domain {
    fn new(artifact: &str) -> Self {
        Self::with(artifact, 1 << 22)
    }

    /// A contract that has so many bytes of storage quota.
    fn with(artifact: &str, quota: u64) -> Self {
        let mut domain = TestDomain::new();
        let owner = domain.account(0xa1);
        let missing = domain.contract_at(ContractId::new([0; 32]));
        for _ in 1..DEPLOY_INPUT {
            let receipt = domain.call_raw(&missing, &owner, &[], None);
            assert_eq!(receipt.status, Status::ValidationFailed);
        }
        let contract = domain.deploy_immutable(artifact, &owner);
        let bought = domain.buy_storage(&contract, &owner, quota);
        bought.assert_success();
        if let Some(gas) = input_gas() {
            domain.set_plasma_limit(gas);
        }
        let anyone = domain.account(0xb2);
        let mut domain = Self {
            domain,
            contract,
            owner,
            anyone,
            momentum: 0,
            clock: CLOCK,
        };
        domain.pass(1);
        domain
    }

    /// Later calls run so many Momentums later.
    fn pass(&mut self, momentums: u64) {
        self.momentum += momentums;
        let Momentum { height, time } = self.now();
        self.domain.set_momentum(height, time, [0; 32]);
    }

    fn now(&self) -> Momentum {
        Momentum {
            height: self.momentum,
            time: self.clock + 10 * self.momentum,
        }
    }

    fn relay(&mut self, height: u32, headers: &[[u8; 80]]) -> Receipt {
        let parent = Hash32::new(headers[0][4..36].try_into().expect("32 bytes"));
        let records = headers.iter().flat_map(compact_header);
        let records: Vec<u8> = records.collect();
        let arguments = (height, parent, &records[..]);
        self.domain
            .call(&self.contract, &self.anyone, "relay", arguments)
    }

    fn tick(&mut self) -> Receipt {
        self.domain.call(&self.contract, &self.anyone, "tick", ())
    }

    /// Lets Momentums pass, with a tick within the client's patience.
    fn wait(&mut self, momentums: u64) {
        let mut left = momentums;
        while left > 0 {
            let step = left.min(RULES.patience);
            self.pass(step);
            self.tick().assert_success();
            left -= step;
        }
    }

    /// Makes as much room for blocks as the contract keeps, and returns how many
    /// calls that took.
    fn fill(&mut self) -> usize {
        let mut before = None;
        for calls in 0.. {
            let receipt = self.domain.call(&self.contract, &self.anyone, "fill", ());
            receipt.assert_success();
            let room = self.room();
            if before == Some(room) {
                return calls;
            }
            before = Some(room);
        }
        unreachable!("the room has an end")
    }

    /// Attaches so much for an output of so many satoshis.
    fn register(
        &mut self,
        from: Account,
        payout_sats: u64,
        (asset, attached): (AssetId, impl Into<U256>),
        evidence: &[u8],
    ) -> Receipt {
        let owner = self.owner.address();
        let terms = (
            0u32,
            payout_sats,
            owner,
            hash("recipient"),
            hash("output_key"),
            hash("refund_key"),
            evidence,
        );
        let attached = attached.into();
        self.domain
            .call_with_deposit(&self.contract, &from, "register", terms, asset, attached)
    }

    fn authorize(&mut self, from: Account, asset: AssetId, payout_sats: u64) -> Receipt {
        let txid = hash("funding_txid");
        let terms = (txid, 0u32, asset, payout_sats, hash("recipient"));
        self.domain.call(&self.contract, &from, "authorize", terms)
    }

    fn refund(&mut self, from: Account, evidence: &[u8]) -> Receipt {
        self.refund_of(from, &bytes("funding_txid"), 0, evidence)
    }

    fn refund_of(&mut self, from: Account, txid: &[u8], vout: u32, evidence: &[u8]) -> Receipt {
        let txid = Hash32::new(txid.try_into().expect("32 bytes"));
        let arguments = (txid, vout, evidence);
        self.domain.call(&self.contract, &from, "refund", arguments)
    }

    fn coinbase(&mut self, from: Account, at: u32, piece: &[u8]) -> Receipt {
        let arguments = (hash("funding_txid"), 0u32, at, piece);
        self.domain
            .call(&self.contract, &from, "coinbase", arguments)
    }

    fn leaf(&mut self, key: &[u8]) -> Option<Vec<u8>> {
        self.domain.storage(&self.contract, key)
    }

    /// The record of the fixture's deposit.
    fn record(&mut self) -> Vec<u8> {
        self.record_of(&bytes("funding_txid"), 0).expect("a record")
    }

    /// What lies under the key that follows from an outpoint.
    fn record_of(&mut self, txid: &[u8], vout: u32) -> Option<Vec<u8>> {
        let key = sha3_256(&[b"vault", txid, &vout.to_be_bytes()]);
        self.leaf(&key)
    }

    /// The height of the client's root.
    fn root(&mut self) -> u32 {
        let head = self.leaf(b"head").expect("a client");
        u32::from_be_bytes(head[32..36].try_into().expect("4 bytes"))
    }

    /// The room for blocks, which the head's last bytes say and leaves hold.
    fn room(&mut self) -> u32 {
        let head = self.leaf(b"head").expect("a client");
        let room = head[head.len() - 4..].try_into().expect("4 bytes");
        let (room, mut held) = (u32::from_be_bytes(room), 0);
        for place in 0u16.. {
            let key = [b"room/", &place.to_be_bytes()[..]].concat();
            let Some(leaf) = self.leaf(&key) else { break };
            assert!(!leaf.is_empty() && leaf.iter().all(|byte| *byte == 0));
            held += 64 + leaf.len() as u32;
        }
        assert_eq!(held, room);
        room
    }

    /// The storage quota that was bought, and how much of it the leaves take.
    fn quota(&mut self) -> (u64, u64) {
        let leaf = self.leaf(&[0x00, 0x05]).expect("a quota");
        let (bought, used) = leaf.split_at(8);
        let number = |bytes: &[u8]| u64::from_be_bytes(bytes.try_into().expect("8 bytes"));
        (number(bought), number(used))
    }
}

/// The fixture's chains. All start at regtest's genesis block, and block 4 funds
/// the vault. Block 10 of the first refunds it. The second leaves the first after
/// block 9 and refunds it in block 11, with a higher fee.
struct Fixture {
    first: Vec<[u8; 80]>,
    second: Vec<[u8; 80]>,
    payout_sats: u64,
    /// The deposit, which comes back, and what goes along with the call for it.
    deposit: u64,
    attached: (AssetId, u64),
    funding: Vec<u8>,
    first_refund: Vec<u8>,
    second_refund: Vec<u8>,
}

fn fixture() -> Fixture {
    let second = bytes("replacement_headers").as_chunks().0.to_vec();
    // The evidence of the other contract carries its headers, without what a
    // chain derives.
    let (record, admit) = (bytes("record"), bytes("admit"));
    let (compact, refund) = split_evidence(&record).expect("evidence");
    let mut first: Vec<[u8; 80]> = Vec::new();
    for record in compact.chunks(vault_spv::COMPACT_HEADER_SIZE) {
        let mut header = [0; 80];
        let parent = first.last().map_or(root().hash, header_hash);
        header[..4].copy_from_slice(&record[..4]);
        header[4..36].copy_from_slice(&parent);
        header[36..72].copy_from_slice(&record[4..40]);
        header[72..76].copy_from_slice(&root().bits.to_le_bytes());
        header[76..].copy_from_slice(&record[40..]);
        first.push(header);
    }
    assert_eq!(first[..9], second[..9]);
    let (_, funding) = split_evidence(&admit).expect("evidence");
    let deposit = field("deposit").parse().expect("a number");
    Fixture {
        payout_sats: field("payout_sats").parse().expect("a number"),
        deposit,
        attached: (ZNN, deposit + FEE_ZNN),
        funding: evidence(&first, 4, 4, funding),
        first_refund: evidence(&first, 10, 10, refund),
        second_refund: evidence(&second, 11, 11, &bytes("replace_witness")),
        first,
        second,
    }
}

/// A record as the parties' programs read it: the terms, the state, and the input
/// that changed it last. It has room for what comes of a coinbase until the vault
/// has paid back.
fn record(fixture: &Fixture, owner: Account, state: u8, input: u64) -> Vec<u8> {
    let room = [0; 77];
    [
        &owner.address().to_bytes()[..],
        &ZNN.to_zts(),
        &fixture.deposit.to_be_bytes(),
        &fixture.payout_sats.to_be_bytes(),
        &bytes("recipient"),
        &bytes("refund_key"),
        &[state],
        &input.to_be_bytes(),
        if state == 3 { &[] } else { &room },
    ]
    .concat()
}

/// The input that changed a record last.
fn input(record: &[u8]) -> u64 {
    u64::from_be_bytes(record[111..119].try_into().expect("8 bytes"))
}

/// The asset of a token standard as wallets show it, in bech32.
fn token(shown: &str) -> AssetId {
    let digits = &shown["zts1".len()..shown.len() - 6];
    let value = digits.chars().fold(0u128, |value, digit| {
        let digit = "qpzry9x8gf2tvdw0s3jn54khce6mua7l".find(digit);
        value << 5 | digit.expect("a digit") as u128
    });
    AssetId::from_zts(value.to_be_bytes()[6..].try_into().expect("10 bytes"))
}

fn root() -> ChainPoint {
    ChainPoint::from_bytes(&ROOT)
}

/// A proof from the block at `height`, and the headers from there up to `top`. The
/// first of `headers` is block 1.
fn evidence(headers: &[[u8; 80]], height: usize, top: usize, proof: &[u8]) -> Vec<u8> {
    let linked = &headers[height - 1..top];
    let place = (top as u32).to_be_bytes();
    let count = (linked.len() as u16).to_be_bytes();
    [&place, &count[..], linked.as_flattened(), proof].concat()
}

#[test]
fn the_root_is_regtests_genesis_block() {
    let genesis = ChainPoint::genesis(Network::Regtest);
    assert_eq!(root(), genesis);
    assert_eq!(ROOT_TIMES, [genesis.time; 10]);
}

/// A vault whose deposit the contract has taken, on a chain up to block 9.
fn registered(fixture: &Fixture) -> Domain {
    registered_with(fixture, 1 << 22)
}

fn registered_with(fixture: &Fixture, quota: u64) -> Domain {
    let mut domain = Domain::with("btc_vault_light", quota);
    let (owner, sats) = (domain.owner, fixture.payout_sats);
    domain.fill();
    domain.relay(0, &fixture.first[..5]).assert_success();
    domain.wait(29);
    let early = domain.register(owner, sats, fixture.attached, &fixture.funding);
    early.assert_error(&VaultError::TooEarly);
    domain.wait(1);
    let receipt = domain.register(owner, sats, fixture.attached, &fixture.funding);
    receipt.assert_success();
    assert_eq!(receipt.claimed_deposit, U256::from(fixture.attached.1));
    domain.relay(5, &fixture.first[5..9]).assert_success();
    domain
}

#[test]
fn a_deposit_needs_a_settled_funding_output_with_its_terms() {
    let fixture = fixture();
    let mut domain = Domain::new("btc_vault_light");
    let (owner, sats, funding) = (domain.owner, fixture.payout_sats, &fixture.funding);
    let (asset, attached) = fixture.attached;
    domain.fill();
    let missing = domain.register(owner, sats, fixture.attached, funding);
    missing.assert_error(&bitcoin(BLOCK_NOT_IN_CHAIN));
    domain.relay(0, &fixture.first[..5]).assert_success();
    domain.wait(30);
    // The output commits to its depositor, asset and both amounts.
    let foreign = domain.register(domain.anyone, sats, fixture.attached, funding);
    foreign.assert_error(&VaultError::InvalidTarget);
    let others = [
        (sats, (QSR, fixture.deposit + FEE_QSR)),
        (sats, (asset, attached + 1)),
        (sats - 1, fixture.attached),
    ];
    for (sats, deposit) in others {
        let receipt = domain.register(owner, sats, deposit, funding);
        receipt.assert_error(&bitcoin(FUNDING_MISMATCH));
        assert_eq!(receipt.claimed_deposit, U256::ZERO);
    }
    // An output has to hold as much as nodes relay, and no more than there is.
    let all = 2_100_000_000_000_000;
    for (sats, error) in [
        (329, VaultError::InvalidTarget),
        (330, bitcoin(FUNDING_MISMATCH)),
        (all, bitcoin(FUNDING_MISMATCH)),
        (all + 1, VaultError::InvalidTarget),
    ] {
        let receipt = domain.register(owner, sats, fixture.attached, funding);
        receipt.assert_error(&error);
    }
    // The fee is no deposit.
    for (asset, fee) in [(ZNN, FEE_ZNN), (QSR, FEE_QSR)] {
        for attached in [1, fee] {
            let receipt = domain.register(owner, sats, (asset, attached), funding);
            receipt.assert_error(&VaultError::MissingFee);
        }
    }
    // The lower half of an amount is not the amount.
    let mut more = U256::from(attached).to_be_bytes();
    more[23] = 1;
    let more = domain.register(owner, sats, (asset, U256::from_be_bytes(more)), funding);
    more.assert_error(&VaultError::InvalidTarget);
    // It takes Zenon's two coins and nothing else.
    assert_eq!(ZNN, token("zts1znnxxxxxxxxxxxxx9z4ulx"));
    assert_eq!(QSR, token("zts1qsrxxxxxxxxxxxxxmrhjll"));
    let unknown = (AssetId::from_zts([7; 10]), attached);
    let receipt = domain.register(owner, sats, unknown, funding);
    receipt.assert_error(&VaultError::UnsupportedAsset);
    let receipt = domain.register(owner, sats, fixture.attached, funding);
    receipt.assert_success();
    let again = domain.register(owner, sats, fixture.attached, funding);
    again.assert_error(&VaultError::AlreadyRegistered);
}

#[test]
fn a_deposit_needs_room_for_the_blocks_to_come() {
    let fixture = fixture();
    let mut domain = Domain::new("btc_vault_light");
    let (owner, sats) = (domain.owner, fixture.payout_sats);
    domain.relay(0, &fixture.first[..5]).assert_success();
    domain.wait(30);
    assert_eq!(domain.room(), 0);
    loop {
        let room = domain.room();
        let receipt = domain.register(owner, sats, fixture.attached, &fixture.funding);
        if room >= LEAST_ROOM {
            receipt.assert_success();
            break;
        }
        receipt.assert_error(&VaultError::NoRoom);
        let fill = domain
            .domain
            .call(&domain.contract, &domain.anyone, "fill", ());
        fill.assert_success();
        assert_eq!(domain.room(), room + FILL);
    }
    // It keeps no more than it may need, whoever calls: room for 96 blocks, and a
    // quarter more.
    assert_eq!((LEAST_ROOM, MOST_ROOM), (96 * 208, 120 * 208));
    let calls = domain.fill();
    assert_eq!(domain.room(), MOST_ROOM);
    assert_eq!(
        calls,
        (MOST_ROOM - LEAST_ROOM.next_multiple_of(FILL)).div_ceil(FILL) as usize
    );
}

/// The quota that a vault needs with a deposit, on a chain up to block 16.
fn with_a_refund(fixture: &Fixture, quota: u64) -> Domain {
    let mut domain = registered_with(fixture, quota);
    domain.relay(9, &fixture.first[9..13]).assert_success();
    domain.relay(13, &fixture.first[13..16]).assert_success();
    domain
}

#[test]
fn a_used_up_quota_still_takes_the_public_chain_and_pays_back() {
    let fixture = fixture();
    let (_, used) = with_a_refund(&fixture, 1 << 22).quota();
    // This one has no more quota than its leaves take.
    let mut domain = with_a_refund(&fixture, used);
    let owner = domain.owner;
    assert_eq!(domain.quota(), (used, used));
    let more = domain.domain.call(&domain.contract, &owner, "fill", ());
    let room = domain.room();
    assert_eq!(
        more.status == Status::StorageQuotaExceeded,
        room < MOST_ROOM
    );
    // Somebody shows a heavier chain all the same, and its refund is paid.
    for (height, end) in [(9, 13), (13, 17)] {
        let headers = &fixture.second[height..end];
        domain.relay(height as u32, headers).assert_success();
        assert_eq!(domain.quota().1, used);
    }
    // The blocks 10 to 16 are there twice and block 17 once, and the best chain has
    // another part.
    assert_eq!(domain.room(), room - 7 * 144 - 208 - 20);
    domain.wait(60);
    let (_, coinbase, _) = longer_coinbase(20_000);
    let piece = domain.coinbase(owner, 0, &coinbase[..PIECE]);
    piece.assert_success();
    assert_eq!(domain.quota().1, used);
    domain
        .authorize(owner, ZNN, fixture.payout_sats)
        .assert_success();
    let receipt = domain.refund(owner, &fixture.second_refund);
    receipt.assert_success();
    assert_eq!(receipt.outbox.len(), 1);
    // What the record held for a coinbase is free again.
    assert_eq!(domain.quota().1, used - 77);
}

#[test]
fn a_vault_authorizes_once() {
    let fixture = fixture();
    let mut domain = registered(&fixture);
    let (owner, sats) = (domain.owner, fixture.payout_sats);
    let taken = input(&domain.record());
    assert_eq!(domain.record(), record(&fixture, owner, 1, taken));
    let foreign = domain.authorize(domain.anyone, ZNN, sats);
    foreign.assert_error(&VaultError::UnknownVault);
    for (asset, amount) in [(QSR, sats), (ZNN, sats - 1)] {
        let altered = domain.authorize(owner, asset, amount);
        altered.assert_error(&VaultError::TargetMismatch);
    }
    domain.authorize(owner, ZNN, sats).assert_success();
    // After the deposit came a relay and three calls that the vault refused.
    let authorized = record(&fixture, owner, 2, taken + 5);
    assert_eq!(domain.record(), authorized);
    let again = domain.authorize(owner, ZNN, sats);
    again.assert_error(&VaultError::Closed);
    assert_eq!(domain.record(), authorized);
}

/// Whether the refund ends the vault after its authorization or without one.
fn refunds(authorized: bool) {
    let fixture = fixture();
    let mut domain = registered(&fixture);
    let (owner, sats) = (domain.owner, fixture.payout_sats);
    let taken = input(&domain.record());
    if authorized {
        domain.authorize(owner, ZNN, sats).assert_success();
    }
    let missing = domain.refund(owner, &fixture.first_refund);
    missing.assert_error(&bitcoin(BLOCK_NOT_IN_CHAIN));
    domain.relay(9, &fixture.first[9..13]).assert_success();
    domain.relay(13, &fixture.first[13..16]).assert_success();
    domain.wait(59);
    let early = domain.refund(owner, &fixture.first_refund);
    early.assert_error(&VaultError::TooEarly);
    domain.wait(1);
    let foreign = domain.refund(domain.anyone, &fixture.first_refund);
    foreign.assert_error(&VaultError::UnknownVault);
    let receipt = domain.refund(owner, &fixture.first_refund);
    receipt.assert_success();
    let paid = Outbox {
        source_contract: domain.contract.id().to_bytes(),
        recipient: owner.address(),
        asset: ZNN,
        amount: U256::from(fixture.deposit),
    };
    assert_eq!(receipt.outbox, [paid]);
    // After the deposit came three relays, seven ticks, and three refused refunds.
    let ended = taken + 14 + u64::from(authorized);
    assert_eq!(domain.record(), record(&fixture, owner, 3, ended));
    for again in [
        domain.refund(owner, &fixture.first_refund),
        domain.authorize(owner, ZNN, sats),
    ] {
        again.assert_error(&VaultError::Closed);
        assert!(again.outbox.is_empty());
    }
}

#[test]
fn one_call_pays_the_deposit_back() {
    refunds(false);
}

/// A transaction of one input, which is an outpoint with its script. With a witness
/// it is as a block holds it, and without one as its ID hashes it.
fn transaction(
    input: &[u8],
    sequence: u32,
    outputs: &[(u64, &[u8])],
    witness: &[&[u8]],
) -> Vec<u8> {
    let sized = |bytes: &[u8]| [&[bytes.len() as u8], bytes].concat();
    let mut tx = vec![2, 0, 0, 0];
    if !witness.is_empty() {
        tx.extend([0, 1]);
    }
    tx.push(1);
    tx.extend(input);
    tx.extend(sequence.to_le_bytes());
    tx.push(outputs.len() as u8);
    for (value, script) in outputs {
        tx.extend(value.to_le_bytes());
        tx.extend(sized(script));
    }
    if !witness.is_empty() {
        tx.push(witness.len() as u8);
        tx.extend(witness.iter().flat_map(|item| sized(item)));
    }
    tx.extend([0; 4]);
    tx
}

/// The block at `height` on `parent` with a coinbase and one more transaction, and
/// the proof of that one. `whole` is the transaction with its witness, if the proof
/// has to show it.
fn block_with(
    parent: &[u8; 80],
    height: u32,
    plain: &[u8],
    whole: Option<&[u8]>,
) -> ([u8; 80], Vec<u8>) {
    let (shown, reserved) = (whole.unwrap_or(plain), [8; 32]);
    let witnesses = hash256(&[[0; 32], hash256(shown)].concat());
    let commitment = hash256(&[witnesses, reserved].concat());
    let script = [&[0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed], &commitment[..]].concat();
    let nothing = [&[0; 32][..], &[0xff; 4], &[2, 0x51, height as u8]].concat();
    let coinbase = transaction(&nothing, u32::MAX, &[(0, &script)], &[]);
    let (first, second) = (hash256(&coinbase), hash256(plain));
    let header = chain_on(parent, height - 1, 1)[0];
    let header = mined_with(&header, hash256(&[first, second].concat()));
    let sized = |bytes: &[u8]| [&(bytes.len() as u16).to_be_bytes(), bytes].concat();
    // The coinbase counts as zeros in the tree of the witnesses.
    let beside = match whole {
        Some(_) => [[0; 32], reserved].concat(),
        None => first.to_vec(),
    };
    let place = [height.to_be_bytes(), 1u32.to_be_bytes()].concat();
    let parts = [&place, &[1][..], &second, &beside];
    let proof = [parts.concat(), sized(&coinbase), sized(shown)].concat();
    (header, proof)
}

/// A second depositor hands QSR over while the vault holds the first one's ZNN, for
/// the second output of a payment. Each gets their own back, and nothing of one
/// deposit counts for the other.
#[test]
fn two_deposits_in_both_coins_are_apart() {
    let fixture = fixture();
    let mut domain = registered(&fixture);
    let (owner, other) = (domain.owner, domain.anyone);
    let (amount, sats, vout) = (5_000_000_000u64, 40_000u64, 1u32);
    let [recipient, output_key, refund_key] = [[1; 32], [2; 32], [3; 32]];
    let commitment = sha3_256(&[
        b"zenon-btc-vault/light-admission/v1\0",
        &bytes("chain_id"),
        &domain.contract.id().to_bytes(),
        &vout.to_be_bytes(),
        &other.address().to_bytes(),
        &QSR.to_bytes(),
        &amount.to_be_bytes(),
        &sats.to_be_bytes(),
        &recipient,
        &refund_key,
        &CSV_DELAY.to_be_bytes(),
    ]);
    // Block 17 has the second payment, and block 23 its refund.
    let coin = [&[9; 32][..], &[0; 5]].concat();
    let program = [&[0x51, 0x20], &output_key[..]].concat();
    let promise = [&[0x6a, 0x20], &commitment[..]].concat();
    let funding = transaction(&coin, u32::MAX, &[(0, &promise), (sats, &program)], &[]);
    let txid = hash256(&funding);
    let (leaf, length) = vault_spv::csv_leaf(&refund_key, CSV_DELAY);
    let witness: [&[u8]; 3] = [&[4; 64], &leaf[..length], &[0xc0; 33]];
    let spent = [&txid[..], &vout.to_le_bytes(), &[0]].concat();
    let back = |witness| {
        let output = [(sats - 1_000, &program[..])];
        transaction(&spent, u32::from(CSV_DELAY), &output, witness)
    };
    let mut headers = fixture.first[..16].to_vec();
    let (block, proof) = block_with(&headers[15], 17, &funding, None);
    headers.push(block);
    headers.extend(chain_on(&block, 17, 5));
    let funding = evidence(&headers, 17, 17, &proof);
    let (block, proof) = block_with(&headers[21], 23, &back(&[]), Some(&back(&witness)));
    headers.push(block);
    headers.extend(chain_on(&block, 23, 6));
    let refund = evidence(&headers, 23, 23, &proof);

    for (from, to) in [(9, 13), (13, 16), (16, 18)] {
        domain
            .relay(from as u32, &headers[from..to])
            .assert_success();
    }
    domain.wait(30);
    let taken = domain.record();
    let terms = (
        vout,
        sats,
        other.address(),
        Hash32::new(recipient),
        Hash32::new(output_key),
        Hash32::new(refund_key),
        &funding[..],
    );
    let attached = U256::from(amount + FEE_QSR);
    let receipt =
        domain
            .domain
            .call_with_deposit(&domain.contract, &other, "register", terms, QSR, attached);
    receipt.assert_success();
    assert_eq!(receipt.claimed_deposit, attached);
    // The other output of this payment has no deposit.
    assert_eq!(domain.record_of(&txid, 0), None);
    let second = domain.record_of(&txid, vout).expect("a record");
    assert_eq!(second[..20], other.address().to_bytes());
    assert_eq!(second[20..30], QSR.to_zts());
    assert_eq!(
        second[30..46],
        [amount.to_be_bytes(), sats.to_be_bytes()].concat()
    );
    assert_eq!(domain.record(), taken);

    domain.wait(30);
    // Each needs their own output's refund.
    let foreign = domain.refund(other, &fixture.first_refund);
    foreign.assert_error(&VaultError::UnknownVault);
    let wrong = domain.refund_of(other, &txid, vout, &fixture.first_refund);
    wrong.assert_error(&bitcoin(NOT_CSV_REFUND));
    let paid = |to: Account, asset, amount: u64| Outbox {
        source_contract: domain.contract.id().to_bytes(),
        recipient: to.address(),
        asset,
        amount: U256::from(amount),
    };
    let (first_paid, second_paid) = (paid(owner, ZNN, fixture.deposit), paid(other, QSR, amount));
    let receipt = domain.refund(owner, &fixture.first_refund);
    receipt.assert_success();
    assert_eq!(receipt.outbox, [first_paid]);
    assert_eq!(domain.record_of(&txid, vout), Some(second));
    let ended = domain.record();

    for (from, to) in [(18, 22), (22, 26), (26, 29)] {
        domain
            .relay(from as u32, &headers[from..to])
            .assert_success();
    }
    domain.wait(60);
    let foreign = domain.refund_of(owner, &txid, vout, &refund);
    foreign.assert_error(&VaultError::UnknownVault);
    let elsewhere = domain.refund_of(other, &txid, 0, &refund);
    elsewhere.assert_error(&VaultError::UnknownVault);
    let receipt = domain.refund_of(other, &txid, vout, &refund);
    receipt.assert_success();
    assert_eq!(receipt.outbox, [second_paid]);
    assert_eq!(domain.record(), ended);
    let ended = domain.record_of(&txid, vout).expect("a record");
    assert_eq!(ended[110], 3);
}

/// A domain bounds what its contracts may pay out of an asset in one batch, and no
/// call may pay out more. It does not bound a deposit. So one above that bound stays
/// in the vault until Settlement's administrator has raised it, and the owner's
/// program hands none over.
#[test]
fn a_deposit_above_what_a_batch_pays_out_stays() {
    let fixture = fixture();
    let mut domain = with_a_refund(&fixture, 1 << 22);
    let (owner, deposit) = (domain.owner, fixture.deposit);
    domain.wait(60);
    domain
        .domain
        .set_withdrawal_cap(ZNN, U256::from(deposit - 1));
    let receipt = domain.refund(owner, &fixture.first_refund);
    assert_eq!(receipt.status, Status::RuntimeFault);
    assert!(receipt.outbox.is_empty());
    domain.domain.set_withdrawal_cap(ZNN, U256::from(deposit));
    domain.refund(owner, &fixture.first_refund).assert_success();
}

#[test]
fn a_refund_ends_an_authorization() {
    refunds(true);
}

#[test]
fn only_the_leading_chain_pays_back() {
    let fixture = fixture();
    let mut domain = registered(&fixture);
    let owner = domain.owner;
    domain.relay(9, &fixture.first[9..13]).assert_success();
    domain.relay(13, &fixture.first[13..16]).assert_success();
    domain.wait(59);
    // A Momentum too early for the first chain, somebody shows a heavier one.
    for (height, end) in [(9, 13), (13, 17)] {
        let headers = &fixture.second[height..end];
        domain.relay(height as u32, headers).assert_success();
    }
    domain.wait(1);
    let gone = domain.refund(owner, &fixture.first_refund);
    gone.assert_error(&bitcoin(BLOCK_NOT_IN_CHAIN));
    domain.wait(58);
    let early = domain.refund(owner, &fixture.second_refund);
    early.assert_error(&VaultError::TooEarly);
    domain.wait(1);
    let receipt = domain.refund(owner, &fixture.second_refund);
    receipt.assert_success();
    assert_eq!(receipt.outbox.len(), 1);
}

#[test]
fn other_evidence_pays_nothing_back() {
    let fixture = fixture();
    let mut domain = registered(&fixture);
    let owner = domain.owner;
    domain.relay(9, &fixture.first[9..13]).assert_success();
    domain.relay(13, &fixture.first[13..16]).assert_success();
    domain.wait(60);
    // The last bytes are the transaction's lock time, and the seventh begins the
    // header.
    let refund = &fixture.first_refund;
    let last = refund.len() - 1;
    for (byte, reason) in [(last, WITNESS_COMMITMENT), (6, BLOCK_NOT_IN_CHAIN)] {
        let mut altered = refund.clone();
        altered[byte] ^= 1;
        let receipt = domain.refund(owner, &altered);
        receipt.assert_error(&bitcoin(reason));
    }
    // The funding itself refunds nothing.
    let funding = evidence(&fixture.first, 4, 4, &bytes("funding_witness"));
    let other = domain.refund(owner, &funding);
    other.assert_error(&bitcoin(NOT_CSV_REFUND));
    let short = domain.refund(owner, &refund[..79]);
    short.assert_error(&bitcoin(MALFORMED));
    domain.refund(owner, refund).assert_success();
}

#[test]
fn a_block_below_the_root_needs_the_headers_up_to_a_kept_one() {
    let fixture = fixture();
    let mut domain = registered(&fixture);
    let owner = domain.owner;
    let mut chain = fixture.first.clone();
    chain.extend(chain_on(&chain[15], 16, 32));
    for height in (9..48).step_by(8) {
        let end = chain.len().min(height + 8);
        let receipt = domain.relay(height as u32, &chain[height..end]);
        receipt.assert_success();
    }
    domain.wait(120);
    assert!(domain.root() > 24);
    // The contract keeps the hashes of blocks 8, 16 and 24, and that of the root.
    let proof = bytes("record");
    let (_, proof) = split_evidence(&proof).expect("evidence");
    for top in 10..16 {
        let receipt = domain.refund(owner, &evidence(&chain, 10, top, proof));
        receipt.assert_error(&bitcoin(BLOCK_NOT_IN_CHAIN));
    }
    let receipt = domain.refund(owner, &evidence(&chain, 10, 16, proof));
    report("refund with seven headers", &receipt);
    assert_eq!(receipt.outbox.len(), 1);
}

/// The bytes of a piece, in whole blocks of the hash. A send holds 8,192 with the
/// other arguments.
const PIECE: usize = 7_936;

fn hash256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(Sha256::digest(bytes)).into()
}

/// A coinbase with one more output, whose script makes it so many bytes long.
fn lengthened(coinbase: &[u8], length: usize) -> Vec<u8> {
    let (rest, lock_time) = coinbase.split_last_chunk::<4>().expect("a lock time");
    let mut longer = rest.to_vec();
    let outputs = 4 + 1 + 36 + 1 + usize::from(rest[41]) + 4;
    assert!(rest[outputs] < 0xfc, "The count takes one byte");
    longer[outputs] += 1;
    // The script's length takes three bytes up to 65,535, and five above.
    let wide = length - coinbase.len() - 8 > 0x1_0000 + 5;
    let script = length - coinbase.len() - 8 - if wide { 5 } else { 3 };
    longer.extend([0; 8]);
    if wide {
        longer.push(0xfe);
        longer.extend((script as u32).to_le_bytes());
    } else {
        longer.push(0xfd);
        longer.extend((script as u16).to_le_bytes());
    }
    longer.extend(std::iter::repeat_n(0x51, script));
    longer.extend(lock_time);
    assert_eq!(longer.len(), length);
    longer
}

/// The node above a coinbase and the siblings of a part of its branch.
fn over(coinbase: &[u8], siblings: &[u8]) -> [u8; 32] {
    let join = |node: [u8; 32], sibling: &[u8]| hash256(&[&node, sibling].concat());
    siblings.chunks(32).fold(hash256(coinbase), join)
}

/// The header with this Merkle root, mined again.
fn mined_with(header: &[u8], root: [u8; 32]) -> [u8; 80] {
    let mut header: [u8; 80] = header.try_into().expect("a header");
    header[36..68].copy_from_slice(&root);
    // Regtest's target leaves the hash's highest bit free.
    while hash256(&header)[31] > 0x7f {
        let nonce = u32::from_le_bytes(header[76..].try_into().expect("4 bytes"));
        header[76..].copy_from_slice(&(nonce + 1).to_le_bytes());
    }
    header
}

/// The large block with a coinbase of so many bytes, and the proof of the refund
/// in it without that coinbase.
fn longer_coinbase(length: usize) -> ([u8; 80], Vec<u8>, Vec<u8>) {
    let (block, proof) = (bytes("large_block"), bytes("large_refund"));
    let whole = WitnessProof::decode(&proof).expect("a proof");
    let coinbase = lengthened(whole.coinbase, length);
    let header = mined_with(&block, over(&coinbase, whole.coinbase_branch));
    let start = 9 + 2 * whole.branch.len() + 32;
    let rest = &proof[start + 2 + whole.coinbase.len()..];
    let proof = [&proof[..start], &[0, 0], rest].concat();
    (header, coinbase, proof)
}

/// Sends a coinbase in as many calls as it needs, and returns the dearest.
fn send(domain: &mut Domain, coinbase: &[u8]) -> (usize, u64) {
    let (mut at, mut calls, mut most) = (0, 0, 0);
    loop {
        let piece = &coinbase[at..coinbase.len().min(at + PIECE)];
        let receipt = domain.coinbase(domain.owner, at as u32, piece);
        receipt.assert_success();
        (calls, most) = (calls + 1, most.max(receipt.gas_used));
        at = receipt.decode_return::<u32>() as usize;
        if at == 0 {
            return (calls, most);
        }
    }
}

/// A vault whose refund is settled in a block with a coinbase of so many bytes.
fn under_a_long_coinbase(length: usize) -> (Domain, Vec<u8>, Vec<u8>) {
    let fixture = fixture();
    let mut domain = registered(&fixture);
    let (block, coinbase, proof) = longer_coinbase(length);
    let mut headers = fixture.first[..9].to_vec();
    headers.push(block);
    headers.extend(chain_on(&block, 10, 6));
    domain.relay(9, &headers[9..13]).assert_success();
    domain.relay(13, &headers[13..16]).assert_success();
    domain.wait(60);
    (domain, coinbase, evidence(&headers, 10, 10, &proof))
}

#[test]
fn a_long_coinbase_comes_in_pieces() {
    // As long as a coinbase can be beside the transactions of that block.
    let (mut domain, coinbase, refund) = under_a_long_coinbase(990_000);
    let owner = domain.owner;
    let early = domain.refund(owner, &refund);
    early.assert_error(&VaultError::MissingPiece);
    let (calls, most) = send(&mut domain, &coinbase);
    println!("\nGAS a piece of {PIECE} bytes of a coinbase: {most}, in {calls} calls");
    let receipt = domain.refund(owner, &refund);
    report("refund under a coinbase of 990,000 bytes", &receipt);
    assert_eq!(receipt.outbox.len(), 1);
}

#[test]
fn pieces_go_on_where_the_last_one_ended() {
    let (mut domain, coinbase, refund) = under_a_long_coinbase(20_000);
    let owner = domain.owner;
    let first = &coinbase[..PIECE];
    let early = domain.coinbase(owner, 64, &coinbase[64..PIECE]);
    early.assert_error(&VaultError::MissingPiece);
    let foreign = domain.coinbase(domain.anyone, 0, first);
    foreign.assert_error(&VaultError::UnknownVault);
    let receipt = domain.coinbase(owner, 0, first);
    receipt.assert_success();
    let at: u32 = receipt.decode_return();
    let piece = &coinbase[at as usize..at as usize + PIECE];
    for wrong in [at - 64, at + 64] {
        let receipt = domain.coinbase(owner, wrong, piece);
        receipt.assert_error(&VaultError::MissingPiece);
    }
    // A part is no coinbase, and neither does another one serve.
    let part = domain.refund(owner, &refund);
    part.assert_error(&VaultError::MissingPiece);
    let (_, other, _) = longer_coinbase(20_001);
    send(&mut domain, &other);
    let other = domain.refund(owner, &refund);
    other.assert_error(&bitcoin(MERKLE_MISMATCH));
    // The first piece starts again, and an authorization keeps what is there.
    send(&mut domain, &coinbase);
    let sats = fixture().payout_sats;
    domain.authorize(owner, ZNN, sats).assert_success();
    let receipt = domain.refund(owner, &refund);
    receipt.assert_success();
    assert_eq!(receipt.outbox.len(), 1);
    let closed = domain.coinbase(owner, 0, first);
    closed.assert_error(&VaultError::Closed);
}

/// Whether a call needed more gas or wrote more bytes than one may.
fn too_much(receipt: &Receipt) -> bool {
    receipt.status == Status::OutOfGas || receipt.abort_code == CAP_EXCEEDED
}

type Values = BTreeMap<Vec<u8>, Vec<u8>>;

/// The client that the contract holds, run beside it with the same inputs.
struct Beside {
    client: LightClient<Values>,
    /// The height of its first root.
    first: u32,
    /// How often one header needed a tick before it.
    ticked: usize,
}

impl Beside {
    /// The contract's client starts with the first call.
    fn new(domain: &mut Domain, rules: Rules, root: [u8; 80], times: [u32; 10]) -> Self {
        domain.fill();
        let (height, root) = (domain.now().height, ChainPoint::from_bytes(&root));
        let client = LightClient::new(rules, root, times, height, Values::new());
        let first = root.height;
        Self {
            client,
            first,
            ticked: 0,
        }
    }

    /// Gives both the same blocks, which both take or both refuse. A refused call
    /// leaves nothing in the contract, and neither does one that needs more gas
    /// than an input has, or writes more than the SDK takes in a call. One header
    /// always fits once a tick has moved the root.
    fn relay(&mut self, domain: &mut Domain, height: u32, headers: &[[u8; 80]]) -> Receipt {
        let receipt = domain.relay(height, headers);
        if too_much(&receipt) {
            assert!(receipt.status == Status::Revert || input_gas().is_some());
            if headers.len() == 1 {
                self.ticked += 1;
                self.tick(domain);
                let receipt = domain.relay(height, headers);
                assert!(!too_much(&receipt), "One header after a tick");
                return self.follow(domain, height, headers, receipt);
            }
            return receipt;
        }
        self.follow(domain, height, headers, receipt)
    }

    /// Lets the client beside take what the contract took.
    fn follow(
        &mut self,
        domain: &mut Domain,
        height: u32,
        headers: &[[u8; 80]],
        receipt: Receipt,
    ) -> Receipt {
        let parent = headers[0][4..36].try_into().expect("32 bytes");
        let records: Vec<u8> = headers.iter().flat_map(compact_header).collect();
        let mut client = self.client.clone();
        match client.relay(height, &parent, &records, domain.now()) {
            Ok(()) => {
                receipt.assert_success();
                self.client = client;
            }
            Err(refusal) => {
                receipt.assert_error(&VaultError::from(refusal));
            }
        }
        receipt
    }

    fn tick(&mut self, domain: &mut Domain) -> Receipt {
        self.client.tick(domain.now());
        let receipt = domain.tick();
        receipt.assert_success();
        receipt
    }

    fn compare(&self, domain: &mut Domain) {
        let store = self.client.store();
        let level = |height: u32| [b"level/", &height.to_be_bytes()[..]].concat();
        // The heights below the root have lost their values, but for a few.
        let heights = self.first..=self.client.tip().height + 1;
        for key in heights.map(level) {
            let name = String::from_utf8_lossy(&key).into_owned();
            assert_eq!(domain.leaf(&key).as_ref(), store.get(&key), "{name}");
        }
        // The contract's head also says how much room there is.
        let (head, room) = (domain.leaf(b"head").expect("a client"), domain.room());
        let kept = store.get(&b"head"[..]).expect("a client");
        assert_eq!(head, [&kept[..], &room.to_be_bytes()].concat());
    }
}

/// The contract keeps, byte for byte, what the client keeps beside it. The tests
/// of `../light-client` compare that client with a plain model and with Bitcoin
/// Core.
#[test]
fn the_contract_runs_the_client_in_random_worlds() {
    let genesis = Mined {
        hash: root().hash,
        parent: [0; 32],
        height: 0,
        time: root().time,
        header: [0; 80],
        works: true,
    };
    let (mut taken, mut refused, mut roots, mut ticked) = (0, 0, 0, 0);
    for seed in 1..=12 {
        let mut random = Random::new(seed);
        let mut domain = Domain::new("btc_vault_light");
        let mut beside = Beside::new(&mut domain, RULES, ROOT, ROOT_TIMES);
        // Everything that anybody has mined, and what the client has taken.
        let mut known = vec![genesis];
        let mut used = domain.quota().1;
        for _ in 0..80 {
            // What the client drops goes back into the room. So only a call that finds
            // no more room takes quota, and only one that has filled it gives some back.
            let before = std::mem::replace(&mut used, domain.quota().1);
            let room = domain.room();
            assert!(
                used == before || room == 0 || used < before && room == MOST_ROOM,
                "{before} {used} {room}"
            );
            domain.pass(random.below(RULES.patience + 5));
            if random.below(4) == 0 {
                beside.tick(&mut domain);
                continue;
            }
            // Mostly on one of the newest blocks, and now and then on any.
            let back = if random.below(8) == 0 { known.len() } else { 6 };
            let back = 1 + random.below(back.min(known.len()) as u64) as usize;
            let mut parent = known[known.len() - back];
            let mut blocks = Vec::new();
            for _ in 0..1 + random.below(5) {
                let time = parent.time + 600;
                parent = mine(&parent, time, random.below(40) > 0, &mut random);
                blocks.push(parent);
            }
            let headers: Vec<[u8; 80]> = blocks.iter().map(|block| block.header).collect();
            let receipt = beside.relay(&mut domain, blocks[0].height - 1, &headers);
            if receipt.status == Status::Success {
                known.extend(blocks);
                taken += 1;
            } else {
                refused += 1;
            }
        }
        beside.compare(&mut domain);
        assert_eq!(domain.root(), beside.client.root().height);
        roots += domain.root();
        ticked += beside.ticked;
    }
    println!("\nGAS random worlds: {ticked} single headers needed a tick before them");
    assert!(
        taken > 400 && refused > 20 && roots > 60,
        "{taken} {refused} {roots}"
    );
}

fn report(call: &str, receipt: &Receipt) {
    receipt.assert_success();
    println!("\nGAS {call}: {}", receipt.gas_used);
}

/// Blocks on regtest's genesis block.
fn chain(blocks: usize) -> Vec<[u8; 80]> {
    mined(root().hash, 0, root().time, blocks)
}

/// Blocks on the one with this header, at `height`.
fn chain_on(header: &[u8; 80], height: u32, blocks: usize) -> Vec<[u8; 80]> {
    let time = header[68..72].try_into().expect("4 bytes");
    mined(
        header_hash(header),
        height,
        u32::from_le_bytes(time),
        blocks,
    )
}

fn mined(hash: [u8; 32], height: u32, time: u32, blocks: usize) -> Vec<[u8; 80]> {
    let mut random = Random::new(7);
    let mut tip = Mined {
        hash,
        parent: [0; 32],
        height,
        time,
        header: [0; 80],
        works: true,
    };
    let blocks = (0..blocks).map(|_| {
        tip = mine(&tip, tip.time + 600, true, &mut random);
        tip.header
    });
    blocks.collect()
}

/// A chain that the contract has up to a height.
struct Chain {
    domain: Domain,
    headers: Vec<[u8; 80]>,
    height: usize,
}

impl Chain {
    fn give(&mut self, blocks: usize) -> Receipt {
        let headers = &self.headers[self.height..self.height + blocks];
        let receipt = self.domain.relay(self.height as u32, headers);
        if receipt.status == Status::Success {
            self.height += blocks;
        }
        receipt
    }
}

/// The refund in a block with 14 levels and a coinbase of 1.9 KB, as large as any
/// in a sample of mainnet's.
fn large_refund(fixture: &Fixture) {
    let mut domain = registered(fixture);
    let owner = domain.owner;
    let block: [u8; 80] = bytes("large_block").try_into().expect("a header");
    let mut headers = fixture.first[..9].to_vec();
    headers.push(block);
    headers.extend(chain_on(&block, 10, 6));
    domain.relay(9, &headers[9..13]).assert_success();
    domain.relay(13, &headers[13..16]).assert_success();
    domain.wait(60);
    let evidence = evidence(&headers, 10, 10, &bytes("large_refund"));
    let name = format!("refund with {} bytes of evidence", evidence.len());
    report(&name, &domain.refund(owner, &evidence));
}

/// A deposit whose funding lies in a block with 14 levels and a coinbase of
/// 2,816 bytes, the longest for which `vault_evidence.light_owner` registers one.
fn longest_funding(fixture: &Fixture) {
    let length = 2_816;
    let mut domain = Domain::new("btc_vault_light");
    domain.fill();
    let owner = domain.owner;
    let proof = &fixture.funding[4 + 2 + 80..];
    let whole = TxProof::decode(proof).expect("a proof");
    let coinbase = lengthened(whole.coinbase, length);
    // The fixture's tree is the left part of a higher one.
    let above = [[0x5a; 32]; 2].concat();
    let siblings = [whole.coinbase_branch, &above].concat();
    let block = mined_with(&fixture.first[3], over(&coinbase, &siblings));
    // The funding's branch has the coinbase below the node where both meet.
    let level = 32 * whole.index.ilog2() as usize;
    let mut branch = [whole.branch, &above].concat();
    branch[level..level + 32].copy_from_slice(&over(&coinbase, &siblings[..level]));
    let depth = [(branch.len() / 32) as u8];
    assert_eq!(depth, [14]);
    let size = (length as u16).to_be_bytes();
    let rest = &proof[9 + 2 * whole.branch.len() + 2 + whole.coinbase.len()..];
    let proof = [
        &proof[..8],
        &depth,
        &siblings,
        &branch,
        &size,
        &coinbase,
        rest,
    ]
    .concat();
    let mut headers = fixture.first[..3].to_vec();
    headers.push(block);
    headers.extend(chain_on(&block, 4, 2));
    domain.relay(0, &headers).assert_success();
    domain.wait(30);
    let evidence = evidence(&headers, 4, 4, &proof);
    let receipt = domain.register(owner, fixture.payout_sats, fixture.attached, &evidence);
    report("register beside a coinbase of 2,816 bytes", &receipt);
}

#[test]
fn what_each_call_costs() {
    let fixture = fixture();
    let mut domain = registered(&fixture);
    let owner = domain.owner;
    let receipt = domain.authorize(owner, ZNN, fixture.payout_sats);
    report("authorize", &receipt);
    domain.relay(9, &fixture.first[9..13]).assert_success();
    domain.relay(13, &fixture.first[13..16]).assert_success();
    domain.wait(60);
    report("refund", &domain.refund(owner, &fixture.first_refund));
    large_refund(&fixture);
    let mut domain = Domain::new("btc_vault_light");
    let fill = domain
        .domain
        .call(&domain.contract, &domain.anyone, "fill", ());
    report("fill", &fill);
    domain.fill();
    domain.relay(0, &fixture.first[..5]).assert_success();
    domain.wait(30);
    let (sats, deposit) = (fixture.payout_sats, fixture.attached);
    report(
        "register",
        &domain.register(owner, sats, deposit, &fixture.funding),
    );

    longest_funding(&fixture);

    let mut chain = Chain {
        domain: Domain::new("btc_vault_light"),
        headers: chain(450),
        height: 0,
    };
    // As many as an input holds, before the root moves.
    report("the first block", &chain.give(1));
    let mut most = 1;
    while input_gas().is_some() || most < 24 {
        let receipt = chain.give(most + 1);
        if receipt.status == Status::OutOfGas {
            break;
        }
        most += 1;
        if most.is_power_of_two() {
            report(&format!("{most} blocks"), &receipt);
        }
    }
    println!("\nGAS an input takes up to {most} blocks");
    // The root goes through what has settled, four blocks in each input.
    let domain = &mut chain.domain;
    domain.pass(1);
    report("tick", &domain.tick());
    domain.wait(RULES.delay - RULES.patience);
    domain.pass(RULES.patience);
    report("tick with four steps of the root", &domain.tick());
    let settled = chain.height as u32 + 1 - RULES.depth;
    while domain.root() < settled {
        domain.pass(1);
        domain.tick().assert_success();
    }
    // Then as many blocks as steps in each input, which makes the root follow.
    for blocks in [1, 4] {
        for _ in 0..20 {
            chain.domain.pass(RULES.patience);
            chain.give(blocks).assert_success();
        }
        let root = chain.domain.root();
        chain.domain.pass(RULES.patience);
        let name = format!("blocks and steps of the root, {blocks} each");
        report(&name, &chain.give(blocks));
        assert_eq!(chain.domain.root(), root + blocks as u32);
    }
}

/// Follows the public Signet's own blocks from the root on, each when its header
/// says.
#[test]
fn the_contract_follows_signet() {
    let (rules, root) = (signet::RULES, ChainPoint::from_bytes(&signet::ROOT));
    let lines = SIGNET.lines().filter(|line| !line.starts_with('#'));
    let blocks = lines.map(|line| {
        let mut fields = line.split_whitespace();
        let height: u32 = fields.next().expect("a height").parse().expect("a number");
        let header = decode(fields.nth(1).expect("a header"));
        (height, <[u8; 80]>::try_from(header).expect("80 bytes"))
    });
    let above: Vec<_> = blocks.filter(|(height, _)| *height > root.height).collect();
    assert!(above.len() > rules.depth as usize, "Expected more headers");
    let mut domain = Domain::new("btc_vault_light_signet");
    domain.clock = u64::from(root.time);
    domain.pass(1);
    let mut beside = Beside::new(&mut domain, rules, signet::ROOT, signet::ROOT_TIMES);
    for (height, header) in &above {
        let time = header[68..72].try_into().expect("4 bytes");
        let arrives = u64::from(u32::from_le_bytes(time)).saturating_sub(domain.clock) / 10;
        domain.pass(arrives.saturating_sub(domain.momentum));
        let receipt = beside.relay(&mut domain, height - 1, &[*header]);
        receipt.assert_success();
    }
    for _ in 0..above.len() {
        domain.pass(rules.delay);
        beside.tick(&mut domain);
    }
    beside.compare(&mut domain);
    let (last, header) = above.last().expect("a block");
    let tip = beside.client.tip();
    assert_eq!((tip.height, tip.hash), (*last, header_hash(header)));
    // The root is as deep as its rule says.
    assert_eq!(domain.root() + rules.depth, last + 1);
}

/// The height of the first header in the file that `MAINNET_HEADERS` names, if
/// `MAINNET_FIRST` does not say another one.
const FIRST: usize = 687_456;

/// Follows mainnet through all the blocks of the file, with inputs of 2 million
/// gas. The relayer finds the contract four days behind. Then it sends an input
/// for every four blocks, and at least one within the client's patience.
#[test]
#[ignore = "needs mainnet's headers in MAINNET_HEADERS"]
fn the_contract_follows_mainnet() {
    let path = std::env::var("MAINNET_HEADERS").expect("a file of headers");
    let file = std::fs::read(path).expect("the headers");
    let rules = mainnet::RULES;
    let root = ChainPoint::from_bytes(&mainnet::ROOT);
    let first = std::env::var("MAINNET_FIRST");
    let first = first.map_or(FIRST, |first| first.parse().expect("a height"));
    let headers = &file.as_chunks::<80>().0[root.height as usize + 1 - first..];
    let changes = |from: usize, blocks: usize| {
        let first = root.height as usize + 1 + from;
        (first..first + blocks).any(|height| height % 2016 == 0)
    };
    let time = |block: usize| -> u64 {
        let field = headers[block][68..72].try_into().expect("4 bytes");
        u32::from_le_bytes(field).into()
    };

    let mut domain = Domain::new("btc_vault_light_mainnet");
    let behind = rules.depth as usize;
    domain.clock = time(behind);
    domain.pass(1);
    let mut beside = Beside::new(&mut domain, rules, mainnet::ROOT, mainnet::ROOT_TIMES);
    let (mut height, mut most, mut inputs) = (0, 24, 0);
    while height < behind {
        domain.pass(1);
        let blocks = most.min(behind - height);
        let stretch = &headers[height..height + blocks];
        let receipt = beside.relay(&mut domain, root.height + height as u32, stretch);
        if receipt.status == Status::OutOfGas {
            most -= 1;
        } else {
            (height, inputs) = (height + blocks, inputs + 1);
        }
    }
    println!("\nGAS mainnet: {behind} blocks in {inputs} inputs of up to {most}");

    // How much each kind of input takes at most, by its blocks and whether the
    // difficulty changes among them.
    let mut dearest: BTreeMap<(usize, bool), u64> = BTreeMap::new();
    let (start, mut last) = (domain.momentum, domain.momentum);
    let (mut waiting, mut inputs, mut sum) = (0, 0, 0);
    let mut input = |domain: &mut Domain, at: u64, height: &mut usize, blocks: usize| {
        domain.pass(at - domain.momentum);
        let receipt = if blocks == 0 {
            beside.tick(domain)
        } else {
            let stretch = &headers[*height..*height + blocks];
            beside.relay(domain, root.height + *height as u32, stretch)
        };
        receipt.assert_success();
        let gas = dearest
            .entry((blocks, changes(*height, blocks)))
            .or_default();
        *gas = receipt.gas_used.max(*gas);
        *height += blocks;
        (inputs, sum) = (inputs + 1, sum + receipt.gas_used);
    };
    for block in behind..headers.len() {
        // A block arrives when its header says, but not before its parent.
        let arrives = (time(block).saturating_sub(domain.clock) / 10).max(domain.momentum);
        while last + rules.patience <= arrives {
            last += rules.patience;
            input(&mut domain, last, &mut height, waiting);
            waiting = 0;
        }
        waiting += 1;
        if waiting == rules.steps as usize {
            last = arrives;
            input(&mut domain, arrives, &mut height, waiting);
            waiting = 0;
        }
    }
    beside.compare(&mut domain);
    let days = (domain.momentum - start) as f64 / 8_640.0;
    let behind = height as u32 - (domain.root() - root.height);
    println!(
        "GAS mainnet: {} blocks from {} on",
        headers.len(),
        root.height
    );
    println!(
        "GAS mainnet: {:.1} inputs and {:.0} million gas a day for {days:.1} days, the root {behind} blocks behind",
        f64::from(inputs) / days,
        sum as f64 / 1e6 / days,
    );
    for ((blocks, changed), gas) in dearest {
        let change = if changed {
            " with a change of the difficulty"
        } else {
            ""
        };
        println!("GAS mainnet: {blocks} blocks{change}: {gas} at most");
    }
    // The depth counts work, so it takes more blocks after the difficulty has
    // fallen.
    assert!((rules.depth..rules.depth * 3 / 2).contains(&behind));
}

/// Nobody relayed to the contract for five weeks, in which mainnet's difficulty
/// fell twice. A relayer hands over all the blocks at once. The root is then far
/// behind, and every input has to fit all the same until it is level. A root that
/// is not deep enough yet stays where it is. After a fall of the difficulty that
/// can take more blocks than the rules' depth.
#[test]
#[ignore = "needs mainnet's headers in MAINNET_HEADERS"]
fn the_contract_catches_up_from_far_behind() {
    let path = std::env::var("MAINNET_HEADERS").expect("a file of headers");
    let file = std::fs::read(path).expect("the headers");
    let rules = mainnet::RULES;
    let root = ChainPoint::from_bytes(&mainnet::ROOT);
    let first = std::env::var("MAINNET_FIRST");
    let first = first.map_or(FIRST, |first| first.parse().expect("a height"));
    let headers = &file.as_chunks::<80>().0[root.height as usize + 1 - first..];

    for blocks in [rules.depth as usize / 2, headers.len().min(5_000)] {
        let mut domain = Domain::with("btc_vault_light_mainnet", 1 << 22);
        let time = headers[blocks - 1][68..72].try_into().expect("4 bytes");
        domain.clock = u32::from_le_bytes(time).into();
        domain.pass(1);
        let mut beside = Beside::new(&mut domain, rules, mainnet::ROOT, mainnet::ROOT_TIMES);
        let mut dearest = 0;
        for (piece, headers) in headers[..blocks].chunks(4).enumerate() {
            let receipt = beside.relay(&mut domain, root.height + 4 * piece as u32, headers);
            receipt.assert_success();
            dearest = receipt.gas_used.max(dearest);
        }
        let (mut inputs, mut last) = (0, root.height);
        loop {
            domain.pass(rules.patience);
            let receipt = beside.tick(&mut domain);
            receipt.assert_success();
            dearest = receipt.gas_used.max(dearest);
            inputs += 1;
            let height = domain.root();
            // The root passes no block before the delay is over.
            if height == last && inputs * rules.patience > rules.delay {
                break;
            }
            last = height;
        }
        beside.compare(&mut domain);
        let behind = root.height + blocks as u32 - last;
        println!(
            "GAS mainnet: from {blocks} blocks behind, {inputs} ticks of the root, {dearest} at most"
        );
        if blocks < rules.depth as usize {
            assert_eq!(last, root.height);
        } else {
            // The root's own depth counts it.
            assert!((rules.depth - 1..rules.depth * 3 / 2).contains(&behind));
        }
    }
}
