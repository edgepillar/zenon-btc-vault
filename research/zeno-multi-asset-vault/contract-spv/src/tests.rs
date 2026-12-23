//! Runs the vault on the pinned executor. The Bitcoin evidence comes from
//! the SPV probe's `fixture.txt`, which `vault-spv/tests/probe_fixture.rs`
//! generates and checks; `check.sh` copies it next to this crate. The
//! `core_chain` tests use blocks that Bitcoin Core mined instead.
extern crate std;

use std::println;
use std::vec::Vec;

use vault_spv::{
    COMPACT_HEADER_SIZE, ChainPoint, CheckpointPin, HeaderChain,
    MAX_FUTURE_BLOCK_TIME, Network, compact_header,
};
use zeno_contract::{AssetId, ContractId, Hash32, L1Address};
use zeno_testing::{Account, Contract, Outbox, Receipt, Status, TestDomain, U256, sha3_256};

use crate::vault::VaultError;
use crate::{
    ADMISSION_FEE, CHECKPOINT_DELAY, CLAIM_LIFE, DELIVERY_DELAY, MAX_HEADERS, MOVE_DELAY,
    PROPOSAL_LIFE, QSR, ZNN,
};

/// The most headers that one call carries above the checkpoint, and the most
/// that fit the 8,192 bytes that Settlement takes in one send.
const REACH: usize = MAX_HEADERS as usize;
const ONE_SEND: usize = 185;
/// The plasma limit of a call over `REACH` headers.
const LONG_CALL: u64 = 24_000_000;

const FIXTURE: &str = include_str!("../fixture.txt");

// vault-spv error indexes that `VaultError::Bitcoin` carries.
const MALFORMED: u8 = 0;
const INSUFFICIENT_PROOF_OF_WORK: u8 = 3;
const STALE_CHAIN: u8 = 4;
const EQUAL_WORK_FORK: u8 = 5;
const BLOCK_NOT_IN_CHAIN: u8 = 6;
const FUNDING_MISMATCH: u8 = 12;
const BELOW_CHECKPOINT: u8 = 14;
const BLOCK_STILL_IN_CHAIN: u8 = 15;
const UNKNOWN_CHECKPOINT: u8 = 16;
const TIME_TOO_NEW: u8 = 17;
const TIME_TOO_OLD: u8 = 19;

/// The time of the zero Momentum, 1 January 2026; each later Momentum
/// follows ten seconds after the one before. The fixtures' regtest blocks
/// carry times from 2011, so the clock leaves them all in the past.
const CLOCK: u64 = 1_767_225_600;

mod core_chain;
mod random_chains;
mod random_refunds;

/// The fee that an admission attaches.
fn fee() -> U256 {
    U256::from(ADMISSION_FEE)
}

// The storage quota, in bytes, that `spv-relayer.ts` counts for a call: the
// first best tip, a proposal beside a waiting one, a checkpoint hash that a
// finalization keeps, and the checkpoint's other leaves that the first one
// writes.
const FIRST_TIP_QUOTA: i64 = 576;
const PROPOSAL_QUOTA: i64 = 168;
const CHECKPOINT_HASH_QUOTA: i64 = 96;
const FIRST_CHECKPOINT_QUOTA: i64 = 380;
// The quota of an admission's eight leaves, which `ADMISSION_FEE` pays for.
const ADMISSION_QUOTA: i64 = 704;

/// The vault's storage quota left: purchased minus used.
fn quota_left(domain: &mut TestDomain, contract: &Contract) -> u64 {
    let leaf = domain.storage(contract, &[0x00, 0x05]).expect("quota leaf");
    let purchased = u64::from_be_bytes(leaf[..8].try_into().unwrap());
    let used = u64::from_be_bytes(leaf[8..].try_into().unwrap());
    purchased - used
}

/// Uses up the vault's storage quota with a leaf of its own, as admissions
/// of small real deposits could.
fn drain_quota(domain: &mut TestDomain, contract: &Contract) {
    drain_to(domain, contract, 0, 0);
}

/// Leaves `keep` bytes of quota, with a filler leaf of its own at `key`.
fn drain_to(domain: &mut TestDomain, contract: &Contract, keep: u64, key: u8) {
    let left = quota_left(domain, contract);
    let filler = std::vec![0u8; (left - keep - 64) as usize];
    domain.set_storage(contract, &[0x7f, 0x40, key], Some(&filler));
    assert_eq!(quota_left(domain, contract), keep);
}


/// A `name value` line of a fixture.
fn value(fixture: &'static str, name: &str) -> &'static str {
    fixture
        .lines()
        .filter_map(|line| line.split_once(' '))
        .find_map(|(key, value)| (key == name).then_some(value))
        .unwrap_or_else(|| panic!("fixture field {name}"))
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap())
        .collect()
}

fn field(name: &str) -> &'static str {
    value(FIXTURE, name)
}

fn bytes(name: &str) -> Vec<u8> {
    unhex(field(name))
}

fn hash(name: &str) -> Hash32 {
    Hash32::new(bytes(name).try_into().unwrap())
}

fn bitcoin(reason: u8) -> VaultError {
    VaultError::Bitcoin { reason }
}

fn report(label: &str, evidence: usize, receipt: &Receipt) {
    receipt.assert_success();
    println!(
        "GAS {label:<30} {:>10} gas {evidence:>6} evidence bytes",
        receipt.gas_used
    );
}

/// A domain whose calls run in the zero Momentum.
fn domain() -> TestDomain {
    let mut domain = TestDomain::new();
    domain.set_momentum(0, CLOCK, [0; 32]);
    domain
}

/// Runs later calls `momentums` Momentums after the zero Momentum in which
/// the tests' claims execute.
fn at_momentum(domain: &mut TestDomain, momentums: u64) {
    domain.set_momentum(momentums, CLOCK + 10 * momentums, [0; 32]);
}

/// Proposes the checkpoint that `evidence` allows at Momentum `from`, then
/// finalizes it with the same evidence `CHECKPOINT_DELAY` Momentums later.
/// Later calls run at `from + CHECKPOINT_DELAY`.
fn advance(
    domain: &mut TestDomain,
    contract: &Contract,
    evidence: &[u8],
    from: u64,
) -> (Receipt, Receipt) {
    let relayer = domain.account(0xC3);
    at_momentum(domain, from);
    let proposal = domain.call(contract, &relayer, "advance_checkpoint", (evidence,));
    proposal.assert_success();
    at_momentum(domain, from + CHECKPOINT_DELAY);
    let finalization = domain.call(contract, &relayer, "finalize_checkpoint", (evidence,));
    finalization.assert_success();
    (proposal, finalization)
}

/// The leaf of an outpoint map at `namespace`, for output 0.
fn outpoint_leaf(
    domain: &mut TestDomain,
    contract: &Contract,
    namespace: u8,
    txid: Hash32,
) -> Option<Vec<u8>> {
    let key = sha3_256(&[&[namespace], &txid.to_bytes(), &0u32.to_be_bytes()]);
    domain.storage(contract, &key)
}

fn outpoint_u64(domain: &mut TestDomain, contract: &Contract, namespace: u8, txid: Hash32) -> u64 {
    let value = outpoint_leaf(domain, contract, namespace, txid).expect("stored leaf");
    u64::from_be_bytes(value.try_into().unwrap())
}

/// Every test deploys at this input. The executor hashes the deployer, this
/// index and the chain ID into the contract ID, which the fixtures' admission
/// commitments bind.
const DEPLOY_INPUT: usize = 20;

/// Deploys `artifact` from account 0xA1 in a new domain, as its input
/// `DEPLOY_INPUT`. Calls to a missing contract fail validation but each takes
/// an input before it.
fn deploy_at_fixed_id(domain: &mut TestDomain, artifact: &str) -> Contract {
    let alice = domain.account(0xA1);
    let missing = domain.contract_at(ContractId::new([0; 32]));
    for _ in 0..DEPLOY_INPUT - 1 {
        assert_eq!(
            domain.call_raw(&missing, &alice, &[], None).status,
            Status::ValidationFailed
        );
    }
    let contract = domain.deploy_immutable(artifact, &alice);
    assert_eq!(
        contract.id().to_bytes(),
        hash("contract_id").to_bytes(),
        "the deployment was not input {DEPLOY_INPUT}"
    );
    contract
}

fn deploy(domain: &mut TestDomain) -> Contract {
    let alice = domain.account(0xA1);
    let contract = deploy_at_fixed_id(domain, "multi_asset_vault_spv");
    domain
        .buy_storage(&contract, &alice, 16_384)
        .assert_success();
    contract
}

/// The proposed checkpoints: bit k stands for the block k + 1 above the
/// checkpoint.
fn proposed(domain: &mut TestDomain, contract: &Contract) -> u64 {
    domain
        .storage(contract, &[0x1c])
        .map_or(0, |value| u64::from_be_bytes(value.try_into().unwrap()))
}

/// Whether a proposal's hash and Momentum are stored.
fn proposal_leaves(domain: &mut TestDomain, contract: &Contract, height: u32) -> (bool, bool) {
    let [a, b, c, d] = height.to_be_bytes();
    (
        domain.storage(contract, &[0x1d, a, b, c, d]).is_some(),
        domain.storage(contract, &[0x1e, a, b, c, d]).is_some(),
    )
}

#[test]
fn the_fixture_starts_at_the_checkpoint_the_contract_derives() {
    // Until the first advance, the contract checks evidence from the
    // regtest genesis block, which is the fixture's checkpoint. Its record,
    // ancestors' times and median time past are what the verifier derives
    // from its header, as a deployment's own test derives them from the
    // headers that reach back to its checkpoint's period start and tenth
    // ancestor. The genesis block's time stands for its missing ancestors,
    // so it is its own median time past.
    let genesis = ChainPoint::genesis(Network::Regtest);
    let mut header = [0; vault_spv::HEADER_SIZE];
    header[..4].copy_from_slice(&1u32.to_le_bytes());
    header[36..68].copy_from_slice(&unhex(
        "3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a",
    ));
    header[68..72].copy_from_slice(&genesis.time.to_le_bytes());
    header[72..76].copy_from_slice(&genesis.bits.to_le_bytes());
    header[76..].copy_from_slice(&2u32.to_le_bytes());
    let pin = CheckpointPin::derive(Network::Regtest, 0, &[header], genesis.chain_work).unwrap();
    assert_eq!(pin.point, genesis);
    assert_eq!(crate::CHECKPOINT, pin.point.to_bytes());
    assert_eq!(crate::CHECKPOINT_ANCESTOR_TIMES, pin.ancestor_times);
    assert_eq!(crate::CHECKPOINT_FLOOR, pin.floor);
    let genesis = genesis.to_bytes();
    assert_eq!(bytes("checkpoint"), genesis);
    let mut domain = domain();
    let contract = deploy(&mut domain);
    let alice = domain.account(0xA1);
    let chain_id = domain
        .call(&contract, &alice, "context", ())
        .decode_return::<Hash32>();
    assert_eq!(chain_id, hash("chain_id"), "the harness chain ID moved");
}

#[test]
fn another_deployment_refuses_the_funding() {
    // The funding commits to the contract ID, which the executor derives
    // from the deployer, the finalize's input and the chain ID. The same
    // module deployed again by the same account on the same chain finalizes
    // at a later input, so it gets another ID and refuses the admission
    // that the first deployment accepts, before and after that admission.
    let mut domain = domain();
    let first = deploy(&mut domain);
    let alice = domain.account(0xA1);
    let relayer = domain.account(0xC3);
    let second = domain.deploy_immutable("multi_asset_vault_spv", &alice);
    assert_ne!(second.id(), first.id());
    for contract in [&first, &second] {
        let chain_id = domain
            .call(contract, &alice, "context", ())
            .decode_return::<Hash32>();
        assert_eq!(chain_id, hash("chain_id"));
    }
    domain.buy_storage(&second, &alice, 16_384).assert_success();
    let admit = bytes("admit");
    let admission = (
        0u32,
        alice.address(),
        ZNN,
        field("payout_sats").parse::<u64>().unwrap(),
        hash("recipient"),
        hash("output_key"),
        hash("refund_key"),
        admit.as_slice(),
    );
    domain
        .call_with_deposit(&second, &relayer, "admit_funding", admission, ZNN, fee())
        .assert_error(&bitcoin(FUNDING_MISMATCH));
    domain
        .call_with_deposit(&first, &relayer, "admit_funding", admission, ZNN, fee())
        .assert_success();
    domain
        .call_with_deposit(&second, &relayer, "admit_funding", admission, ZNN, fee())
        .assert_error(&bitcoin(FUNDING_MISMATCH));
}

#[test]
fn spv_evidence_replaces_each_registrar_attestation() {
    let mut domain = domain();
    let contract = deploy(&mut domain);
    let alice = domain.account(0xA1);
    let bob = domain.account(0xB2);
    let relayer = domain.account(0xC3);

    let txid = hash("funding_txid");
    let payout: u64 = field("payout_sats").parse().unwrap();
    let amount = U256::from(payout);
    let recipient = hash("recipient");
    let admit = bytes("admit");
    let admission = |depositor: L1Address, asset: AssetId| {
        (
            0u32,
            depositor,
            asset,
            payout,
            recipient,
            hash("output_key"),
            hash("refund_key"),
            admit.as_slice(),
        )
    };
    let terms = (txid, 0u32, payout, recipient);
    let authorization = (txid, 0u32, ZNN, payout, recipient);

    domain
        .call_with_deposit(&contract, &alice, "register", terms, ZNN, amount)
        .assert_error(&VaultError::FundingNotAdmitted);
    domain
        .call_with_deposit(
            &contract,
            &relayer,
            "admit_funding",
            admission(alice.address(), AssetId::from_zts([7; 10])),
            ZNN,
            fee(),
        )
        .assert_error(&VaultError::UnsupportedAsset);
    // The funding transaction commits to the depositor and the asset, so a
    // relayer may submit the admission but cannot redirect or change it.
    for redirected in [
        admission(relayer.address(), ZNN),
        admission(alice.address(), QSR),
    ] {
        let receipt =
            domain.call_with_deposit(&contract, &relayer, "admit_funding", redirected, ZNN, fee());
        receipt.assert_error(&bitcoin(FUNDING_MISMATCH));
        // A failed admission returns its fee.
        assert_eq!(receipt.claimed_deposit, U256::ZERO);
        assert_eq!(
            receipt.outbox,
            [Outbox {
                source_contract: [0; 32],
                recipient: relayer.address(),
                asset: ZNN,
                amount: fee(),
            }]
        );
    }
    // Each admission pays the fee in ZNN for the quota that it takes.
    domain
        .call(&contract, &relayer, "admit_funding", admission(alice.address(), ZNN))
        .assert_error(&VaultError::MissingDeposit);
    for (asset, amount) in [
        (ZNN, U256::from(ADMISSION_FEE - 1)),
        (ZNN, U256::from(ADMISSION_FEE + 1)),
        (QSR, fee()),
    ] {
        domain
            .call_with_deposit(
                &contract,
                &relayer,
                "admit_funding",
                admission(alice.address(), ZNN),
                asset,
                amount,
            )
            .assert_error(&VaultError::AdmissionFee);
    }
    let before = quota_left(&mut domain, &contract);
    let receipt = domain.call_with_deposit(
        &contract,
        &relayer,
        "admit_funding",
        admission(alice.address(), ZNN),
        ZNN,
        fee(),
    );
    report("admit_funding", admit.len(), &receipt);
    assert_eq!(receipt.claimed_deposit, fee());
    assert!(receipt.outbox.is_empty());
    // The admission also records the vault's first best tip.
    let used = before - quota_left(&mut domain, &contract);
    assert_eq!(used as i64, ADMISSION_QUOTA + FIRST_TIP_QUOTA);
    domain
        .call_with_deposit(
            &contract,
            &relayer,
            "admit_funding",
            admission(alice.address(), ZNN),
            ZNN,
            fee(),
        )
        .assert_error(&VaultError::FundingAlreadyAdmitted);

    // A refund closes a registered vault only.
    let record = bytes("record");
    domain
        .call(
            &contract,
            &alice,
            "record_bitcoin_refund",
            (txid, 0u32, record.as_slice()),
        )
        .assert_error(&VaultError::UnknownVault);

    let foreign = domain.call_with_deposit(&contract, &bob, "register", terms, ZNN, amount);
    foreign.assert_error(&VaultError::FundingTermsMismatch);
    assert_eq!(foreign.claimed_deposit, U256::ZERO);
    assert_eq!(
        foreign.outbox,
        [Outbox {
            source_contract: [0; 32],
            recipient: bob.address(),
            asset: ZNN,
            amount,
        }]
    );
    domain
        .call_with_deposit(
            &contract,
            &alice,
            "register",
            terms,
            ZNN,
            U256::from(payout + 1),
        )
        .assert_error(&VaultError::DepositAmountMismatch);
    domain
        .call_with_deposit(&contract, &alice, "register", terms, QSR, amount)
        .assert_error(&VaultError::FundingTermsMismatch);
    let receipt = domain.call_with_deposit(&contract, &alice, "register", terms, ZNN, amount);
    report("register", 0, &receipt);
    assert_eq!(receipt.claimed_deposit, amount);
    assert!(receipt.outbox.is_empty());
    domain
        .call_with_deposit(&contract, &alice, "register", terms, ZNN, amount)
        .assert_error(&VaultError::AlreadyRegistered);

    domain
        .call(&contract, &bob, "authorize", authorization)
        .assert_error(&VaultError::UnknownVault);
    domain
        .call(
            &contract,
            &alice,
            "authorize",
            (txid, 0u32, ZNN, payout, hash("output_key")),
        )
        .assert_error(&VaultError::TargetMismatch);
    let receipt = domain.call(&contract, &alice, "authorize", authorization);
    report("authorize", 0, &receipt);
    domain
        .call(&contract, &alice, "authorize", authorization)
        .assert_error(&VaultError::AlreadyAuthorized);
    domain
        .call(
            &contract,
            &alice,
            "claim_refund",
            (txid, 0u32, hash("refund_block"), 0u64),
        )
        .assert_error(&VaultError::RefundNotRecorded);

    // The CSV refund closes the payout path and removes the authorization.
    let receipt = domain.call(
        &contract,
        &alice,
        "record_bitcoin_refund",
        (txid, 0u32, record.as_slice()),
    );
    report("record_bitcoin_refund", record.len(), &receipt);
    let authorization_key = sha3_256(&[
        &[0x04],
        &alice.caller().to_bytes(),
        &txid.to_bytes(),
        &0u32.to_be_bytes(),
    ]);
    assert_eq!(domain.storage(&contract, &authorization_key), None);
    assert_eq!(
        outpoint_leaf(&mut domain, &contract, 0x0a, txid),
        Some(hash("refund_block").to_bytes().to_vec())
    );
    domain
        .call(
            &contract,
            &alice,
            "record_bitcoin_refund",
            (txid, 0u32, record.as_slice()),
        )
        .assert_error(&VaultError::RefundAlreadyRecorded);
    domain
        .call(&contract, &alice, "authorize", authorization)
        .assert_error(&VaultError::RefundAlreadyRecorded);

    // The chain that recorded the anchor cannot put it on hold.
    let stale = bytes("stale");
    let stale_headers =
        &stale[..2 + COMPACT_HEADER_SIZE * usize::from(u16::from_be_bytes([stale[0], stale[1]]))];
    let revision = outpoint_u64(&mut domain, &contract, 0x0b, txid);
    domain
        .call(
            &contract,
            &relayer,
            "hold_bitcoin_refund",
            (txid, 0u32, revision, stale_headers),
        )
        .assert_error(&bitcoin(STALE_CHAIN));
    let hold = bytes("hold");
    let receipt = domain.call(
        &contract,
        &relayer,
        "hold_bitcoin_refund",
        (txid, 0u32, revision, hold.as_slice()),
    );
    report("hold_bitcoin_refund", hold.len(), &receipt);
    let revision = outpoint_u64(&mut domain, &contract, 0x0b, txid);
    domain
        .call(
            &contract,
            &alice,
            "claim_refund",
            (txid, 0u32, hash("refund_block"), revision),
        )
        .assert_error(&VaultError::RefundOnHold);

    // The heavier branch is now the best tip, so the original chain is stale.
    domain
        .call(
            &contract,
            &relayer,
            "reanchor_bitcoin_refund",
            (txid, 0u32, revision, stale.as_slice()),
        )
        .assert_error(&bitcoin(STALE_CHAIN));
    let reanchor = bytes("reanchor");
    let receipt = domain.call(
        &contract,
        &relayer,
        "reanchor_bitcoin_refund",
        (txid, 0u32, revision, reanchor.as_slice()),
    );
    report("reanchor_bitcoin_refund", reanchor.len(), &receipt);
    let revision = outpoint_u64(&mut domain, &contract, 0x0b, txid);
    // A hold needs more work than the chain that anchored the refund.
    domain
        .call(
            &contract,
            &relayer,
            "hold_bitcoin_refund",
            (txid, 0u32, revision, hold.as_slice()),
        )
        .assert_error(&bitcoin(STALE_CHAIN));

    let block = hash("reanchor_block");
    domain
        .call(
            &contract,
            &bob,
            "claim_refund",
            (txid, 0u32, block, revision),
        )
        .assert_error(&VaultError::UnknownVault);
    domain
        .call(
            &contract,
            &alice,
            "claim_refund",
            (txid, 0u32, hash("refund_block"), revision),
        )
        .assert_error(&VaultError::RefundAnchorMismatch);
    let receipt = domain.call(
        &contract,
        &alice,
        "claim_refund",
        (txid, 0u32, block, revision),
    );
    report("claim_refund (no evidence)", 0, &receipt);
    assert!(receipt.outbox.is_empty());
    domain
        .call(
            &contract,
            &alice,
            "claim_refund",
            (txid, 0u32, block, revision),
        )
        .assert_error(&VaultError::RefundAlreadyClaimed);

    let claim_input = outpoint_u64(&mut domain, &contract, 0x09, txid);
    domain
        .call(
            &contract,
            &relayer,
            "approve_refund_delivery",
            (txid, 0u32, claim_input + 1, reanchor.as_slice()),
        )
        .assert_error(&VaultError::RefundClaimMismatch);
    // Delivery waits `DELIVERY_DELAY` Momentums after the claim.
    at_momentum(&mut domain, DELIVERY_DELAY - 1);
    domain
        .call(
            &contract,
            &relayer,
            "approve_refund_delivery",
            (txid, 0u32, claim_input, reanchor.as_slice()),
        )
        .assert_error(&VaultError::DeliveryTooEarly);
    at_momentum(&mut domain, DELIVERY_DELAY);
    let receipt = domain.call(
        &contract,
        &relayer,
        "approve_refund_delivery",
        (txid, 0u32, claim_input, reanchor.as_slice()),
    );
    report("approve_refund_delivery", reanchor.len(), &receipt);
    assert_eq!(receipt.outbox.len(), 1);
    assert_eq!(receipt.outbox[0].recipient, alice.address());
    assert_eq!(receipt.outbox[0].asset, ZNN);
    assert_eq!(receipt.outbox[0].amount, amount);
    assert_eq!(
        outpoint_leaf(&mut domain, &contract, 0x0d, txid),
        Some(block.to_bytes().to_vec())
    );
    domain
        .call(
            &contract,
            &relayer,
            "approve_refund_delivery",
            (txid, 0u32, claim_input, reanchor.as_slice()),
        )
        .assert_error(&VaultError::RefundDeliveryExists);

    let receipt = domain.call(
        &contract,
        &relayer,
        "advance_checkpoint",
        (hold.as_slice(),),
    );
    report("advance_checkpoint", hold.len(), &receipt);
    // The proposal stands until it is finalized, and only after the delay.
    domain
        .call(
            &contract,
            &relayer,
            "advance_checkpoint",
            (hold.as_slice(),),
        )
        .assert_error(&VaultError::CheckpointPending);
    at_momentum(&mut domain, DELIVERY_DELAY + CHECKPOINT_DELAY - 1);
    domain
        .call(
            &contract,
            &relayer,
            "finalize_checkpoint",
            (hold.as_slice(),),
        )
        .assert_error(&VaultError::CheckpointTooEarly);
    at_momentum(&mut domain, DELIVERY_DELAY + CHECKPOINT_DELAY);
    let receipt = domain.call(
        &contract,
        &relayer,
        "finalize_checkpoint",
        (hold.as_slice(),),
    );
    report("finalize_checkpoint", hold.len(), &receipt);
    domain
        .call(
            &contract,
            &relayer,
            "finalize_checkpoint",
            (hold.as_slice(),),
        )
        .assert_error(&VaultError::NoPendingCheckpoint);
    // Evidence must now start at the new checkpoint. The verifier hashes
    // each compact record onto the hash below it, so records that start
    // elsewhere stand for other blocks, which miss the target here.
    domain
        .call(
            &contract,
            &relayer,
            "advance_checkpoint",
            (hold.as_slice(),),
        )
        .assert_error(&bitcoin(INSUFFICIENT_PROOF_OF_WORK));
}

#[test]
fn a_heavier_chain_replaces_a_checkpoint_proposed_on_a_private_branch() {
    let mut domain = domain();
    let contract = deploy(&mut domain);
    let miner = domain.account(0xD4);
    let relayer = domain.account(0xC3);
    let (branch, _) = parts("record");
    let shared = heights(&branch, 1, 8);
    // A miner's private branch to 16 proposes its own block 9.
    let private = fork(&shared, 8);
    let public = extend(&shared, 9);
    let call = |domain: &mut TestDomain, account: &Account, method: &str, headers: &[u8]| {
        domain.call(
            &contract,
            account,
            method,
            (evidence(headers, &[]).as_slice(),),
        )
    };
    call(&mut domain, &miner, "advance_checkpoint", &private).assert_success();
    // The public chain to 17 does not hold it and replaces the proposal
    // with its own block 10, which restarts the delay.
    at_momentum(&mut domain, 10);
    call(&mut domain, &relayer, "advance_checkpoint", &public).assert_success();
    at_momentum(&mut domain, CHECKPOINT_DELAY);
    call(&mut domain, &miner, "finalize_checkpoint", &private)
        .assert_error(&VaultError::CheckpointTooEarly);
    at_momentum(&mut domain, 10 + CHECKPOINT_DELAY);
    call(&mut domain, &miner, "finalize_checkpoint", &private).assert_error(&bitcoin(STALE_CHAIN));
    // A heavier private branch passes fork choice but no longer holds the
    // proposal; it would first have to replace it and wait again.
    let heavier = fork(&shared, 10);
    call(&mut domain, &miner, "finalize_checkpoint", &heavier)
        .assert_error(&VaultError::PendingCheckpointDropped);
    call(&mut domain, &relayer, "finalize_checkpoint", &public).assert_success();
    // Evidence now starts above the public block 10.
    call(
        &mut domain,
        &relayer,
        "advance_checkpoint",
        &heights(&public, 11, 17),
    )
    .assert_error(&VaultError::Checkpoint);
    // The private branch's records are hashed onto the public block 10, so
    // they stand for other blocks, which miss the target.
    call(
        &mut domain,
        &relayer,
        "advance_checkpoint",
        &heights(&private, 11, 16),
    )
    .assert_error(&bitcoin(INSUFFICIENT_PROOF_OF_WORK));
}

#[test]
fn a_header_more_than_two_hours_ahead_of_the_momentum_is_refused() {
    let mut domain = domain();
    let contract = deploy(&mut domain);
    let relayer = domain.account(0xC3);
    let (branch, _) = parts("record");
    let shared = heights(&branch, 1, 8);
    let limit = u32::try_from(CLOCK + MAX_FUTURE_BLOCK_TIME).unwrap();
    let mut advance = |headers: &[u8]| {
        domain.call(
            &contract,
            &relayer,
            "advance_checkpoint",
            (evidence(headers, &[]).as_slice(),),
        )
    };
    // One second past the limit is too far ahead, even below a tip that is
    // within it. Such a time at the end of a mainnet retarget period would
    // make the next period's blocks easier.
    let late = mine_at(&mine_at(&shared, limit + 1, 0), limit, 1);
    advance(&late).assert_error(&bitcoin(TIME_TOO_NEW));
    advance(&mine_at(&shared, limit, 0)).assert_success();
}

#[test]
fn a_header_not_after_the_checkpoint_median_time_past_is_refused() {
    let mut domain = domain();
    let contract = deploy(&mut domain);
    let relayer = domain.account(0xC3);
    let (branch, _) = parts("record");
    let time_in = |headers: &[u8], height: usize| {
        let header = &headers[80 * (height - 1)..80 * height];
        u32::from_le_bytes(header[68..72].try_into().unwrap())
    };
    // Times that step back and forth, as mainnet's do, so the median is not
    // simply the middle block's time, but stay later than each parent's
    // median time past.
    let mut public = heights(&branch, 1, 8);
    for (salt, step) in (0..41).zip([2_100, -1_200, 1_500, -600, 900].into_iter().cycle()) {
        let tip = public.len() / 80;
        let mut times: Vec<u32> = (tip.saturating_sub(10).max(1)..=tip)
            .map(|height| time_in(&public, height))
            .collect();
        times.sort_unstable();
        let time = time_in(&public, tip)
            .saturating_add_signed(step)
            .max(times[times.len() / 2] + 1);
        public = mine_at(&public, time, salt);
    }
    let public = public;
    let time = |height: usize| time_in(&public, height);
    let median = |tip: usize| {
        let mut times: Vec<u32> = (tip - 10..=tip).map(time).collect();
        times.sort_unstable();
        times[5]
    };
    assert_ne!(median(31), time(26));
    // The fields keep the floor, the Momentum and the two nearest
    // ancestors' times, and another leaf the seven before them.
    let stored = |domain: &mut TestDomain, tip: usize| {
        let fields = domain.storage(&contract, &[0x12]).unwrap();
        let older = domain.storage(&contract, &[0x1f]).unwrap();
        let times = |from: usize, to: usize| -> Vec<u8> {
            (from..=to)
                .flat_map(|height| time(height).to_be_bytes())
                .collect()
        };
        assert_eq!(fields[..4], u32::try_from(tip).unwrap().to_be_bytes());
        assert_eq!(fields[16..20], median(tip).to_be_bytes());
        assert_eq!(fields[24..], times(tip - 2, tip - 1)[..]);
        assert_eq!(older, times(tip - 9, tip - 3));
        u32::from_be_bytes(fields[20..24].try_into().unwrap())
    };
    // A finalization at block 31 keeps the median time past of blocks 21 to
    // 31 and the times of blocks 22 to 30.
    advance(
        &mut domain,
        &contract,
        &evidence(&heights(&public, 1, 38), &[]),
        0,
    );
    assert_eq!(u64::from(stored(&mut domain, 31)), CHECKPOINT_DELAY);
    // A move of eight blocks takes the three below it from those times.
    let eight = evidence(&heights(&public, 32, 46), &[]);
    advance(&mut domain, &contract, &eight, CHECKPOINT_DELAY);
    assert_eq!(u64::from(stored(&mut domain, 39)), 2 * CHECKPOINT_DELAY);
    // A move of three blocks takes five of the seven below it from the other
    // leaf, written by the move before.
    let three = evidence(&heights(&public, 40, 49), &[]);
    advance(&mut domain, &contract, &three, 2 * CHECKPOINT_DELAY);
    assert_eq!(u64::from(stored(&mut domain, 42)), 3 * CHECKPOINT_DELAY);
    // A branch from block 42 whose first block is no later than that median
    // time past is refused, even beside later blocks. Such a time at the end
    // of a mainnet retarget period would make the next period's blocks
    // harder, and harder blocks outweigh a payload's headers with fewer.
    let floor = median(42);
    let advance = |domain: &mut TestDomain, headers: &[u8]| {
        domain.call(
            &contract,
            &relayer,
            "advance_checkpoint",
            (evidence(headers, &[]).as_slice(),),
        )
    };
    let below = heights(&public, 1, 42);
    let early = extend(&mine_at(&below, floor, 7), 10);
    advance(&mut domain, &heights(&early, 43, 53)).assert_error(&bitcoin(TIME_TOO_OLD));
    let later = extend(&mine_at(&below, floor + 1, 7), 10);
    advance(&mut domain, &heights(&later, 43, 53)).assert_success();
}

fn seed_admission(
    domain: &mut TestDomain,
    contract: &Contract,
    depositor: &Account,
    asset: AssetId,
    (txid, vout, sats, recipient): (Hash32, u32, u64, Hash32),
) {
    // Writes the leaves that an SPV admission records for the registration
    // rules. The lifecycle test above admits through the evidence.
    let txid = txid.to_bytes();
    let vout = vout.to_be_bytes();
    let owner = depositor.caller().to_bytes();
    let outpoint_key = sha3_256(&[&[0x05], &txid, &vout]);
    domain.set_storage(contract, &outpoint_key, Some(&owner));
    let address_key = sha3_256(&[&[0x07], &txid, &vout]);
    domain.set_storage(
        contract,
        &address_key,
        Some(&depositor.address().to_bytes()),
    );
    let values: [(u8, &[u8]); 3] = [
        (0x01, &asset.to_bytes()),
        (0x02, &sats.to_be_bytes()),
        (0x03, &recipient.to_bytes()),
    ];
    for (selector, value) in values {
        let key = sha3_256(&[&[selector], &owner, &txid, &vout]);
        domain.set_storage(contract, &key, Some(value));
    }
}

#[test]
fn two_vaults_authorize_only_their_recorded_terms_once() {
    let mut domain = domain();
    let contract = deploy(&mut domain);
    let alice = domain.account(0xA1);
    let bob = domain.account(0xB2);

    let txid = Hash32::new([3; 32]);
    let recipient_a = Hash32::new([4; 32]);
    let recipient_b = Hash32::new([5; 32]);
    let sats_a = 1_000u64;
    let sats_b = 2_000u64;
    let first = (txid, 0u32, sats_a, recipient_a);
    let second = (txid, 1u32, sats_b, recipient_b);
    seed_admission(&mut domain, &contract, &alice, ZNN, first);
    seed_admission(&mut domain, &contract, &bob, QSR, second);

    let authorize_a = (txid, 0u32, ZNN, sats_a, recipient_a);
    let authorize_b = (txid, 1u32, QSR, sats_b, recipient_b);
    domain
        .call(&contract, &alice, "authorize", authorize_a)
        .assert_error(&VaultError::UnknownVault);
    for (owner, terms, asset, sats) in [(&alice, first, ZNN, sats_a), (&bob, second, QSR, sats_b)] {
        let receipt =
            domain.call_with_deposit(&contract, owner, "register", terms, asset, U256::from(sats));
        receipt.assert_success();
        assert_eq!(receipt.claimed_deposit, U256::from(sats));
    }
    for (caller, foreign) in [(&alice, authorize_b), (&bob, authorize_a)] {
        domain
            .call(&contract, caller, "authorize", foreign)
            .assert_error(&VaultError::UnknownVault);
    }
    for altered in [
        (txid, 0u32, QSR, sats_a, recipient_a),
        (txid, 0u32, ZNN, sats_b, recipient_a),
        (txid, 0u32, ZNN, sats_a, recipient_b),
    ] {
        domain
            .call(&contract, &alice, "authorize", altered)
            .assert_error(&VaultError::TargetMismatch);
    }
    for (owner, terms) in [(&alice, authorize_a), (&bob, authorize_b)] {
        domain
            .call(&contract, owner, "authorize", terms)
            .assert_success();
        domain
            .call(&contract, owner, "authorize", terms)
            .assert_error(&VaultError::AlreadyAuthorized);
    }
}

/// The whole headers and the proof of a fixture evidence argument. The
/// headers run from height 1. The fixture carries their compact records,
/// so the whole headers come from the chain that the verifier rebuilds
/// from the regtest genesis block.
fn parts(name: &str) -> (Vec<u8>, Vec<u8>) {
    let evidence = bytes(name);
    let count = usize::from(u16::from_be_bytes([evidence[0], evidence[1]]));
    let end = 2 + COMPACT_HEADER_SIZE * count;
    let genesis = ChainPoint::genesis(Network::Regtest);
    let mut hashes = std::vec![[0; 32]; REACH];
    let chain =
        HeaderChain::verify(Network::Regtest, genesis, &evidence[2..end], &mut hashes).unwrap();
    let headers = (1..=chain.tip().height)
        .flat_map(|height| chain.header_at(height).unwrap().to_bytes())
        .collect();
    (headers, evidence[end..].to_vec())
}

/// The headers of heights `from..=to` from headers that start at height 1.
fn heights(headers: &[u8], from: usize, to: usize) -> Vec<u8> {
    headers[80 * (from - 1)..80 * to].to_vec()
}

/// A final proof: the stored checkpoint's height, then the whole headers
/// that link up to it and the proof.
fn final_evidence(checkpoint_height: u32, headers: &[u8], proof: &[u8]) -> Vec<u8> {
    let mut bytes = checkpoint_height.to_be_bytes().to_vec();
    bytes.extend(u16::try_from(headers.len() / 80).unwrap().to_be_bytes());
    bytes.extend(headers);
    bytes.extend(proof);
    bytes
}

/// Evidence above the checkpoint from whole headers: their count, their
/// compact records and the proof.
fn evidence(headers: &[u8], proof: &[u8]) -> Vec<u8> {
    let mut bytes = u16::try_from(headers.len() / 80)
        .unwrap()
        .to_be_bytes()
        .to_vec();
    for header in headers.as_chunks::<80>().0 {
        bytes.extend(compact_header(header));
    }
    bytes.extend(proof);
    bytes
}

/// Mines `count` regtest headers on top of the last of `headers`. Header-only
/// calls never open these blocks, so their Merkle roots are arbitrary.
fn extend(headers: &[u8], count: u32) -> Vec<u8> {
    mine(headers, count, 0)
}

/// Mines `count` headers that differ from `extend`'s, for a competing branch.
fn fork(headers: &[u8], count: u32) -> Vec<u8> {
    mine(headers, count, 1_000)
}

fn mine(headers: &[u8], count: u32, first_salt: u32) -> Vec<u8> {
    let mut all = headers.to_vec();
    for salt in first_salt..first_salt + count {
        let last = &all[all.len() - 80..];
        let time = u32::from_le_bytes(last[68..72].try_into().unwrap()) + 600;
        all = mine_at(&all, time, salt);
    }
    all
}

/// Mines one regtest header with the given time on top of the last of
/// `headers`.
fn mine_at(headers: &[u8], time: u32, salt: u32) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    mine_root(headers, time, &Sha256::digest(salt.to_le_bytes()))
}

/// Mines one regtest header with the given time and Merkle root.
fn mine_root(headers: &[u8], time: u32, root: &[u8]) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    let prev: [u8; 32] = Sha256::digest(Sha256::digest(&headers[headers.len() - 80..])).into();
    let mut header = Vec::with_capacity(80);
    header.extend(0x2000_0000u32.to_le_bytes());
    header.extend(prev);
    header.extend(root);
    header.extend(time.to_le_bytes());
    header.extend(0x207f_ffffu32.to_le_bytes());
    header.extend(0u32.to_le_bytes());
    // Below the regtest target 0x7fffff << 232.
    while Sha256::digest(Sha256::digest(&header))[31] >= 0x7f {
        let nonce = u32::from_le_bytes(header[76..].try_into().unwrap()) + 1;
        header[76..].copy_from_slice(&nonce.to_le_bytes());
    }
    let mut all = headers.to_vec();
    all.extend(header);
    all
}

/// Mines a block with `tx` beside a coinbase of `size` bytes on top of
/// `headers`. Returns the headers with it and the transaction's proof.
fn mine_beside(headers: &[u8], tx: &[u8], size: usize) -> (Vec<u8>, Vec<u8>) {
    use sha2::{Digest, Sha256};
    let txid = |bytes: &[u8]| -> [u8; 32] { Sha256::digest(Sha256::digest(bytes)).into() };
    // One input with the null outpoint and a script of two bytes, and one
    // output whose script takes the rest.
    let mut coinbase = std::vec![2, 0, 0, 0, 1];
    coinbase.extend([0; 32]);
    coinbase.extend([0xff; 4]);
    coinbase.extend([2, 0x51, 0x51]);
    coinbase.extend([0xff; 4]);
    coinbase.push(1);
    coinbase.extend([0; 8]);
    let script = size - coinbase.len() - 3 - 4;
    coinbase.push(0xfd);
    coinbase.extend(u16::try_from(script).unwrap().to_le_bytes());
    coinbase.extend(std::vec![0x6a; script]);
    coinbase.extend([0; 4]);
    assert_eq!(coinbase.len(), size);
    let leaves = [txid(&coinbase), txid(tx)];
    let last = &headers[headers.len() - 80..];
    let time = u32::from_le_bytes(last[68..72].try_into().unwrap()) + 600;
    let mined = mine_root(headers, time, &txid(&leaves.concat()));
    let mut proof = u32::try_from(mined.len() / 80).unwrap().to_be_bytes().to_vec();
    proof.extend(1u32.to_be_bytes());
    // One level: each leaf is the other's branch.
    proof.push(1);
    proof.extend(leaves[1]);
    proof.extend(leaves[0]);
    for bytes in [&coinbase, tx] {
        proof.extend(u16::try_from(bytes.len()).unwrap().to_be_bytes());
        proof.extend(bytes);
    }
    (mined, proof)
}

/// The fixture's admission arguments for `depositor`.
#[allow(clippy::type_complexity)]
fn admission(
    depositor: L1Address,
    payout: u64,
    evidence: &[u8],
) -> (u32, L1Address, AssetId, u64, Hash32, Hash32, Hash32, &[u8]) {
    (
        0u32,
        depositor,
        ZNN,
        payout,
        hash("recipient"),
        hash("output_key"),
        hash("refund_key"),
        evidence,
    )
}

/// Admits the fixture funding for alice and registers her deposit.
fn admitted_and_registered(domain: &mut TestDomain, contract: &Contract) -> (Hash32, U256) {
    let alice = domain.account(0xA1);
    let relayer = domain.account(0xC3);
    let payout: u64 = field("payout_sats").parse().unwrap();
    let admit = bytes("admit");
    domain
        .call_with_deposit(
            contract,
            &relayer,
            "admit_funding",
            (
                0u32,
                alice.address(),
                ZNN,
                payout,
                hash("recipient"),
                hash("output_key"),
                hash("refund_key"),
                admit.as_slice(),
            ),
            ZNN,
            fee(),
        )
        .assert_success();
    let txid = hash("funding_txid");
    let amount = U256::from(payout);
    domain
        .call_with_deposit(
            contract,
            &alice,
            "register",
            (txid, 0u32, payout, hash("recipient")),
            ZNN,
            amount,
        )
        .assert_success();
    (txid, amount)
}

#[test]
fn a_refund_proven_below_the_checkpoint_is_still_recorded_and_delivered() {
    let mut domain = domain();
    let contract = deploy(&mut domain);
    let alice = domain.account(0xA1);
    let relayer = domain.account(0xC3);
    let (txid, amount) = admitted_and_registered(&mut domain, &contract);

    // The original branch: the refund at height 10, its witness proof, and
    // its txid proof from the stale-chain evidence.
    let (branch, witness) = parts("record");
    let (_, txid_proof) = parts("stale");
    // Nobody records the refund before an advance moves the checkpoint onto
    // its block: a tip at 17 puts the checkpoint at 10.
    let longer = extend(&branch, 1);
    advance(&mut domain, &contract, &evidence(&longer, &[]), 0);
    let recent = evidence(&heights(&longer, 11, 17), &witness);
    domain
        .call(
            &contract,
            &alice,
            "record_bitcoin_refund",
            (txid, 0u32, recent.as_slice()),
        )
        .assert_error(&bitcoin(BLOCK_NOT_IN_CHAIN));

    let wrong_height = final_evidence(9, &heights(&branch, 10, 10), &witness);
    let at_ten = final_evidence(10, &heights(&branch, 10, 10), &witness);
    domain
        .call(
            &contract,
            &alice,
            "record_final_bitcoin_refund",
            (txid, 0u32, wrong_height.as_slice()),
        )
        .assert_error(&VaultError::UnknownCheckpoint);
    let receipt = domain.call(
        &contract,
        &alice,
        "record_final_bitcoin_refund",
        (txid, 0u32, at_ten.as_slice()),
    );
    report("record_final_bitcoin_refund", at_ten.len(), &receipt);
    let anchor = hash("refund_block");
    assert_eq!(
        outpoint_leaf(&mut domain, &contract, 0x0a, txid),
        Some(anchor.to_bytes().to_vec())
    );
    let revision = outpoint_u64(&mut domain, &contract, 0x0b, txid);
    // A final anchor cannot be put on hold.
    let headers_only = final_evidence(10, &heights(&branch, 10, 10), &[]);
    domain
        .call(
            &contract,
            &relayer,
            "hold_final_bitcoin_refund",
            (txid, 0u32, revision, headers_only.as_slice()),
        )
        .assert_error(&bitcoin(BLOCK_STILL_IN_CHAIN));

    domain
        .call(
            &contract,
            &alice,
            "claim_refund",
            (txid, 0u32, anchor, revision),
        )
        .assert_success();
    let claim_input = outpoint_u64(&mut domain, &contract, 0x09, txid);
    let final_proof = final_evidence(10, &heights(&branch, 10, 10), &txid_proof);
    // The final variant waits for the same delay.
    domain
        .call(
            &contract,
            &relayer,
            "approve_final_refund_delivery",
            (txid, 0u32, claim_input, final_proof.as_slice()),
        )
        .assert_error(&VaultError::DeliveryTooEarly);
    at_momentum(&mut domain, CHECKPOINT_DELAY + DELIVERY_DELAY);
    let receipt = domain.call(
        &contract,
        &relayer,
        "approve_final_refund_delivery",
        (txid, 0u32, claim_input, final_proof.as_slice()),
    );
    report("approve_final_refund_delivery", final_proof.len(), &receipt);
    assert_eq!(receipt.outbox.len(), 1);
    assert_eq!(receipt.outbox[0].recipient, alice.address());
    assert_eq!(receipt.outbox[0].amount, amount);
    domain
        .call(
            &contract,
            &relayer,
            "approve_final_refund_delivery",
            (txid, 0u32, claim_input, final_proof.as_slice()),
        )
        .assert_error(&VaultError::RefundDeliveryExists);
}

#[test]
fn an_anchor_orphaned_below_the_checkpoint_is_held_and_reanchored() {
    let mut domain = domain();
    let contract = deploy(&mut domain);
    let alice = domain.account(0xA1);
    let relayer = domain.account(0xC3);
    let (txid, amount) = admitted_and_registered(&mut domain, &contract);
    let record = bytes("record");
    domain
        .call(
            &contract,
            &alice,
            "record_bitcoin_refund",
            (txid, 0u32, record.as_slice()),
        )
        .assert_success();

    // The heavier branch drops the anchor at height 10 and reconfirms the
    // refund at 11. An advance along it puts the checkpoint on its block 10
    // before anyone holds the anchor.
    let (branch, reconfirmed) = parts("reanchor");
    advance(&mut domain, &contract, &evidence(&branch, &[]), 0);
    let revision = outpoint_u64(&mut domain, &contract, 0x0b, txid);
    let recent = evidence(&heights(&branch, 11, 17), &[]);
    domain
        .call(
            &contract,
            &relayer,
            "hold_bitcoin_refund",
            (txid, 0u32, revision, recent.as_slice()),
        )
        .assert_error(&bitcoin(BELOW_CHECKPOINT));
    let checkpoint_block = final_evidence(10, &heights(&branch, 10, 10), &[]);
    let receipt = domain.call(
        &contract,
        &relayer,
        "hold_final_bitcoin_refund",
        (txid, 0u32, revision, checkpoint_block.as_slice()),
    );
    report(
        "hold_final_bitcoin_refund",
        checkpoint_block.len(),
        &receipt,
    );

    // A later advance also passes the block that reconfirmed the refund.
    let longer = extend(&branch, 1);
    let recent_advance = evidence(&heights(&longer, 11, 18), &[]);
    advance(&mut domain, &contract, &recent_advance, CHECKPOINT_DELAY);
    let revision = outpoint_u64(&mut domain, &contract, 0x0b, txid);
    // The advance dropped the hash of block 10, which is not a multiple of
    // `MAX_ADVANCE`, so links now end at block 11.
    let dropped = final_evidence(10, &heights(&branch, 10, 10), &reconfirmed);
    domain
        .call(
            &contract,
            &relayer,
            "reanchor_final_bitcoin_refund",
            (txid, 0u32, revision, dropped.as_slice()),
        )
        .assert_error(&VaultError::UnknownCheckpoint);
    let recent = evidence(&heights(&longer, 12, 18), &reconfirmed);
    domain
        .call(
            &contract,
            &relayer,
            "reanchor_bitcoin_refund",
            (txid, 0u32, revision, recent.as_slice()),
        )
        .assert_error(&bitcoin(BLOCK_NOT_IN_CHAIN));
    let at_eleven = final_evidence(11, &heights(&branch, 11, 11), &reconfirmed);
    let receipt = domain.call(
        &contract,
        &relayer,
        "reanchor_final_bitcoin_refund",
        (txid, 0u32, revision, at_eleven.as_slice()),
    );
    report("reanchor_final_bitcoin_refund", at_eleven.len(), &receipt);
    let block = hash("reanchor_block");
    assert_eq!(
        outpoint_leaf(&mut domain, &contract, 0x0a, txid),
        Some(block.to_bytes().to_vec())
    );

    let revision = outpoint_u64(&mut domain, &contract, 0x0b, txid);
    domain
        .call(
            &contract,
            &alice,
            "claim_refund",
            (txid, 0u32, block, revision),
        )
        .assert_success();
    let claim_input = outpoint_u64(&mut domain, &contract, 0x09, txid);
    // The link from block 10 reaches the stored checkpoint at 11 as well.
    let linked = final_evidence(11, &heights(&branch, 10, 11), &reconfirmed);
    at_momentum(&mut domain, 2 * CHECKPOINT_DELAY + DELIVERY_DELAY);
    let receipt = domain.call(
        &contract,
        &relayer,
        "approve_final_refund_delivery",
        (txid, 0u32, claim_input, linked.as_slice()),
    );
    receipt.assert_success();
    assert_eq!(receipt.outbox[0].recipient, alice.address());
    assert_eq!(receipt.outbox[0].amount, amount);
    assert_eq!(
        outpoint_leaf(&mut domain, &contract, 0x0d, txid),
        Some(block.to_bytes().to_vec())
    );
}

#[test]
fn a_funding_proven_below_the_checkpoint_is_admitted() {
    let mut domain = domain();
    let contract = deploy(&mut domain);
    let alice = domain.account(0xA1);
    let relayer = domain.account(0xC3);
    let payout: u64 = field("payout_sats").parse().unwrap();
    let (branch, _) = parts("record");
    let (_, funding) = parts("admit");
    // An advance to a tip at 16 puts the checkpoint at 9, past the funding
    // block at 4, before anyone admits it.
    advance(&mut domain, &contract, &evidence(&branch, &[]), 0);
    let recent = evidence(&heights(&branch, 10, 16), &funding);
    domain
        .call_with_deposit(
            &contract,
            &relayer,
            "admit_funding",
            admission(alice.address(), payout, &recent),
            ZNN,
            fee(),
        )
        .assert_error(&bitcoin(BLOCK_NOT_IN_CHAIN));
    let linked = final_evidence(9, &heights(&branch, 4, 9), &funding);
    // The commitment still binds the depositor.
    domain
        .call_with_deposit(
            &contract,
            &relayer,
            "admit_final_funding",
            admission(relayer.address(), payout, &linked),
            ZNN,
            fee(),
        )
        .assert_error(&bitcoin(FUNDING_MISMATCH));
    let receipt = domain.call_with_deposit(
        &contract,
        &relayer,
        "admit_final_funding",
        admission(alice.address(), payout, &linked),
        ZNN,
        fee(),
    );
    report("admit_final_funding", linked.len(), &receipt);
    domain
        .call_with_deposit(
            &contract,
            &relayer,
            "admit_final_funding",
            admission(alice.address(), payout, &linked),
            ZNN,
            fee(),
        )
        .assert_error(&VaultError::FundingAlreadyAdmitted);
    domain
        .call_with_deposit(
            &contract,
            &alice,
            "register",
            (hash("funding_txid"), 0u32, payout, hash("recipient")),
            ZNN,
            U256::from(payout),
        )
        .assert_success();
}

#[test]
fn a_held_refund_is_replaced_by_a_fee_bumped_refund() {
    let mut domain = domain();
    let contract = deploy(&mut domain);
    let alice = domain.account(0xA1);
    let relayer = domain.account(0xC3);
    let (txid, amount) = admitted_and_registered(&mut domain, &contract);
    let record = bytes("record");
    domain
        .call(
            &contract,
            &alice,
            "record_bitcoin_refund",
            (txid, 0u32, record.as_slice()),
        )
        .assert_success();
    let revision = outpoint_u64(&mut domain, &contract, 0x0b, txid);
    // Only a held refund can be replaced.
    let replace = bytes("replace");
    domain
        .call(
            &contract,
            &relayer,
            "replace_bitcoin_refund",
            (txid, 0u32, revision, replace.as_slice()),
        )
        .assert_error(&VaultError::RefundAnchorMustBeHeld);

    // A heavier branch drops block 10 and confirms a fee-bumped refund of
    // the same output at 11.
    let hold = bytes("replace_hold");
    domain
        .call(
            &contract,
            &relayer,
            "hold_bitcoin_refund",
            (txid, 0u32, revision, hold.as_slice()),
        )
        .assert_success();
    let revision = outpoint_u64(&mut domain, &contract, 0x0b, txid);
    // A re-anchor needs the recorded txid, which that branch cannot hold.
    let delivery = bytes("replace_delivery");
    domain
        .call(
            &contract,
            &relayer,
            "reanchor_bitcoin_refund",
            (txid, 0u32, revision, delivery.as_slice()),
        )
        .assert_error(&VaultError::InvalidBitcoinRefund);
    let receipt = domain.call(
        &contract,
        &relayer,
        "replace_bitcoin_refund",
        (txid, 0u32, revision, replace.as_slice()),
    );
    report("replace_bitcoin_refund", replace.len(), &receipt);
    assert_eq!(
        outpoint_leaf(&mut domain, &contract, 0x08, txid),
        Some(bytes("replacement_txid"))
    );
    let block = hash("replacement_block");
    assert_eq!(
        outpoint_leaf(&mut domain, &contract, 0x0a, txid),
        Some(block.to_bytes().to_vec())
    );
    // The refund stays recorded, so recording another one still fails.
    domain
        .call(
            &contract,
            &alice,
            "record_bitcoin_refund",
            (txid, 0u32, replace.as_slice()),
        )
        .assert_error(&VaultError::RefundAlreadyRecorded);

    let revision = outpoint_u64(&mut domain, &contract, 0x0b, txid);
    domain
        .call(
            &contract,
            &alice,
            "claim_refund",
            (txid, 0u32, block, revision),
        )
        .assert_success();
    let claim_input = outpoint_u64(&mut domain, &contract, 0x09, txid);
    at_momentum(&mut domain, DELIVERY_DELAY);
    let receipt = domain.call(
        &contract,
        &relayer,
        "approve_refund_delivery",
        (txid, 0u32, claim_input, delivery.as_slice()),
    );
    receipt.assert_success();
    assert_eq!(receipt.outbox.len(), 1);
    assert_eq!(receipt.outbox[0].recipient, alice.address());
    assert_eq!(receipt.outbox[0].amount, amount);
}

#[test]
fn a_hold_cancels_a_claim_and_the_replacement_is_claimed_again() {
    let mut domain = domain();
    let contract = deploy(&mut domain);
    let alice = domain.account(0xA1);
    let relayer = domain.account(0xC3);
    let (txid, amount) = admitted_and_registered(&mut domain, &contract);
    let record = bytes("record");
    domain
        .call(
            &contract,
            &alice,
            "record_bitcoin_refund",
            (txid, 0u32, record.as_slice()),
        )
        .assert_success();
    let revision = outpoint_u64(&mut domain, &contract, 0x0b, txid);
    domain
        .call(
            &contract,
            &alice,
            "claim_refund",
            (txid, 0u32, hash("refund_block"), revision),
        )
        .assert_success();
    let cancelled = outpoint_u64(&mut domain, &contract, 0x09, txid);

    // After the claim, a heavier branch drops block 10 and confirms a
    // fee-bumped refund at 11. Its hold cancels the claim.
    let hold = bytes("replace_hold");
    domain
        .call(
            &contract,
            &relayer,
            "hold_bitcoin_refund",
            (txid, 0u32, revision, hold.as_slice()),
        )
        .assert_success();
    assert_eq!(outpoint_leaf(&mut domain, &contract, 0x09, txid), None);
    let revision = outpoint_u64(&mut domain, &contract, 0x0b, txid);
    let replace = bytes("replace");
    domain
        .call(
            &contract,
            &relayer,
            "replace_bitcoin_refund",
            (txid, 0u32, revision, replace.as_slice()),
        )
        .assert_success();

    // The cancelled claim delivers nothing, even after its delay.
    at_momentum(&mut domain, DELIVERY_DELAY);
    let delivery = bytes("replace_delivery");
    domain
        .call(
            &contract,
            &relayer,
            "approve_refund_delivery",
            (txid, 0u32, cancelled, delivery.as_slice()),
        )
        .assert_error(&VaultError::RefundClaimMismatch);
    // The owner claims the replacement, whose delivery waits a full delay.
    let revision = outpoint_u64(&mut domain, &contract, 0x0b, txid);
    domain
        .call(
            &contract,
            &alice,
            "claim_refund",
            (txid, 0u32, hash("replacement_block"), revision),
        )
        .assert_success();
    let claim_input = outpoint_u64(&mut domain, &contract, 0x09, txid);
    domain
        .call(
            &contract,
            &relayer,
            "approve_refund_delivery",
            (txid, 0u32, claim_input, delivery.as_slice()),
        )
        .assert_error(&VaultError::DeliveryTooEarly);
    at_momentum(&mut domain, 2 * DELIVERY_DELAY);
    let receipt = domain.call(
        &contract,
        &relayer,
        "approve_refund_delivery",
        (txid, 0u32, claim_input, delivery.as_slice()),
    );
    receipt.assert_success();
    assert_eq!(receipt.outbox.len(), 1);
    assert_eq!(receipt.outbox[0].recipient, alice.address());
    assert_eq!(receipt.outbox[0].amount, amount);
    // No anchor goes on hold after the delivery.
    domain
        .call(
            &contract,
            &relayer,
            "hold_bitcoin_refund",
            (txid, 0u32, revision, hold.as_slice()),
        )
        .assert_error(&VaultError::RefundDeliveryExists);
}

#[test]
fn an_admission_can_be_paid_for_beforehand() {
    // Settlement takes no deposit with a call in chunks. Its caller pays
    // first then. Only an admission by the same caller uses the payment, and
    // only once it succeeds. This one is over as many headers as the vault
    // takes, beside the largest coinbase that a proof can name. The runtime
    // writes such a payload over the start of the module's memory, where it
    // must not reach the module's constants.
    let (headers, proof) = parts("admit");
    let sized = |at: usize| (at + 2, usize::from(u16::from_be_bytes([proof[at], proof[at + 1]])));
    let (coinbase, length) = sized(9 + 64 * usize::from(proof[8]));
    let (funding, length) = sized(coinbase + length);
    let funding = &proof[funding..funding + length];
    let (mined, proof) = mine_beside(&heights(&headers, 1, 3), funding, usize::from(u16::MAX));
    let public = extend(&mined, REACH as u32 - 4);
    let evidence = evidence(&public, &proof);
    assert!(evidence.len() > 80_000);
    let payout: u64 = field("payout_sats").parse().unwrap();
    for times in [1u64, 2] {
        let mut domain = domain();
        domain.set_plasma_limit(2 * LONG_CALL);
        let contract = deploy(&mut domain);
        let alice = domain.account(0xA1);
        let relayer = domain.account(0xC3);
        let other = domain.account(0xD4);
        let paid = |domain: &mut TestDomain, account: &Account| {
            let key = sha3_256(&[&[0x25], &account.caller().to_bytes()]);
            domain
                .storage(&contract, &key)
                .map(|value| u64::from_be_bytes(value.try_into().unwrap()))
        };
        domain
            .call(&contract, &relayer, "prepay_admission", ())
            .assert_error(&VaultError::MissingDeposit);
        domain
            .call_with_deposit(&contract, &relayer, "prepay_admission", (), QSR, fee())
            .assert_error(&VaultError::AdmissionFee);
        for count in 1..=times {
            let receipt = domain.call_with_deposit(&contract, &relayer, "prepay_admission", (), ZNN, fee());
            receipt.assert_success();
            assert_eq!(receipt.claimed_deposit, fee());
            assert_eq!(paid(&mut domain, &relayer), Some(count));
        }
        let admit = |domain: &mut TestDomain, account: &Account, payout: u64| {
            let terms = admission(alice.address(), payout, &evidence);
            domain.call(&contract, account, "admit_funding", terms)
        };
        admit(&mut domain, &other, payout).assert_error(&VaultError::MissingDeposit);
        admit(&mut domain, &relayer, payout + 1).assert_error(&bitcoin(FUNDING_MISMATCH));
        assert_eq!(paid(&mut domain, &relayer), Some(times));
        let receipt = admit(&mut domain, &relayer, payout);
        if times == 1 {
            report("admit_funding, 370 headers, largest coinbase", evidence.len(), &receipt);
        }
        receipt.assert_success();
        assert_eq!(receipt.claimed_deposit, U256::ZERO);
        let left = (times > 1).then_some(times - 1);
        assert_eq!(paid(&mut domain, &relayer), left);
        let again = if times == 1 { VaultError::MissingDeposit } else { VaultError::FundingAlreadyAdmitted };
        admit(&mut domain, &relayer, payout).assert_error(&again);
        assert_eq!(paid(&mut domain, &relayer), left);
    }
}

#[test]
fn a_claim_that_was_not_delivered_in_time_is_made_again() {
    // A claim's delay can run out while nobody could answer, so no delivery
    // comes `CLAIM_LIFE` after it, and the owner's new claim waits a whole
    // delay again. A claim that can still be delivered cannot be made again,
    // nor can one after the delivery.
    let mut domain = domain();
    let contract = deploy(&mut domain);
    let alice = domain.account(0xA1);
    let relayer = domain.account(0xC3);
    let (txid, _) = admitted_and_registered(&mut domain, &contract);
    let record = bytes("record");
    domain
        .call(&contract, &alice, "record_bitcoin_refund", (txid, 0u32, record.as_slice()))
        .assert_success();
    let revision = outpoint_u64(&mut domain, &contract, 0x0b, txid);
    let claim = |domain: &mut TestDomain| {
        let terms = (txid, 0u32, hash("refund_block"), revision);
        domain.call(&contract, &alice, "claim_refund", terms)
    };
    let delivery = bytes("stale");
    let deliver = |domain: &mut TestDomain, claimed: u64| {
        let terms = (txid, 0u32, claimed, delivery.as_slice());
        domain.call(&contract, &relayer, "approve_refund_delivery", terms)
    };
    claim(&mut domain).assert_success();
    let first = outpoint_u64(&mut domain, &contract, 0x09, txid);
    at_momentum(&mut domain, CLAIM_LIFE - 1);
    claim(&mut domain).assert_error(&VaultError::RefundAlreadyClaimed);
    at_momentum(&mut domain, CLAIM_LIFE);
    deliver(&mut domain, first).assert_error(&VaultError::ClaimExpired);
    claim(&mut domain).assert_success();
    let second = outpoint_u64(&mut domain, &contract, 0x09, txid);
    assert_ne!(first, second);
    at_momentum(&mut domain, CLAIM_LIFE + DELIVERY_DELAY - 1);
    deliver(&mut domain, second).assert_error(&VaultError::DeliveryTooEarly);
    at_momentum(&mut domain, 2 * CLAIM_LIFE - 1);
    deliver(&mut domain, first).assert_error(&VaultError::RefundClaimMismatch);
    deliver(&mut domain, second).assert_success();
    for momentum in [2 * CLAIM_LIFE - 1, 9 * CLAIM_LIFE] {
        at_momentum(&mut domain, momentum);
        claim(&mut domain).assert_error(&VaultError::RefundDeliveryExists);
    }
}

#[test]
fn a_heavier_chain_from_any_call_drops_a_proposal_it_does_not_hold() {
    let mut domain = domain();
    let contract = deploy(&mut domain);
    let miner = domain.account(0xD4);
    let relayer = domain.account(0xC3);
    let alice = domain.account(0xA1);
    let (branch, _) = parts("record");
    let shared = heights(&branch, 1, 8);
    // The private branch's tip is at 16, so it proposes its block 9.
    let private = fork(&shared, 8);
    let public = extend(&shared, 9);
    domain
        .call(
            &contract,
            &miner,
            "advance_checkpoint",
            (evidence(&private, &[]).as_slice(),),
        )
        .assert_success();
    // An admission over the heavier public chain makes it the best tip,
    // and the proposal that chain does not hold is gone.
    let (admit_headers, admit_proof) = parts("admit");
    assert_eq!(admit_headers, heights(&branch, 1, admit_headers.len() / 80));
    at_momentum(&mut domain, 5);
    let payout: u64 = field("payout_sats").parse().unwrap();
    let admit = evidence(&public, &admit_proof);
    domain
        .call_with_deposit(
            &contract,
            &relayer,
            "admit_funding",
            admission(alice.address(), payout, &admit),
            ZNN,
            fee(),
        )
        .assert_success();
    // A longer private branch cannot finalize it once the delay has passed.
    at_momentum(&mut domain, CHECKPOINT_DELAY);
    let longer = mine(&private, 2, 5_000);
    domain
        .call(
            &contract,
            &miner,
            "finalize_checkpoint",
            (evidence(&longer, &[]).as_slice(),),
        )
        .assert_error(&VaultError::NoPendingCheckpoint);
    // It must propose again and wait a full delay.
    domain
        .call(
            &contract,
            &miner,
            "advance_checkpoint",
            (evidence(&longer, &[]).as_slice(),),
        )
        .assert_success();
    domain
        .call(
            &contract,
            &miner,
            "finalize_checkpoint",
            (evidence(&longer, &[]).as_slice(),),
        )
        .assert_error(&VaultError::CheckpointTooEarly);
}

#[test]
fn a_heavier_chain_drops_only_the_proposals_it_does_not_hold() {
    let mut domain = domain();
    let contract = deploy(&mut domain);
    let miner = domain.account(0xD4);
    let relayer = domain.account(0xC3);
    let (branch, _) = parts("record");
    let shared = heights(&branch, 1, 8);
    let call = |domain: &mut TestDomain, account: &Account, method: &str, headers: &[u8]| {
        domain.call(
            &contract,
            account,
            method,
            (evidence(headers, &[]).as_slice(),),
        )
    };
    // The public chain to 8 proposes block 1.
    call(&mut domain, &relayer, "advance_checkpoint", &shared).assert_success();
    // A miner's private branch to 17 holds block 1 and proposes its own
    // block 10 beside it.
    let private = fork(&shared, 9);
    at_momentum(&mut domain, 1);
    call(&mut domain, &miner, "advance_checkpoint", &private).assert_success();
    // The public chain to 18 is heavier and does not hold that block, so it
    // drops it and proposes its own block 11. Block 1 keeps waiting.
    let public = extend(&shared, 10);
    at_momentum(&mut domain, 2);
    call(&mut domain, &relayer, "advance_checkpoint", &public).assert_success();
    // Once both delays have passed, the private branch still holds block 1
    // but not block 11, the highest proposal whose delay has passed, and is
    // lighter than the best tip.
    at_momentum(&mut domain, 2 + CHECKPOINT_DELAY);
    call(&mut domain, &miner, "finalize_checkpoint", &private)
        .assert_error(&bitcoin(STALE_CHAIN));
    // The public chain's block 11 has waited out its own delay, so the
    // finalization stores it at once and no proposal is left.
    call(&mut domain, &relayer, "finalize_checkpoint", &public).assert_success();
    assert!(domain.storage(&contract, &[0x1a, 0, 0, 0, 11]).is_some());
    assert_eq!(domain.storage(&contract, &[0x1a, 0, 0, 0, 1]), None);
    call(&mut domain, &relayer, "finalize_checkpoint", &heights(&public, 12, 18))
        .assert_error(&VaultError::NoPendingCheckpoint);
}

#[test]
fn a_heavier_chain_drops_every_proposal_it_does_not_hold_with_its_leaves() {
    let mut domain = domain();
    let contract = deploy(&mut domain);
    let miner = domain.account(0xD4);
    let relayer = domain.account(0xC3);
    let (branch, _) = parts("record");
    let shared = heights(&branch, 1, 8);
    let call = |domain: &mut TestDomain, account: &Account, method: &str, headers: &[u8]| {
        domain.call(
            &contract,
            account,
            method,
            (evidence(headers, &[]).as_slice(),),
        )
    };
    call(&mut domain, &relayer, "advance_checkpoint", &shared).assert_success();
    // A private branch from block 8 to 48 proposes blocks 9, 17, 25, 33 and
    // 41 beside block 1.
    let private = fork(&shared, 40);
    for (momentum, tip) in [16usize, 24, 32, 40, 48].into_iter().enumerate() {
        at_momentum(&mut domain, 1 + momentum as u64);
        call(&mut domain, &miner, "advance_checkpoint", &private[..80 * tip]).assert_success();
    }
    assert_eq!(
        proposed(&mut domain, &contract),
        1 | 1 << 8 | 1 << 16 | 1 << 24 | 1 << 32 | 1 << 40
    );
    // The heavier public chain to 49 drops all five with their leaves and
    // proposes its own block 42.
    at_momentum(&mut domain, 6);
    let public = extend(&shared, 41);
    let drop = evidence(&public, &[]);
    let receipt = domain.call(&contract, &relayer, "advance_checkpoint", (drop.as_slice(),));
    report("advance_checkpoint, dropping five", drop.len(), &receipt);
    receipt.assert_success();
    assert_eq!(proposed(&mut domain, &contract), 1 | 1 << 41);
    for height in [9, 17, 25, 33, 41] {
        assert_eq!(proposal_leaves(&mut domain, &contract, height), (false, false));
    }
    assert_eq!(proposal_leaves(&mut domain, &contract, 1), (true, true));
    assert_eq!(proposal_leaves(&mut domain, &contract, 42), (true, true));
    // The private branch is lighter, and the finalization of block 42
    // passes block 1 and leaves no proposal.
    at_momentum(&mut domain, 6 + CHECKPOINT_DELAY);
    call(&mut domain, &miner, "finalize_checkpoint", &private)
        .assert_error(&bitcoin(STALE_CHAIN));
    call(&mut domain, &relayer, "finalize_checkpoint", &public).assert_success();
    assert!(domain.storage(&contract, &[0x1a, 0, 0, 0, 42]).is_some());
    assert_eq!(proposed(&mut domain, &contract), 0);
    assert_eq!(proposal_leaves(&mut domain, &contract, 1), (false, false));
    assert_eq!(proposal_leaves(&mut domain, &contract, 42), (false, false));
}

#[test]
fn a_heavier_chain_that_holds_every_proposal_is_presented_without_a_new_one() {
    let mut domain = domain();
    let contract = deploy(&mut domain);
    let miner = domain.account(0xD4);
    let relayer = domain.account(0xC3);
    let (branch, _) = parts("record");
    let trunk = extend(&heights(&branch, 1, 8), 4);
    let call = |domain: &mut TestDomain, account: &Account, method: &str, headers: &[u8]| {
        domain.call(
            &contract,
            account,
            method,
            (evidence(headers, &[]).as_slice(),),
        )
    };
    // The chain to 12 proposes block 5.
    call(&mut domain, &relayer, "advance_checkpoint", &trunk).assert_success();
    // A private branch to 15 holds it and has no block that the vault takes
    // beside it, since block 8 lies only 3 above. Its tip still becomes the
    // best, as a forged refund's record would make it.
    let private = fork(&trunk, 3);
    at_momentum(&mut domain, 1);
    call(&mut domain, &miner, "advance_checkpoint", &private).assert_success();
    assert_eq!(proposed(&mut domain, &contract), 1 << 4);
    // The public chain to 16 is heavier, holds block 5 and has no block that
    // the vault takes either. Its advance still makes it the best tip, so
    // the private branch no longer passes fork choice.
    let public = extend(&trunk, 4);
    at_momentum(&mut domain, 2);
    call(&mut domain, &relayer, "advance_checkpoint", &public).assert_success();
    assert_eq!(proposed(&mut domain, &contract), 1 << 4);
    call(&mut domain, &miner, "advance_checkpoint", &private)
        .assert_error(&bitcoin(STALE_CHAIN));
    // The same chain again records nothing new and is refused.
    call(&mut domain, &relayer, "advance_checkpoint", &public)
        .assert_error(&VaultError::CheckpointPending);
    at_momentum(&mut domain, CHECKPOINT_DELAY);
    call(&mut domain, &relayer, "finalize_checkpoint", &public).assert_success();
    assert!(domain.storage(&contract, &[0x1a, 0, 0, 0, 5]).is_some());
}

#[test]
fn a_chain_may_be_longer_than_one_send_carries() {
    // Settlement takes up to 185 headers in one send and a longer call in
    // chunks, which the contract sees as one payload. The dearest calls,
    // over as many headers as the vault takes, fit `LONG_CALL`, and one
    // header more is refused.
    let (branch, _) = parts("record");
    let public = extend(&heights(&branch, 1, 8), REACH as u32 - 7);
    for long in [ONE_SEND, REACH] {
        let mut domain = domain();
        domain.set_plasma_limit(LONG_CALL);
        let contract = deploy(&mut domain);
        let relayer = domain.account(0xC3);
        let call = |domain: &mut TestDomain, method: &str, tip: usize| {
            let evidence = evidence(&heights(&public, 1, tip), &[]);
            let receipt = domain.call(&contract, &relayer, method, (evidence.as_slice(),));
            (receipt, evidence.len())
        };
        // Blocks 1, 9, 17, 25, 33 and 41 wait, and the advance over all the
        // headers proposes the full move of 48 beside them.
        for (momentum, tip) in [8usize, 16, 24, 32, 40, 48].into_iter().enumerate() {
            at_momentum(&mut domain, momentum as u64);
            call(&mut domain, "advance_checkpoint", tip).0.assert_success();
        }
        at_momentum(&mut domain, 6);
        let (receipt, bytes) = call(&mut domain, "advance_checkpoint", long);
        assert_eq!(bytes + 8 > 8_192, long > ONE_SEND);
        report(&std::format!("advance_checkpoint, {long} headers"), bytes, &receipt);
        receipt.assert_success();
        assert_eq!(
            proposed(&mut domain, &contract),
            1 | 1 << 8 | 1 << 16 | 1 << 24 | 1 << 32 | 1 << 40 | 1 << 47
        );
        // One finalization over the same headers passes all seven.
        at_momentum(&mut domain, 6 + CHECKPOINT_DELAY);
        let (receipt, bytes) = call(&mut domain, "finalize_checkpoint", long);
        report(&std::format!("finalize_checkpoint, {long} headers, passing seven"), bytes, &receipt);
        receipt.assert_success();
        assert!(domain.storage(&contract, &[0x1a, 0, 0, 0, 48]).is_some());
        assert_eq!(proposed(&mut domain, &contract), 0);
    }
    let mut domain = domain();
    domain.set_plasma_limit(2 * LONG_CALL);
    let contract = deploy(&mut domain);
    let relayer = domain.account(0xC3);
    let evidence = evidence(&public, &[]);
    domain
        .call(&contract, &relayer, "present_chain", (evidence.as_slice(),))
        .assert_error(&bitcoin(MALFORMED));
}

#[test]
fn a_tie_at_the_edge_does_not_stop_the_checkpoint() {
    // A miner's block at the edge, `REACH` blocks above the checkpoint, only
    // ties the public chain there, and no call reaches a heavier public tip.
    let mut domain = domain();
    domain.set_plasma_limit(LONG_CALL);
    let contract = deploy(&mut domain);
    let miner = domain.account(0xD4);
    let relayer = domain.account(0xC3);
    let (branch, _) = parts("record");
    let public = extend(&heights(&branch, 1, 8), REACH as u32 + 40);
    let private = fork(&heights(&public, 1, REACH - 7), 7);
    let call = |domain: &mut TestDomain, account: &Account, method: &str, headers: &[u8]| {
        let evidence = evidence(headers, &[]);
        let receipt = domain.call(&contract, account, method, (evidence.as_slice(),));
        (receipt, evidence.len())
    };
    // The miner's advance proposes the full move, block 48, which both
    // chains hold.
    call(&mut domain, &miner, "advance_checkpoint", &private).0.assert_success();
    assert_eq!(proposed(&mut domain, &contract), 1 << 47);
    at_momentum(&mut domain, 1);
    call(&mut domain, &relayer, "advance_checkpoint", &heights(&public, 1, REACH))
        .0
        .assert_error(&bitcoin(EQUAL_WORK_FORK));
    call(&mut domain, &relayer, "finalize_checkpoint", &heights(&public, 1, REACH))
        .0
        .assert_error(&VaultError::CheckpointTooEarly);
    // Once its delay has passed, a chain that holds the proposal finalizes
    // it without outweighing the miner's tip, and one that does not reach
    // it cannot. The headers up to the proposal suffice, and the best tip
    // stays the miner's.
    at_momentum(&mut domain, CHECKPOINT_DELAY);
    call(&mut domain, &relayer, "finalize_checkpoint", &heights(&public, 1, 40))
        .0
        .assert_error(&bitcoin(STALE_CHAIN));
    let best = domain.storage(&contract, &[0x13]);
    let (receipt, bytes) = call(&mut domain, &relayer, "finalize_checkpoint", &heights(&public, 1, 48));
    report("finalize_checkpoint, 48 headers, without fork choice", bytes, &receipt);
    receipt.assert_success();
    assert_eq!(domain.storage(&contract, &[0x13]), best);
    assert!(domain.storage(&contract, &[0x1a, 0, 0, 0, 48]).is_some());
    assert_eq!(proposed(&mut domain, &contract), 0);
    // A call now reaches 48 blocks higher, and the public chain outweighs
    // the tie.
    call(&mut domain, &relayer, "advance_checkpoint", &heights(&public, 49, REACH + 48))
        .0
        .assert_success();
    assert_eq!(proposed(&mut domain, &contract), 1 << 47);
    call(&mut domain, &miner, "advance_checkpoint", &heights(&private, 49, REACH))
        .0
        .assert_error(&bitcoin(STALE_CHAIN));
}

/// The vault's checkpoint height once a finalization has stored one.
fn checkpoint_height(domain: &mut TestDomain, contract: &Contract) -> Option<u32> {
    let fields = domain.storage(contract, &[0x12])?;
    Some(u32::from_be_bytes(fields[..4].try_into().unwrap()))
}

#[test]
fn a_finalization_that_comes_too_late_starts_a_second_delay() {
    // A miner proposes a block of its own branch just before nobody can call
    // the vault for a while, and calls first afterwards. A finalization that
    // comes `PROPOSAL_LIFE` after the proposal moves nothing, and relayers
    // get a whole delay to answer. One that comes sooner stores the block,
    // so the vault does not guard against a pause that ends that soon.
    let (branch, _) = parts("record");
    let shared = heights(&branch, 1, 8);
    let private = fork(&shared, 8);
    let public = extend(&shared, 12);
    for life in [PROPOSAL_LIFE - 1, PROPOSAL_LIFE] {
        let mut domain = domain();
        let contract = deploy(&mut domain);
        let miner = domain.account(0xD4);
        let relayer = domain.account(0xC3);
        let call = |domain: &mut TestDomain, account: &Account, method: &str, headers: &[u8]| {
            let evidence = evidence(headers, &[]);
            domain.call(&contract, account, method, (evidence.as_slice(),))
        };
        call(&mut domain, &miner, "advance_checkpoint", &private).assert_success();
        at_momentum(&mut domain, life);
        let receipt = call(&mut domain, &miner, "finalize_checkpoint", &private);
        receipt.assert_success();
        if life < PROPOSAL_LIFE {
            assert_eq!(checkpoint_height(&mut domain, &contract), Some(9));
            continue;
        }
        let bytes = evidence(&private, &[]).len();
        report("finalize_checkpoint, starting a second delay", bytes, &receipt);
        assert_eq!(checkpoint_height(&mut domain, &contract), None);
        assert_eq!(proposed(&mut domain, &contract), 1 << 8);
        at_momentum(&mut domain, life + CHECKPOINT_DELAY - 1);
        call(&mut domain, &miner, "finalize_checkpoint", &private)
            .assert_error(&VaultError::CheckpointTooEarly);
        // The public chain to 20 drops block 9 and proposes its own block
        // 13, which waits out its own delay.
        call(&mut domain, &relayer, "advance_checkpoint", &public).assert_success();
        assert_eq!(proposed(&mut domain, &contract), 1 << 12);
        at_momentum(&mut domain, life + CHECKPOINT_DELAY);
        call(&mut domain, &miner, "finalize_checkpoint", &private)
            .assert_error(&VaultError::CheckpointTooEarly);
        at_momentum(&mut domain, life + 2 * CHECKPOINT_DELAY - 1);
        call(&mut domain, &relayer, "finalize_checkpoint", &public).assert_success();
        assert_eq!(checkpoint_height(&mut domain, &contract), Some(13));
    }
}

#[test]
fn a_late_proposal_becomes_the_checkpoint_after_a_second_delay() {
    // Nobody disturbs, and the relayer was away. A second delay lasts as the
    // first one does, and a finalization after its end starts another.
    let mut domain = domain();
    let contract = deploy(&mut domain);
    let relayer = domain.account(0xC3);
    let (branch, _) = parts("record");
    let public = extend(&heights(&branch, 1, 8), 40);
    let call = |domain: &mut TestDomain, method: &str, headers: &[u8]| {
        let evidence = evidence(headers, &[]);
        domain.call(&contract, &relayer, method, (evidence.as_slice(),))
    };
    let start = PROPOSAL_LIFE + 5;
    call(&mut domain, "advance_checkpoint", &heights(&public, 1, 16)).assert_success();
    for second in [start, start + PROPOSAL_LIFE] {
        at_momentum(&mut domain, second);
        call(&mut domain, "finalize_checkpoint", &heights(&public, 1, 16)).assert_success();
        at_momentum(&mut domain, second + CHECKPOINT_DELAY - 1);
        call(&mut domain, "finalize_checkpoint", &heights(&public, 1, 16))
            .assert_error(&VaultError::CheckpointTooEarly);
        assert_eq!(checkpoint_height(&mut domain, &contract), None);
    }
    let end = start + 2 * PROPOSAL_LIFE - 1;
    at_momentum(&mut domain, end);
    call(&mut domain, "finalize_checkpoint", &heights(&public, 1, 16)).assert_success();
    assert_eq!(checkpoint_height(&mut domain, &contract), Some(9));

    // A younger proposal beside a late one waits out its own delay alone and
    // passes the late one.
    call(&mut domain, "advance_checkpoint", &heights(&public, 10, 24)).assert_success();
    let younger = end + PROPOSAL_LIFE - CHECKPOINT_DELAY + 1;
    at_momentum(&mut domain, younger);
    call(&mut domain, "advance_checkpoint", &heights(&public, 10, 40)).assert_success();
    assert_eq!(proposed(&mut domain, &contract), 1 << 7 | 1 << 23);
    at_momentum(&mut domain, younger + CHECKPOINT_DELAY - 1);
    call(&mut domain, "finalize_checkpoint", &heights(&public, 10, 40)).assert_success();
    assert_eq!(checkpoint_height(&mut domain, &contract), Some(9));
    at_momentum(&mut domain, younger + CHECKPOINT_DELAY);
    call(&mut domain, "finalize_checkpoint", &heights(&public, 10, 40)).assert_success();
    assert_eq!(checkpoint_height(&mut domain, &contract), Some(33));
    assert_eq!(proposed(&mut domain, &contract), 0);
}

#[test]
fn a_late_proposal_does_not_wait_at_the_edge() {
    // The public chain's block 20 waits when a long pause begins. A miner
    // builds a branch meanwhile that forks above it and reaches the edge,
    // where the public chain only ties it. The miner calls first: it starts
    // a second delay for block 20 and proposes the full move of its own
    // branch. The public chain reaches the edge too, so it still finalizes
    // block 20 at once, a call reaches higher, and the miner's block does
    // not become the checkpoint.
    let mut domain = domain();
    domain.set_plasma_limit(LONG_CALL);
    let contract = deploy(&mut domain);
    let miner = domain.account(0xD4);
    let relayer = domain.account(0xC3);
    let (branch, _) = parts("record");
    let public = extend(&heights(&branch, 1, 8), REACH as u32 + 40);
    let private = fork(&heights(&public, 1, 30), REACH as u32 - 30);
    let call = |domain: &mut TestDomain, account: &Account, method: &str, headers: &[u8]| {
        let evidence = evidence(headers, &[]);
        domain.call(&contract, account, method, (evidence.as_slice(),))
    };
    call(&mut domain, &relayer, "advance_checkpoint", &heights(&public, 1, 27)).assert_success();
    at_momentum(&mut domain, 10 * PROPOSAL_LIFE);
    call(&mut domain, &miner, "finalize_checkpoint", &heights(&public, 1, 27)).assert_success();
    call(&mut domain, &miner, "advance_checkpoint", &private).assert_success();
    assert_eq!(proposed(&mut domain, &contract), 1 << 19 | 1 << 47);
    at_momentum(&mut domain, 10 * PROPOSAL_LIFE + 1);
    call(&mut domain, &relayer, "advance_checkpoint", &heights(&public, 1, REACH))
        .assert_error(&bitcoin(EQUAL_WORK_FORK));
    // Fewer headers could leave out a heavier chain, so they wait.
    call(&mut domain, &relayer, "finalize_checkpoint", &heights(&public, 1, REACH - 1))
        .assert_error(&VaultError::CheckpointTooEarly);
    call(&mut domain, &relayer, "finalize_checkpoint", &heights(&public, 1, REACH)).assert_success();
    assert_eq!(checkpoint_height(&mut domain, &contract), Some(20));
    call(&mut domain, &relayer, "advance_checkpoint", &heights(&public, 21, REACH + 20)).assert_success();
    assert_eq!(proposed(&mut domain, &contract), 1 << 47);
    at_momentum(&mut domain, 10 * PROPOSAL_LIFE + CHECKPOINT_DELAY);
    call(&mut domain, &miner, "finalize_checkpoint", &heights(&private, 21, REACH))
        .assert_error(&VaultError::CheckpointTooEarly);
}

#[test]
fn a_tip_near_the_edge_proposes_a_checkpoint_from_any_call() {
    // A refund's record that makes a best tip a full move of 48 blocks below
    // the edge or higher, with no proposal waiting, proposes the block that
    // an advance over its chain would, here the full move. One tip lower, it
    // proposes nothing.
    let near = REACH - 48;
    let (record_headers, record_proof) = parts("record");
    let recorded = record_headers.len() / 80;
    let public = extend(&record_headers, (near - recorded) as u32);
    for (tip, bits) in [(near - 1, 0), (near, 1 << 47)] {
        let mut domain = domain();
        domain.set_plasma_limit(LONG_CALL);
        let contract = deploy(&mut domain);
        let alice = domain.account(0xA1);
        let (txid, _) = admitted_and_registered(&mut domain, &contract);
        assert_eq!(proposed(&mut domain, &contract), 0);
        let evidence = evidence(&heights(&public, 1, tip), &record_proof);
        let call = (txid, 0u32, evidence.as_slice());
        let receipt = domain.call(&contract, &alice, "record_bitcoin_refund", call);
        receipt.assert_success();
        if tip == near {
            let label = std::format!("record_bitcoin_refund, {near} headers, proposing block 48");
            report(&label, evidence.len(), &receipt);
        }
        assert_eq!(proposed(&mut domain, &contract), bits);
        assert_eq!(proposal_leaves(&mut domain, &contract, 48), (bits != 0, bits != 0));
        // A chain presented alone proposes the same block, so a competing
        // block at the edge, presented alone, cannot leave the public chain
        // tied with nothing to finalize.
        let mut alone = self::domain();
        alone.set_plasma_limit(LONG_CALL);
        let contract = deploy(&mut alone);
        let relayer = alone.account(0xC3);
        let headers = self::evidence(&heights(&public, 1, tip), &[]);
        alone
            .call(&contract, &relayer, "present_chain", (headers.as_slice(),))
            .assert_success();
        assert_eq!(proposed(&mut alone, &contract), bits);
    }
}

#[test]
fn a_held_refund_is_replaced_below_the_checkpoint() {
    let mut domain = domain();
    let contract = deploy(&mut domain);
    let alice = domain.account(0xA1);
    let relayer = domain.account(0xC3);
    let (txid, amount) = admitted_and_registered(&mut domain, &contract);
    let record = bytes("record");
    domain
        .call(
            &contract,
            &alice,
            "record_bitcoin_refund",
            (txid, 0u32, record.as_slice()),
        )
        .assert_success();
    let revision = outpoint_u64(&mut domain, &contract, 0x0b, txid);
    let hold = bytes("replace_hold");
    domain
        .call(
            &contract,
            &relayer,
            "hold_bitcoin_refund",
            (txid, 0u32, revision, hold.as_slice()),
        )
        .assert_success();

    // An advance along the branch to 24 puts the checkpoint at 17, past the
    // fee-bumped refund at 11.
    let headers = bytes("replacement_headers");
    advance(&mut domain, &contract, &evidence(&headers, &[]), 0);
    let revision = outpoint_u64(&mut domain, &contract, 0x0b, txid);
    let linked = final_evidence(17, &heights(&headers, 11, 17), &bytes("replace_witness"));
    let receipt = domain.call(
        &contract,
        &relayer,
        "replace_final_bitcoin_refund",
        (txid, 0u32, revision, linked.as_slice()),
    );
    report("replace_final_bitcoin_refund", linked.len(), &receipt);
    let block = hash("replacement_block");
    assert_eq!(
        outpoint_leaf(&mut domain, &contract, 0x0a, txid),
        Some(block.to_bytes().to_vec())
    );

    let revision = outpoint_u64(&mut domain, &contract, 0x0b, txid);
    domain
        .call(
            &contract,
            &alice,
            "claim_refund",
            (txid, 0u32, block, revision),
        )
        .assert_success();
    let claim_input = outpoint_u64(&mut domain, &contract, 0x09, txid);
    at_momentum(&mut domain, CHECKPOINT_DELAY + DELIVERY_DELAY);
    let delivery = final_evidence(17, &heights(&headers, 11, 17), &bytes("replace_proof"));
    let receipt = domain.call(
        &contract,
        &relayer,
        "approve_final_refund_delivery",
        (txid, 0u32, claim_input, delivery.as_slice()),
    );
    receipt.assert_success();
    assert_eq!(receipt.outbox[0].amount, amount);
}
