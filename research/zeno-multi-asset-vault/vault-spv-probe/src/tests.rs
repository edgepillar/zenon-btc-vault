//! Runs the SPV replacements of the registrar calls on the pinned executor
//! and prints each call's gas. The evidence comes from `fixture.txt`, which
//! `vault-spv/tests/probe_fixture.rs` generates and checks.
extern crate std;

use std::vec::Vec;
use std::{format, println};

use sha2::{Digest, Sha256};
use zeno_contract::{AssetId, ContractId, Hash32, L1Address};
use zeno_testing::{Contract, Receipt, Status, TestDomain, U256, sha3_256};

use crate::probe::ProbeError;

const FIXTURE: &str = include_str!("../fixture.txt");

// vault-spv error indexes that `ProbeError::Bitcoin` carries.
const INSUFFICIENT_PROOF_OF_WORK: u8 = 3;
const STALE_CHAIN: u8 = 4;
const FUNDING_MISMATCH: u8 = 12;

fn field(name: &str) -> &'static str {
    FIXTURE
        .lines()
        .filter_map(|line| line.split_once(' '))
        .find_map(|(key, value)| (key == name).then_some(value))
        .unwrap_or_else(|| panic!("fixture field {name}"))
}

fn bytes(name: &str) -> Vec<u8> {
    let text = field(name);
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap())
        .collect()
}

fn hash(name: &str) -> Hash32 {
    Hash32::new(bytes(name).try_into().unwrap())
}

fn znn() -> AssetId {
    AssetId::from_zts([0x14, 0xe6, 0x63, 0x18, 0xc6, 0x31, 0x8c, 0x63, 0x18, 0xc6])
}

fn bitcoin(reason: u8) -> ProbeError {
    ProbeError::Bitcoin { reason }
}

fn report(label: &str, evidence: usize, receipt: &Receipt) {
    receipt.assert_success();
    println!(
        "GAS {label:<30} {:>10} gas {evidence:>6} evidence bytes",
        receipt.gas_used
    );
}

/// A u64 leaf of an outpoint map, such as a revision or the claim input.
fn outpoint_u64(domain: &mut TestDomain, contract: &Contract, namespace: u8, txid: Hash32) -> u64 {
    let key = sha3_256(&[&[namespace], &txid.to_bytes(), &0u32.to_be_bytes()]);
    let value = domain.storage(contract, &key).expect("stored leaf");
    u64::from_be_bytes(value.try_into().unwrap())
}

/// The probe finalizes its deployment at the input where the vault's
/// tests finalize theirs, so both get the contract ID that the fixture's
/// admission commitment binds: a start, up to 18 chunks of 15 KiB and the
/// finalize fit below it, and calls to a missing contract fill the rest.
const DEPLOY_INPUT: usize = 20;
const CHUNK_BYTES: usize = 15 * 1024;

fn probe(domain: &mut TestDomain) -> Contract {
    let alice = domain.account(0xA1);
    let path = format!(
        "{}/artifacts/vault_spv_probe.wasm",
        env!("CARGO_MANIFEST_DIR")
    );
    let chunks = std::fs::read(path).unwrap().len().div_ceil(CHUNK_BYTES);
    let missing = domain.contract_at(ContractId::new([0; 32]));
    for _ in 0..DEPLOY_INPUT - 2 - chunks {
        assert_eq!(
            domain.call_raw(&missing, &alice, &[], None).status,
            Status::ValidationFailed
        );
    }
    let contract = domain.deploy_immutable("vault_spv_probe", &alice);
    assert_eq!(
        contract.id().to_bytes(),
        hash("contract_id").to_bytes(),
        "the deployment did not finalize at input {DEPLOY_INPUT}"
    );
    let chain_id = domain
        .call(&contract, &alice, "context", ())
        .decode_return::<Hash32>();
    assert_eq!(chain_id, hash("chain_id"), "the harness chain ID moved");
    domain
        .buy_storage(&contract, &alice, 16_384)
        .assert_success();
    let checkpoint = bytes("checkpoint");
    domain
        .call(
            &contract,
            &alice,
            "set_checkpoint",
            (checkpoint.as_slice(),),
        )
        .assert_success();
    contract
}

#[test]
fn replaces_each_registrar_call_with_spv_evidence() {
    let mut domain = TestDomain::new();
    let contract = probe(&mut domain);
    let alice = domain.account(0xA1);
    let relayer = domain.account(0xB2);
    let floor = domain.call(&contract, &alice, "context", ());
    report("context (per-input floor)", 0, &floor);

    let txid = hash("funding_txid");
    let payout: u64 = field("payout_sats").parse().unwrap();
    let admit = bytes("admit");
    let terms = |depositor: L1Address| {
        (
            0u32,
            depositor,
            znn(),
            payout,
            hash("recipient"),
            hash("output_key"),
            hash("refund_key"),
            admit.as_slice(),
        )
    };
    // The funding transaction commits to the depositor, so a relayer may
    // submit the admission but cannot redirect it.
    domain
        .call(
            &contract,
            &relayer,
            "admit_funding",
            terms(relayer.address()),
        )
        .assert_error(&bitcoin(FUNDING_MISMATCH));
    let receipt = domain.call(&contract, &relayer, "admit_funding", terms(alice.address()));
    report("admit_funding", admit.len(), &receipt);
    domain
        .call(&contract, &relayer, "admit_funding", terms(alice.address()))
        .assert_error(&ProbeError::FundingAlreadyAdmitted);

    let record = bytes("record");
    let receipt = domain.call(
        &contract,
        &relayer,
        "record_bitcoin_refund",
        (txid, 0u32, record.as_slice()),
    );
    report("record_bitcoin_refund", record.len(), &receipt);

    // The chain that recorded the anchor cannot put it on hold.
    let stale = bytes("stale");
    let stale_headers = &stale[..2 + vault_spv::COMPACT_HEADER_SIZE
        * usize::from(u16::from_be_bytes([stale[0], stale[1]]))];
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

    // The heavier branch is now the best tip, so the original chain is
    // stale.
    let revision = outpoint_u64(&mut domain, &contract, 0x0b, txid);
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
    // A hold needs more work than the chain that anchored the refund.
    let revision = outpoint_u64(&mut domain, &contract, 0x0b, txid);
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
            &relayer,
            "claim_refund",
            (txid, 0u32, block, revision),
        )
        .assert_error(&ProbeError::UnknownVault);
    let claim = domain.call(
        &contract,
        &alice,
        "claim_refund",
        (txid, 0u32, block, revision),
    );
    report("claim_refund (no evidence)", 0, &claim);

    let claim_input = outpoint_u64(&mut domain, &contract, 0x09, txid);
    let receipt = domain.call(
        &contract,
        &relayer,
        "approve_refund_delivery",
        (txid, 0u32, claim_input, reanchor.as_slice()),
    );
    report("approve_refund_delivery", reanchor.len(), &receipt);
    assert_eq!(receipt.outbox.len(), 1);
    assert_eq!(receipt.outbox[0].recipient, alice.address());
    assert_eq!(receipt.outbox[0].amount, U256::from(payout));
    domain
        .call(
            &contract,
            &relayer,
            "approve_refund_delivery",
            (txid, 0u32, claim_input, reanchor.as_slice()),
        )
        .assert_error(&ProbeError::RefundDeliveryExists);

    let receipt = domain.call(
        &contract,
        &relayer,
        "advance_checkpoint",
        (hold.as_slice(),),
    );
    report("advance_checkpoint", hold.len(), &receipt);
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

/// Mines `count` regtest headers on the fixture checkpoint and returns
/// their compact records. Header-only calls never open a block, so the
/// Merkle roots are arbitrary.
fn headers(count: usize) -> Vec<u8> {
    let checkpoint = bytes("checkpoint");
    let mut prev: [u8; 32] = checkpoint[..32].try_into().unwrap();
    let mut time = u32::from_be_bytes(checkpoint[40..44].try_into().unwrap());
    let mut all = Vec::new();
    for height in 1..=count as u32 {
        time += 600;
        let mut header = Vec::with_capacity(80);
        header.extend(0x2000_0000u32.to_le_bytes());
        header.extend(prev);
        header.extend(Sha256::digest(height.to_le_bytes()));
        header.extend(time.to_le_bytes());
        header.extend(0x207f_ffffu32.to_le_bytes());
        header.extend(0u32.to_le_bytes());
        loop {
            let hash: [u8; 32] = Sha256::digest(Sha256::digest(&header)).into();
            // Below the regtest target 0x7fffff << 232.
            if hash[31] < 0x7f {
                prev = hash;
                break;
            }
            let nonce = u32::from_le_bytes(header[76..].try_into().unwrap()) + 1;
            header[76..].copy_from_slice(&nonce.to_le_bytes());
        }
        all.extend(vault_spv::compact_header(
            header.as_slice().try_into().unwrap(),
        ));
    }
    all
}

#[test]
fn header_cost_grows_linearly() {
    for count in [8usize, 16, 32, 64, 100] {
        let mut domain = TestDomain::new();
        let contract = probe(&mut domain);
        let relayer = domain.account(0xC3);
        let mut evidence = (count as u16).to_be_bytes().to_vec();
        evidence.extend(headers(count));
        let receipt = domain.call(
            &contract,
            &relayer,
            "advance_checkpoint",
            (evidence.as_slice(),),
        );
        report(
            &format!("advance_checkpoint {count} headers"),
            evidence.len(),
            &receipt,
        );
    }
}

#[test]
fn floor_of_the_registrar_backed_contract() {
    let mut domain = TestDomain::new();
    let alice = domain.account(0xA1);
    let contract = domain.deploy_immutable("multi_asset_vault", &alice);
    let receipt = domain.call(
        &contract,
        &alice,
        "admit_funding",
        (
            Hash32::new([3; 32]),
            0u32,
            alice.address(),
            znn(),
            1_000u64,
            Hash32::new([4; 32]),
        ),
    );
    // UnauthorizedRegistrar: the harness is neither the registrar nor the devnet.
    assert_eq!((receipt.status, receipt.abort_code), (Status::Revert, 9));
    println!(
        "GAS {:<30} {:>10} gas (refused at the registrar check)",
        "multi_asset_vault floor", receipt.gas_used
    );
}
