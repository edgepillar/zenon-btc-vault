//! Generates the call arguments of the gas probe and requires the committed
//! copy to match. Run with `UPDATE_PROBE_FIXTURE=1` after a change.

mod common;

use bitcoin::hashes::Hash;
use common::*;
use sha3::{Digest, Sha3_256};
use vault_spv::{ChainPoint, Network};

/// The SDK harness's chain ID, which the admission commitment binds. The
/// probe test checks it.
const CHAIN_ID: &str = "2ec4956003e8ee66d5b7776357eedc548c1410231e64cf072db91a46aa667ab9";
const RECIPIENT: [u8; 32] = [0x42; 32];
/// About as many transactions as a mainnet block, for a 12-level tree.
const FILLERS: u32 = 4_000;

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap())
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Account 0xA1 of the harness: a zero byte, then 19 bytes of 0xA1.
fn depositor() -> [u8; 20] {
    let mut address = [0xa1; 20];
    address[0] = 0;
    address
}

/// L1 ZNN in the SDK's 32-byte asset layout.
fn znn() -> [u8; 32] {
    let mut asset = [0; 32];
    asset[22..].copy_from_slice(&[0x14, 0xe6, 0x63, 0x18, 0xc6, 0x31, 0x8c, 0x63, 0x18, 0xc6]);
    asset
}

/// The probe's `admission_commitment` for vout 0.
fn admission_commitment(refund_key: [u8; 32]) -> [u8; 32] {
    let mut hash = Sha3_256::new_with_prefix(b"zenon-btc-vault/spv-admission/v1\0");
    hash.update(unhex(CHAIN_ID));
    hash.update(0u32.to_be_bytes());
    hash.update(depositor());
    hash.update(znn());
    hash.update(VAULT_SATS.to_be_bytes());
    hash.update(RECIPIENT);
    hash.update(refund_key);
    hash.update(CSV_DELAY.to_be_bytes());
    hash.finalize().into()
}

/// One call argument: header count, headers, then the proof.
fn evidence(headers: &[u8], proof: &[u8]) -> Vec<u8> {
    let mut bytes = ((headers.len() / 80) as u16).to_be_bytes().to_vec();
    bytes.extend(headers);
    bytes.extend(proof);
    bytes
}

fn generate() -> String {
    let vault = Vault::new();
    let funding = vault.funding(admission_commitment(vault.refund_key()));
    let refund = vault.refund(&funding);
    let mut chain = Chain::new();
    chain.mine_empty(3, 0);
    let mut block = fillers(0, 2_500);
    block.push(funding.clone());
    block.extend(fillers(2_500, FILLERS - 2_500));
    chain.mine(block, 0);
    chain.mine_empty(1, 0);
    // Admission at the earliest tip: the funding block and one descendant.
    let admit = evidence(
        &chain.headers_after(0),
        &tx_proof(&chain, funding.compute_txid()),
    );

    chain.mine_empty(4, 0);
    let mut block = fillers(10_000, 1_700);
    block.push(refund.clone());
    block.extend(fillers(11_700, FILLERS - 1_700));
    chain.mine(block, 0);
    chain.mine_empty(6, 0);
    assert_eq!(chain.locate(refund.compute_txid()), (10, 1_701));
    let record = evidence(
        &chain.headers_after(0),
        &encode_witness_proof(&chain, refund.compute_txid()),
    );

    // The observer's heavier branch replaces block 10 and reconfirms the
    // same signed refund at height 11.
    let mut branch = chain.truncated(9);
    branch.mine(fillers(20_000, FILLERS), 1);
    let mut block = fillers(30_000, 1_000);
    block.push(refund.clone());
    block.extend(fillers(31_000, FILLERS - 1_000));
    branch.mine(block, 1);
    branch.mine_empty(6, 1);
    assert_eq!(branch.locate(refund.compute_txid()), (11, 1_001));
    let hold = evidence(&branch.headers_after(0), &[]);
    let reanchor = evidence(
        &branch.headers_after(0),
        &tx_proof(&branch, refund.compute_txid()),
    );
    let stale = evidence(
        &chain.headers_after(0),
        &tx_proof(&chain, refund.compute_txid()),
    );

    let lines = [
        ("chain_id", CHAIN_ID.to_owned()),
        (
            "checkpoint",
            hex(&ChainPoint::genesis(Network::Regtest).to_bytes()),
        ),
        ("funding_txid", hex(&funding.compute_txid().to_byte_array())),
        ("payout_sats", VAULT_SATS.to_string()),
        ("recipient", hex(&RECIPIENT)),
        ("output_key", hex(&vault.output_key())),
        ("refund_key", hex(&vault.refund_key())),
        (
            "refund_block",
            hex(&chain.blocks[10].block_hash().to_byte_array()),
        ),
        (
            "reanchor_block",
            hex(&branch.blocks[11].block_hash().to_byte_array()),
        ),
        ("admit", hex(&admit)),
        ("record", hex(&record)),
        ("hold", hex(&hold)),
        ("reanchor", hex(&reanchor)),
        ("stale", hex(&stale)),
    ];
    lines
        .iter()
        .map(|(name, value)| format!("{name} {value}\n"))
        .collect()
}

#[test]
fn probe_fixture_is_current() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../vault-spv-probe/fixture.txt"
    );
    let generated = generate();
    if std::env::var_os("UPDATE_PROBE_FIXTURE").is_some() {
        std::fs::write(path, &generated).unwrap();
    }
    let committed = std::fs::read_to_string(path).unwrap_or_default();
    assert!(
        committed == generated,
        "regenerate with UPDATE_PROBE_FIXTURE=1"
    );
}
