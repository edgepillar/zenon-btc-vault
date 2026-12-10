//! Generates the call arguments of the gas probe and requires the committed
//! copy to match. Run with `UPDATE_PROBE_FIXTURE=1` after a change.

mod common;

use bitcoin::hashes::Hash;
use common::*;
use vault_spv::{ChainPoint, Network};

/// About as many transactions as a mainnet block, for a 12-level tree.
const FILLERS: u32 = 4_000;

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
