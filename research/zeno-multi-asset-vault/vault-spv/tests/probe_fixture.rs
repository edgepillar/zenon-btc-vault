//! Generates the call arguments of the gas probe and those of the vault on a light
//! client, and requires the committed copies to match. Run with `UPDATE_PROBE_FIXTURE=1` after a change.

mod common;

use bitcoin::consensus::encode::serialize;
use bitcoin::hashes::Hash;
use bitcoin::{Amount, ScriptBuf, TxOut};
use common::*;
use vault_spv::{ChainPoint, Network};

/// About as many transactions as a mainnet block, for a 12-level tree.
const FILLERS: u32 = 4_000;

fn generate(commitment: fn([u8; 32]) -> [u8; 32], more: &[(&str, String)]) -> String {
    let vault = Vault::new();
    let funding = vault.funding(commitment(vault.refund_key()));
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

    // Another heavier branch drops block 10 and confirms a fee-bumped
    // refund of the same output at 11, with a different txid. Thirteen
    // descendants let an advance put the checkpoint above it.
    let bumped = vault.refund_with_fee(&funding, 2 * REFUND_FEE);
    let mut replacement = chain.truncated(9);
    replacement.mine(fillers(40_000, FILLERS), 2);
    let mut block = fillers(50_000, 1_000);
    block.push(bumped.clone());
    block.extend(fillers(51_000, FILLERS - 1_000));
    replacement.mine(block, 2);
    replacement.mine_empty(13, 2);
    assert_eq!(replacement.locate(bumped.compute_txid()), (11, 1_001));
    let replace_hold = evidence(&replacement.headers_after(0), &[]);
    let replace = evidence(
        &replacement.headers_after(0),
        &encode_witness_proof(&replacement, bumped.compute_txid()),
    );
    let replace_delivery = evidence(
        &replacement.headers_after(0),
        &tx_proof(&replacement, bumped.compute_txid()),
    );

    // The refund once more, in a block whose proof is longer than any that a
    // sample of mainnet's blocks needs: 14 levels, and a coinbase that pays 41
    // miners. The sample's largest has 1,878 bytes.
    let mut large = chain.truncated(9);
    let mut block = fillers(60_000, 5_000);
    block.push(refund.clone());
    block.extend(fillers(65_000, 4_000));
    let miner = TxOut {
        value: Amount::from_sat(1_000_000),
        script_pubkey: ScriptBuf::from_bytes([&[0x51, 0x20][..], &[7; 32]].concat()),
    };
    large.mine_with_payouts(block, 3, &vec![miner; 41]);
    let coinbase = serialize(&strip(&large.tip().txdata[0])).len();
    assert!((1_878..1_950).contains(&coinbase), "{coinbase}");

    let lines = [
        ("chain_id", CHAIN_ID.to_owned()),
        ("contract_id", hex(&contract_id())),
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
        (
            "replacement_txid",
            hex(&bumped.compute_txid().to_byte_array()),
        ),
        (
            "replacement_block",
            hex(&replacement.blocks[11].block_hash().to_byte_array()),
        ),
        ("replacement_headers", hex(&replacement.headers_after(0))),
        ("replace_hold", hex(&replace_hold)),
        ("replace", hex(&replace)),
        ("replace_delivery", hex(&replace_delivery)),
        (
            "replace_witness",
            hex(&encode_witness_proof(&replacement, bumped.compute_txid())),
        ),
        (
            "replace_proof",
            hex(&tx_proof(&replacement, bumped.compute_txid())),
        ),
        // A proof with a witness that is no refund.
        (
            "funding_witness",
            hex(&encode_witness_proof(&chain, funding.compute_txid())),
        ),
        ("large_block", hex(&serialize(&large.tip().header))),
        (
            "large_refund",
            hex(&encode_witness_proof(&large, refund.compute_txid())),
        ),
    ];
    lines
        .iter()
        .chain(more)
        .map(|(name, value)| format!("{name} {value}\n"))
        .collect()
}

fn is_current(path: &str, generated: String) {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(path);
    if std::env::var_os("UPDATE_PROBE_FIXTURE").is_some() {
        std::fs::write(&path, &generated).unwrap();
    }
    let committed = std::fs::read_to_string(&path).unwrap_or_default();
    assert!(
        committed == generated,
        "regenerate with UPDATE_PROBE_FIXTURE=1"
    );
}

#[test]
fn probe_fixture_is_current() {
    let generated = generate(admission_commitment, &[]);
    is_current("../vault-spv-probe/fixture.txt", generated);
}

/// The same chains with a funding that commits to the terms of the vault on a
/// light client.
#[test]
fn the_light_vaults_fixture_is_current() {
    let deposit = [("deposit", LIGHT_DEPOSIT.to_string())];
    let generated = generate(light_commitment, &deposit);
    is_current("../contract-light-client/fixture.txt", generated);
}
