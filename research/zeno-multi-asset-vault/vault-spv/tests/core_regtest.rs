//! Checks the vault evidence against blocks that Bitcoin Core 32.1 mined and
//! validated, and generates the contract tests' arguments from them.
//!
//! `tests/regtest_vault_spv_core.py` at the repository root mines
//! `core-regtest.txt`, and the regtest workflow compares a fresh run with the
//! committed copy. Run with `UPDATE_CORE_FIXTURE=1` after a change to rewrite
//! the contract's `core-fixture.txt`.

mod common;

use bitcoin::blockdata::constants::genesis_block;
use bitcoin::consensus::encode::{deserialize, serialize};
use bitcoin::hashes::Hash;
use bitcoin::{Amount, Block, ScriptBuf, TxOut};
use common::*;
use vault_spv::{
    check_csv_refund, check_funding, ChainPoint, Depth, Error, FinalChain, FundingTerms,
    HeaderChain, Network, RefundTerms, TxProof, WitnessProof, U256,
};

const CHAIN: &str = include_str!("core-regtest.txt");
/// Block 1's coinbase matures at height 101, so the funding confirms at 102.
const FUNDING_HEIGHT: u32 = 102;
/// The first height at which the CSV leaf lets the refund confirm.
const REFUND_HEIGHT: u32 = FUNDING_HEIGHT + CSV_DELAY as u32;
const MAIN_TIP: u32 = 114;
/// The fork replaces block 108 and reconfirms the refund at 109.
const FORK_TIP: u32 = 120;

const FUNDING_DEPTH: Depth = Depth {
    confirmations: 2,
    minimum_work: U256::ZERO,
};
const REFUND_DEPTH: Depth = Depth {
    confirmations: 7,
    minimum_work: U256::ZERO,
};

fn lines(kind: &'static str) -> impl Iterator<Item = &'static str> {
    CHAIN
        .lines()
        .filter_map(move |line| line.strip_prefix(kind)?.strip_prefix(' '))
}

/// The main chain and the fork that replaces its block 108.
fn chains() -> (Chain, Chain) {
    let blocks = |kind| lines(kind).map(|hex| deserialize::<Block>(&unhex(hex)).unwrap());
    let mut main = Chain::new();
    main.blocks.extend(blocks("main"));
    let mut fork = main.truncated(REFUND_HEIGHT - 1);
    fork.blocks.extend(blocks("fork"));
    assert_eq!((main.height(), fork.height()), (MAIN_TIP, FORK_TIP));
    (main, fork)
}

/// Headers of blocks `from..=to`, as a final proof carries them.
fn headers(chain: &Chain, from: u32, to: u32) -> Vec<u8> {
    chain.blocks[from as usize..=to as usize]
        .iter()
        .flat_map(|block| serialize(&block.header))
        .collect()
}

fn block_hash(chain: &Chain, height: u32) -> [u8; 32] {
    chain.blocks[height as usize].block_hash().to_byte_array()
}

#[test]
fn bitcoin_core_mined_the_transactions_the_tests_build() {
    assert_eq!(lines("core").collect::<Vec<_>>(), ["/Satoshi:32.1.0/"]);
    let (main, fork) = chains();
    for chain in [&main, &fork] {
        assert_eq!(chain.blocks[0], genesis_block(bitcoin::Network::Regtest));
        for pair in chain.blocks.windows(2) {
            let block = &pair[1];
            assert_eq!(block.header.prev_blockhash, pair[0].block_hash());
            assert_eq!(block.header.bits.to_consensus(), REGTEST_BITS);
            block.header.validate_pow(block.header.target()).unwrap();
            assert!(block.check_merkle_root() && block.check_witness_commitment());
        }
    }

    // The funding spends a Core coinbase, so only its outputs are the vault's.
    let vault = Vault::new();
    let funding = &main.blocks[FUNDING_HEIGHT as usize].txdata[1];
    assert_eq!(
        funding.output[0],
        TxOut {
            value: Amount::from_sat(VAULT_SATS),
            script_pubkey: vault.script_pubkey.clone(),
        }
    );
    assert_eq!(
        funding.output[1].script_pubkey,
        ScriptBuf::new_op_return(admission_commitment(vault.refund_key()))
    );
    // The Python signer and rust-bitcoin with libsecp256k1 sign the same
    // refund, and Core accepted it at the first height its CSV leaf allows.
    let refund = vault.refund(funding);
    assert_eq!(main.locate(refund.compute_txid()), (REFUND_HEIGHT, 1));
    assert_eq!(main.blocks[REFUND_HEIGHT as usize].txdata[1], refund);
    assert_eq!(fork.locate(refund.compute_txid()), (REFUND_HEIGHT + 1, 1));
    assert_eq!(fork.blocks[REFUND_HEIGHT as usize + 1].txdata[1], refund);
    assert_eq!(fork.blocks[REFUND_HEIGHT as usize].txdata.len(), 1);
}

#[test]
fn the_verifier_accepts_the_bitcoin_core_chain() {
    let (main, fork) = chains();
    let vault = Vault::new();
    let genesis = ChainPoint::genesis(Network::Regtest);
    let main_headers = compact(&main.headers_after(0));
    let fork_headers = compact(&fork.headers_after(0));
    let main_chain =
        HeaderChain::verify(Network::Regtest, genesis, &main_headers, hashes()).unwrap();
    let fork_chain =
        HeaderChain::verify(Network::Regtest, genesis, &fork_headers, hashes()).unwrap();
    assert_eq!(main_chain.tip().hash, block_hash(&main, MAIN_TIP));
    assert_eq!(fork_chain.tip().hash, block_hash(&fork, FORK_TIP));
    assert_eq!(
        fork_chain.tip().chain_work,
        U256::from_u64(2 * u64::from(FORK_TIP + 1))
    );
    fork_chain
        .check_fork_choice(&main_chain.best_tip())
        .unwrap();
    assert_eq!(
        main_chain
            .check_fork_choice(&fork_chain.best_tip())
            .unwrap_err(),
        Error::StaleChain
    );

    let funding = main.blocks[FUNDING_HEIGHT as usize].txdata[1].clone();
    let txid = funding.compute_txid();
    let funding_proof = tx_proof(&main, txid);
    let inclusion = main_chain
        .verify_transaction(&FUNDING_DEPTH, &TxProof::decode(&funding_proof).unwrap())
        .unwrap();
    assert_eq!(
        (inclusion.height, inclusion.confirmations),
        (FUNDING_HEIGHT, MAIN_TIP - FUNDING_HEIGHT + 1)
    );
    check_funding(
        &inclusion.tx,
        &FundingTerms {
            vout: 0,
            value: VAULT_SATS,
            output_key: vault.output_key(),
            commitment: Some(admission_commitment(vault.refund_key())),
        },
    )
    .unwrap();

    let refund = vault.refund(&funding);
    let terms = RefundTerms {
        funding_txid: txid.to_byte_array(),
        funding_vout: 0,
        funded_value: VAULT_SATS,
        refund_key: vault.refund_key(),
        csv_delay: CSV_DELAY,
    };
    let original = encode_witness_proof(&main, refund.compute_txid());
    let inclusion = main_chain
        .verify_witness(&REFUND_DEPTH, &WitnessProof::decode(&original).unwrap())
        .unwrap();
    assert_eq!(
        (inclusion.height, inclusion.confirmations),
        (REFUND_HEIGHT, 7)
    );
    check_csv_refund(&inclusion.tx, &terms).unwrap();
    // The fork's block 108 does not hold the original proof's transaction.
    assert_eq!(
        fork_chain
            .verify_witness(&REFUND_DEPTH, &WitnessProof::decode(&original).unwrap())
            .unwrap_err(),
        Error::MerkleMismatch
    );
    let reconfirmed = encode_witness_proof(&fork, refund.compute_txid());
    let inclusion = fork_chain
        .verify_witness(&REFUND_DEPTH, &WitnessProof::decode(&reconfirmed).unwrap())
        .unwrap();
    assert_eq!(
        (inclusion.height, inclusion.confirmations),
        (REFUND_HEIGHT + 1, FORK_TIP - REFUND_HEIGHT)
    );
    check_csv_refund(&inclusion.tx, &terms).unwrap();

    // An advance to the fork's tip stores block 113 as the checkpoint, past
    // the funding and the reconfirmed refund.
    let checkpoint = FORK_TIP - 7;
    let linked = headers(&fork, FUNDING_HEIGHT, checkpoint);
    let final_chain =
        FinalChain::verify(&linked, checkpoint, &block_hash(&fork, checkpoint)).unwrap();
    let inclusion = final_chain
        .verify_transaction(&TxProof::decode(&funding_proof).unwrap())
        .unwrap();
    assert_eq!(inclusion.txid, txid.to_byte_array());
    let inclusion = final_chain
        .verify_witness(&WitnessProof::decode(&reconfirmed).unwrap())
        .unwrap();
    check_csv_refund(&inclusion.tx, &terms).unwrap();
}

/// The contract tests' arguments. Both header lists start at height 1.
fn generate() -> String {
    let (main, fork) = chains();
    let vault = Vault::new();
    let funding = &main.blocks[FUNDING_HEIGHT as usize].txdata[1];
    let txid = funding.compute_txid();
    let refund = vault.refund(funding).compute_txid();
    let lines = [
        ("contract_id", hex(&contract_id())),
        ("funding_txid", hex(&txid.to_byte_array())),
        ("payout_sats", VAULT_SATS.to_string()),
        ("recipient", hex(&RECIPIENT)),
        ("output_key", hex(&vault.output_key())),
        ("refund_key", hex(&vault.refund_key())),
        ("refund_block", hex(&block_hash(&main, REFUND_HEIGHT))),
        ("reanchor_block", hex(&block_hash(&fork, REFUND_HEIGHT + 1))),
        ("main_headers", hex(&main.headers_after(0))),
        ("fork_headers", hex(&fork.headers_after(0))),
        ("funding_proof", hex(&tx_proof(&main, txid))),
        ("refund_witness", hex(&encode_witness_proof(&main, refund))),
        ("refund_proof", hex(&tx_proof(&main, refund))),
        (
            "reconfirmed_witness",
            hex(&encode_witness_proof(&fork, refund)),
        ),
        ("reconfirmed_proof", hex(&tx_proof(&fork, refund))),
    ];
    lines
        .iter()
        .map(|(name, value)| format!("{name} {value}\n"))
        .collect()
}

#[test]
fn core_fixture_is_current() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../contract-spv/core-fixture.txt"
    );
    let generated = generate();
    if std::env::var_os("UPDATE_CORE_FIXTURE").is_some() {
        std::fs::write(path, &generated).unwrap();
    }
    let committed = std::fs::read_to_string(path).unwrap_or_default();
    assert!(
        committed == generated,
        "regenerate with UPDATE_CORE_FIXTURE=1"
    );
}
