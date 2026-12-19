//! Runs the registrar's Phase A verifier binary and this crate on the same
//! regtest evidence and requires the same decisions.

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use bitcoin::consensus::encode::serialize;
use bitcoin::hashes::{sha256, Hash};
use bitcoin::merkle_tree::MerkleBlock;
use bitcoin::{OutPoint, Transaction as BitcoinTransaction};
use common::*;
use vault_spv::{
    check_csv_refund, check_funding, ChainPoint, Depth, Error, FundingTerms, HeaderChain, Network,
    RefundTerms, TxProof, WitnessProof, U256,
};

const FUNDING_DEPTH: Depth = Depth {
    confirmations: 2,
    minimum_work: U256::ZERO,
};
const REFUND_DEPTH: Depth = Depth {
    confirmations: 7,
    minimum_work: U256::ZERO,
};

/// Builds the Phase A binary from its own manifest and lock file.
fn phase_a() -> &'static Path {
    static BINARY: OnceLock<PathBuf> = OnceLock::new();
    BINARY.get_or_init(|| {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let manifest = root.join("../../phase-a-bitcoin-spv/Cargo.toml");
        let target = Path::new(env!("CARGO_TARGET_TMPDIR")).join("phase-a");
        let status = Command::new(env!("CARGO"))
            .args(["build", "--quiet", "--locked", "--manifest-path"])
            .arg(&manifest)
            .arg("--target-dir")
            .arg(&target)
            .status()
            .expect("cargo runs");
        assert!(status.success(), "the Phase A verifier builds");
        target.join("debug/phase-a-bitcoin-spv")
    })
}

struct Evidence {
    directory: PathBuf,
}

impl Evidence {
    fn new(name: &str) -> Self {
        let directory = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join("phase-a-evidence")
            .join(name);
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(&directory).unwrap();
        Self { directory }
    }

    fn write(&self, name: &str, bytes: &[u8]) -> String {
        let path = self.directory.join(name);
        fs::write(&path, bytes).unwrap();
        path.to_str().unwrap().to_owned()
    }

    fn run(&self, args: &[&str]) -> Result<String, String> {
        let output = Command::new(phase_a())
            .args(args)
            .output()
            .expect("the Phase A verifier runs");
        if output.status.success() {
            Ok(String::from_utf8(output.stdout).unwrap().trim().to_owned())
        } else {
            Err(String::from_utf8(output.stderr).unwrap())
        }
    }
}

fn merkle_proof(chain: &Chain, tx: &BitcoinTransaction) -> MerkleBlock {
    let (height, _) = chain.locate(tx.compute_txid());
    let txid = tx.compute_txid();
    MerkleBlock::from_block_with_predicate(&chain.blocks[height as usize], |candidate| {
        *candidate == txid
    })
}

/// Phase A's `--vault-funding` decision.
fn phase_a_funding(
    name: &str,
    chain: &Chain,
    proven: &Chain,
    funding: &BitcoinTransaction,
    vault: &Vault,
) -> Result<String, String> {
    let evidence = Evidence::new(name);
    let (height, _) = proven.locate(funding.compute_txid());
    evidence.write("funding.tx", &serialize(funding));
    evidence.write("funding.proof", &serialize(&merkle_proof(proven, funding)));
    let headers = evidence.write("headers", &chain.all_headers());
    let directory = evidence.directory.to_str().unwrap().to_owned();
    evidence.run(&[
        "--vault-funding",
        &directory,
        &headers,
        &chain.tip().block_hash().to_string(),
        &OutPoint::new(funding.compute_txid(), 0).to_string(),
        &proven.blocks[height as usize].block_hash().to_string(),
        &VAULT_SATS.to_string(),
        &vault.script_pubkey.to_hex_string(),
    ])
}

/// This crate's funding decision on the same chain and transaction.
fn ours_funding(
    chain: &Chain,
    proven: &Chain,
    funding: &BitcoinTransaction,
    vault: &Vault,
) -> Result<u32, Error> {
    let headers = compact(&chain.headers_after(0));
    let verified = HeaderChain::verify(
        Network::Regtest,
        ChainPoint::genesis(Network::Regtest),
        &headers,
        hashes(),
    )?;
    let encoded = tx_proof(proven, funding.compute_txid());
    let inclusion = verified.verify_transaction(&FUNDING_DEPTH, &TxProof::decode(&encoded)?)?;
    check_funding(
        &inclusion.tx,
        &FundingTerms {
            vout: 0,
            value: VAULT_SATS,
            output_key: vault.output_key(),
            commitment: None,
        },
    )?;
    Ok(inclusion.height)
}

/// Phase A's `--csv-refund` decision.
fn phase_a_refund(
    name: &str,
    chain: &Chain,
    proven: &Chain,
    scenario: &Scenario,
) -> Result<String, String> {
    let evidence = Evidence::new(name);
    let (funding_height, _) = scenario.chain.locate(scenario.funding.compute_txid());
    let (refund_height, _) = proven.locate(scenario.refund.compute_txid());
    evidence.write("funding.tx", &serialize(&scenario.funding));
    evidence.write(
        "funding.proof",
        &serialize(&merkle_proof(&scenario.chain, &scenario.funding)),
    );
    evidence.write(
        "refund.block",
        &serialize(&proven.blocks[refund_height as usize]),
    );
    let headers = evidence.write("headers", &chain.all_headers());
    let directory = evidence.directory.to_str().unwrap().to_owned();
    evidence.run(&[
        "--csv-refund",
        &directory,
        &headers,
        &chain.tip().block_hash().to_string(),
        &OutPoint::new(scenario.funding.compute_txid(), 0).to_string(),
        &scenario.chain.blocks[funding_height as usize]
            .block_hash()
            .to_string(),
        &VAULT_SATS.to_string(),
        &scenario.vault.refund_public_key().to_string(),
        &sha256::Hash::hash(&serialize(&scenario.refund)).to_string(),
    ])
}

/// This crate's refund decision, with the same funding height rule.
fn ours_refund(chain: &Chain, proven: &Chain, scenario: &Scenario) -> Result<String, Error> {
    let headers = compact(&chain.headers_after(0));
    let verified = HeaderChain::verify(
        Network::Regtest,
        ChainPoint::genesis(Network::Regtest),
        &headers,
        hashes(),
    )?;
    let encoded = encode_witness_proof(proven, scenario.refund.compute_txid());
    let inclusion = verified.verify_witness(&REFUND_DEPTH, &WitnessProof::decode(&encoded)?)?;
    check_csv_refund(
        &inclusion.tx,
        &RefundTerms {
            funding_txid: scenario.funding.compute_txid().to_byte_array(),
            funding_vout: 0,
            funded_value: VAULT_SATS,
            refund_key: scenario.vault.refund_key(),
            csv_delay: CSV_DELAY,
        },
    )?;
    let (funding_height, _) = scenario.chain.locate(scenario.funding.compute_txid());
    assert!(inclusion.height >= funding_height + u32::from(CSV_DELAY));
    let mut block = inclusion.block_hash;
    block.reverse();
    let mut txid = inclusion.txid;
    txid.reverse();
    Ok(format!(
        "{} {} {}",
        inclusion.height,
        hex(&block),
        hex(&txid)
    ))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn both_accept_the_funding_and_refund_evidence() {
    let scenario = Scenario::new(COMMITMENT);
    let chain = &scenario.chain;
    let phase_a =
        phase_a_funding("funding", chain, chain, &scenario.funding, &scenario.vault).unwrap();
    assert_eq!(phase_a, "4");
    assert_eq!(
        ours_funding(chain, chain, &scenario.funding, &scenario.vault),
        Ok(4)
    );

    let phase_a = phase_a_refund("refund", chain, chain, &scenario).unwrap();
    let ours = ours_refund(chain, chain, &scenario).unwrap();
    // Phase A also prints the selected chain's work.
    assert_eq!(
        phase_a,
        format!(
            "{ours} {}",
            bitcoin::Work::from_be_bytes(U256::from_u64(34).to_be_bytes())
        )
    );
}

#[test]
fn both_refuse_underconfirmed_evidence() {
    let scenario = Scenario::new(COMMITMENT);
    let at_tip = scenario.chain.truncated(4);
    assert!(phase_a_funding(
        "funding-tip",
        &at_tip,
        &at_tip,
        &scenario.funding,
        &scenario.vault
    )
    .unwrap_err()
    .contains("insufficient Bitcoin burial"));
    assert_eq!(
        ours_funding(&at_tip, &at_tip, &scenario.funding, &scenario.vault),
        Err(Error::InsufficientConfirmations)
    );

    let five = scenario.chain.truncated(15);
    assert!(phase_a_refund("refund-five", &five, &five, &scenario)
        .unwrap_err()
        .contains("six Bitcoin descendants"));
    assert_eq!(
        ours_refund(&five, &five, &scenario),
        Err(Error::InsufficientConfirmations)
    );
}

#[test]
fn both_follow_the_heavier_branch() {
    let scenario = Scenario::new(COMMITMENT);
    let branch = scenario.reorganized();
    // The reconfirmed refund on the heavier branch passes both.
    let phase_a = phase_a_refund("refund-branch", &branch, &branch, &scenario).unwrap();
    let ours = ours_refund(&branch, &branch, &scenario).unwrap();
    assert!(phase_a.starts_with(&ours));
    // Evidence from the replaced block fails both against the heavier branch.
    assert!(
        phase_a_refund("refund-replaced", &branch, &scenario.chain, &scenario)
            .unwrap_err()
            .contains("outside the selected Bitcoin branch")
    );
    assert_eq!(
        ours_refund(&branch, &scenario.chain, &scenario),
        Err(Error::MerkleMismatch)
    );

    // Both select the heavier tip and refuse equal-work rivals.
    let evidence = Evidence::new("select");
    let original = evidence.write("original", &scenario.chain.all_headers());
    let heavier = evidence.write("heavier", &branch.all_headers());
    let selected = evidence
        .run(&[
            "--select-regtest-tip",
            &original,
            &scenario.chain.tip().block_hash().to_string(),
            &heavier,
            &branch.tip().block_hash().to_string(),
        ])
        .unwrap();
    assert!(selected.starts_with(&branch.tip().block_hash().to_string()));
    let genesis = ChainPoint::genesis(Network::Regtest);
    let original_headers = compact(&scenario.chain.headers_after(0));
    let branch_headers = compact(&branch.headers_after(0));
    let ours_original =
        HeaderChain::verify(Network::Regtest, genesis, &original_headers, hashes()).unwrap();
    let ours_branch =
        HeaderChain::verify(Network::Regtest, genesis, &branch_headers, hashes()).unwrap();
    ours_branch
        .check_fork_choice(&ours_original.best_tip())
        .unwrap();
    assert_eq!(
        ours_original.check_fork_choice(&ours_branch.best_tip()),
        Err(Error::StaleChain)
    );

    let mut rival = scenario.chain.truncated(9);
    rival.mine_empty(7, 2);
    let rival_path = evidence.write("rival", &rival.all_headers());
    assert!(evidence
        .run(&[
            "--select-regtest-tip",
            &original,
            &scenario.chain.tip().block_hash().to_string(),
            &rival_path,
            &rival.tip().block_hash().to_string(),
        ])
        .unwrap_err()
        .contains("equal accumulated work"));
    let rival_headers = compact(&rival.headers_after(0));
    let ours_rival =
        HeaderChain::verify(Network::Regtest, genesis, &rival_headers, hashes()).unwrap();
    assert_eq!(
        ours_rival.check_fork_choice(&ours_original.best_tip()),
        Err(Error::EqualWorkFork)
    );
}

#[test]
fn both_refuse_a_sixty_four_byte_transaction_and_a_wrong_branch() {
    let vault = Vault::new();
    let short = sixty_four_byte_transaction();
    let mut chain = Chain::new();
    chain.mine(vec![filler(9), short.clone(), filler(10)], 0);
    chain.mine_empty(1, 0);
    assert!(
        phase_a_funding("sixty-four", &chain, &chain, &short, &vault)
            .unwrap_err()
            .contains("64-byte transaction")
    );
    assert_eq!(
        ours_funding(&chain, &chain, &short, &vault),
        Err(Error::SixtyFourByteTransaction)
    );

    // A partial tree over the funding transaction alone misses the root.
    let scenario = Scenario::new(COMMITMENT);
    let evidence = Evidence::new("wrong-branch");
    let mut proof = merkle_proof(&scenario.chain, &scenario.funding);
    proof.txn = bitcoin::merkle_tree::PartialMerkleTree::from_txids(
        &[scenario.funding.compute_txid()],
        &[true],
    );
    evidence.write("funding.tx", &serialize(&scenario.funding));
    evidence.write("funding.proof", &serialize(&proof));
    let headers = evidence.write("headers", &scenario.chain.all_headers());
    let directory = evidence.directory.to_str().unwrap().to_owned();
    assert!(evidence
        .run(&[
            "--vault-funding",
            &directory,
            &headers,
            &scenario.chain.tip().block_hash().to_string(),
            &OutPoint::new(scenario.funding.compute_txid(), 0).to_string(),
            &scenario.chain.blocks[4].block_hash().to_string(),
            &VAULT_SATS.to_string(),
            &scenario.vault.script_pubkey.to_hex_string(),
        ])
        .is_err());
    let block = &scenario.chain.blocks[4];
    let mut branch = txid_branch(block, 3);
    branch[0] ^= 1;
    let encoded = encode_tx_proof(block, 4, 3, &branch, &serialize(&scenario.funding));
    let headers = compact(&scenario.chain.headers_after(0));
    let verified = HeaderChain::verify(
        Network::Regtest,
        ChainPoint::genesis(Network::Regtest),
        &headers,
        hashes(),
    )
    .unwrap();
    assert_eq!(
        verified
            .verify_transaction(&FUNDING_DEPTH, &TxProof::decode(&encoded).unwrap())
            .unwrap_err(),
        Error::MerkleMismatch
    );
}
