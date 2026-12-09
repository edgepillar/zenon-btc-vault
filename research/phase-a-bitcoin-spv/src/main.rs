//! Independent Bitcoin header and anchor checks for the checkpoint fixtures.

use std::env;
use std::error::Error;
use std::fs::File;
use std::io::Read;
use std::path::Path;

use bitcoin::block::Header;
use bitcoin::blockdata::constants::genesis_block;
use bitcoin::consensus::deserialize;
use bitcoin::hashes::{sha256, Hash};
use bitcoin::merkle_tree::MerkleBlock;
use bitcoin::pow::{CompactTarget, Work};
use bitcoin::secp256k1::{Secp256k1, XOnlyPublicKey};
use bitcoin::taproot::TapNodeHash;
use bitcoin::{Amount, Network, ScriptBuf, Transaction};

mod csv_refund;
mod regtest_chain;
mod vault_funding;

type Result<T> = std::result::Result<T, Box<dyn Error>>;

fn utf8(value: &std::ffi::OsStr) -> Result<&str> {
    value
        .to_str()
        .ok_or_else(|| "expected UTF-8 registration fields".into())
}

#[derive(Clone, Copy)]
struct Checkpoint {
    chain_id: u64,
    genesis: [u8; 32],
    epoch: u32,
    height: u64,
    momentum_hash: [u8; 32],
    state_root: [u8; 32],
    qc_hash: [u8; 32],
}

impl Checkpoint {
    fn script(&self) -> [u8; 50] {
        let mut script = [0; 50];
        script[..6].copy_from_slice(b"\x6a\x30ZNN1");
        script[6..10].copy_from_slice(&self.epoch.to_be_bytes());
        script[10..18].copy_from_slice(&self.height.to_be_bytes());
        let preimage = [
            b"zenon-btc-vault/phase-a-checkpoint\x00\x01".as_slice(),
            &self.chain_id.to_be_bytes(),
            &self.genesis,
            &script[2..18],
            &self.momentum_hash,
            &self.state_root,
            &self.qc_hash,
        ]
        .concat();
        script[18..].copy_from_slice(sha256::Hash::hash(&preimage).as_byte_array());
        script
    }
}

fn verify_anchor_script(transaction: &Transaction, checkpoint: &Checkpoint) -> Result<()> {
    let mut outputs = transaction
        .output
        .iter()
        .filter(|output| output.script_pubkey.is_op_return());
    let output = outputs
        .next()
        .ok_or("transaction must carry one checkpoint output")?;
    if outputs.next().is_some() || output.value != Amount::ZERO {
        return Err("transaction must carry one zero-value checkpoint output".into());
    }
    if output.script_pubkey.as_bytes() != checkpoint.script().as_slice() {
        return Err("checkpoint script does not match the selected source fields".into());
    }
    Ok(())
}

fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take((limit + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.is_empty() || bytes.len() > limit {
        return Err("invalid fixture field size".into());
    }
    Ok(bytes)
}

#[derive(Clone)]
struct HeaderChain {
    network: Network,
    headers: Vec<Header>,
    work: Work,
}

impl HeaderChain {
    fn new(network: Network) -> Self {
        Self {
            network,
            headers: Vec::new(),
            work: Work::from_be_bytes([0; 32]),
        }
    }

    fn extend(&mut self, bytes: &[u8]) -> Result<()> {
        if bytes.is_empty() || bytes.len() % Header::SIZE != 0 {
            return Err("expected complete Bitcoin headers".into());
        }
        let genesis = genesis_block(self.network).header;
        let params = self.network.params();
        let period = params.difficulty_adjustment_interval() as usize;
        for raw in bytes.chunks_exact(Header::SIZE) {
            let header: Header = deserialize(raw)?;
            let height = self.headers.len();
            let expected_bits = if let Some(parent) = self.headers.last() {
                if header.prev_blockhash != parent.block_hash() {
                    return Err("disconnected Bitcoin header".into());
                }
                if self.network == Network::Bitcoin && height % period == 0 {
                    let first = &self.headers[height - period];
                    let elapsed = parent.time.saturating_sub(first.time);
                    CompactTarget::from_next_work_required(parent.bits, elapsed.into(), params)
                } else {
                    parent.bits
                }
            } else {
                if header != genesis {
                    return Err("unexpected Bitcoin genesis".into());
                }
                genesis.bits
            };
            if header.bits != expected_bits {
                return Err(format!("unexpected Bitcoin difficulty at height {height}").into());
            }
            header.validate_pow(expected_bits.into())?;
            self.work = self.work + header.work();
            self.headers.push(header);
        }
        Ok(())
    }

    fn verify_inclusion(
        &self,
        proof: &MerkleBlock,
        transaction: &Transaction,
        burial: usize,
    ) -> Result<usize> {
        // A 64-byte transaction can be presented as an inner node of the Merkle tree
        // (CVE-2017-12842), so a partial Merkle proof cannot establish its inclusion.
        if transaction.base_size() == 64 {
            return Err("a 64-byte transaction cannot be proven by a partial Merkle tree".into());
        }
        let height = self
            .headers
            .iter()
            .position(|header| *header == proof.header)
            .ok_or("anchor is outside the selected branch")?;
        if self.headers.len() - height <= burial {
            return Err("anchor has insufficient Bitcoin burial".into());
        }
        let mut matches = Vec::new();
        let mut indexes = Vec::new();
        proof.extract_matches(&mut matches, &mut indexes)?;
        if matches != [transaction.compute_txid()] {
            return Err("proof must include the exact anchor transaction".into());
        }
        Ok(height)
    }
}

fn verify_regtest_inclusion(directory: &Path, transaction: &Transaction, burial: usize) -> Result<()> {
    let header_limit = 256 * Header::SIZE;
    let prefix_bytes = read_bounded(&directory.join("prefix.headers"), header_limit)?;
    let original_bytes = read_bounded(&directory.join("original.headers"), header_limit)?;
    let replacement_bytes = read_bounded(&directory.join("replacement.headers"), header_limit)?;
    let old_proof = deserialize(&read_bounded(&directory.join("original.proof"), 4096)?)?;
    let new_proof = deserialize(&read_bounded(&directory.join("replacement.proof"), 4096)?)?;
    let mut prefix = HeaderChain::new(Network::Regtest);
    prefix.extend(&prefix_bytes)?;
    let mut original = prefix.clone();
    original.extend(&original_bytes)?;
    let initial_height = original.verify_inclusion(&old_proof, transaction, burial)?;
    if initial_height != prefix.headers.len() {
        return Err("the fixture anchor must be in the first block after the branch split".into());
    }

    let mut underconfirmed = prefix.clone();
    underconfirmed.extend(&original_bytes[..burial * Header::SIZE])?;
    let reason = underconfirmed
        .verify_inclusion(&old_proof, transaction, burial)
        .expect_err("an underconfirmed anchor must be refused");
    if reason.to_string() != "anchor has insufficient Bitcoin burial" {
        return Err(reason);
    }

    let mut replacement = prefix;
    replacement.extend(&replacement_bytes)?;
    if replacement.work <= original.work {
        return Err("expected the replacement branch to carry strictly more work".into());
    }
    let replacement_height = replacement.verify_inclusion(&new_proof, transaction, burial)?;
    if initial_height != replacement_height {
        return Err("the fixture must reconfirm the transaction at the same height".into());
    }
    let reason = replacement
        .verify_inclusion(&old_proof, transaction, burial)
        .expect_err("the selected branch must refuse the original anchor proof");
    if reason.to_string() != "anchor is outside the selected branch" {
        return Err(reason);
    }
    println!(
        "PASS: independently verified anchor at height {replacement_height} with at least {burial} descendant blocks on the heavier branch (work {} > {})",
        replacement.work, original.work
    );
    println!("PASS: refused an underconfirmed anchor and the proof from the other branch");
    Ok(())
}

fn verify_regtest_anchor(directory: &Path) -> Result<()> {
    let transaction: Transaction = deserialize(&read_bounded(&directory.join("anchor.tx"), 4096)?)?;
    // The verifier selects the source fields. The Bitcoin fixture supplies the
    // transaction and inclusion evidence.
    let checkpoint = Checkpoint {
        chain_id: 1777,
        genesis: std::array::from_fn(|index| index as u8),
        epoch: 9,
        height: 144,
        momentum_hash: std::array::from_fn(|index| 32 + index as u8),
        state_root: std::array::from_fn(|index| 64 + index as u8),
        qc_hash: std::array::from_fn(|index| 96 + index as u8),
    };
    verify_anchor_script(&transaction, &checkpoint)?;

    let mut changed_root = checkpoint;
    changed_root.state_root[31] ^= 1;
    let mut changed_qc = checkpoint;
    changed_qc.qc_hash[31] ^= 1;
    let changed_chain = Checkpoint {
        chain_id: checkpoint.chain_id + 1,
        ..checkpoint
    };
    for (field, changed) in [
        ("chain ID", changed_chain),
        ("state root tail", changed_root),
        ("QC digest tail", changed_qc),
    ] {
        let reason = verify_anchor_script(&transaction, &changed)
            .expect_err("the confirmed transaction must refuse a different checkpoint");
        if reason.to_string() != "checkpoint script does not match the selected source fields" {
            return Err(reason);
        }
        println!("PASS: independent commitment refused a changed {field}");
    }

    verify_regtest_inclusion(directory, &transaction, 1)
}

fn stage2_script(digest: [u8; 32]) -> Result<ScriptBuf> {
    // BIP341's NUMS point H has no known discrete logarithm, so nobody can spend the
    // checkpoint output through the key path. The secp256k1 generator G, used before,
    // made the tweaked output key spendable by anyone who knew the public digest.
    const INTERNAL_KEY: &str = "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0";
    let key: XOnlyPublicKey = INTERNAL_KEY.parse()?;
    Ok(ScriptBuf::new_p2tr(
        &Secp256k1::verification_only(),
        key,
        Some(TapNodeHash::from_byte_array(digest)),
    ))
}

fn verify_stage2_output(transaction: &Transaction, digest: [u8; 32]) -> Result<()> {
    let script = stage2_script(digest)?;
    let mut matching = transaction
        .output
        .iter()
        .filter(|output| output.script_pubkey == script);
    let output = matching
        .next()
        .ok_or("missing certified Taproot checkpoint")?;
    if matching.next().is_some() || output.value != Amount::from_sat(100_000) {
        return Err("expected one Taproot checkpoint output with the fixture amount".into());
    }
    Ok(())
}

fn verify_stage2_anchor(directory: &Path, digest: [u8; 32]) -> Result<()> {
    let transaction: Transaction = deserialize(&read_bounded(&directory.join("anchor.tx"), 4096)?)?;
    verify_stage2_output(&transaction, digest)?;
    let mut other = digest;
    other[31] ^= 1;
    let reason = verify_stage2_output(&transaction, other)
        .expect_err("the transaction must refuse a different checkpoint digest");
    if reason.to_string() != "missing certified Taproot checkpoint" {
        return Err(reason);
    }
    println!(
        "PASS: mined Taproot output matched the certified fixture digest and refused a changed digest"
    );
    verify_regtest_inclusion(directory, &transaction, 6)
}

fn verify_mainnet_retarget(path: &Path) -> Result<()> {
    const RETARGET_HEIGHT: usize = 32_256;
    const HEADER_COUNT: usize = RETARGET_HEIGHT + 2;
    const TIP_HASH: &str = "0000000078bb40a0a5aae645f86e144cab79209726b98d74e2f311c6d31aa52e";

    let headers = read_bounded(path, HEADER_COUNT * Header::SIZE)?;
    if headers.len() != HEADER_COUNT * Header::SIZE {
        return Err("expected the complete pinned mainnet header range".into());
    }
    let mut chain = HeaderChain::new(Network::Bitcoin);
    chain.extend(&headers)?;
    let previous = chain.headers[RETARGET_HEIGHT - 1].bits.to_consensus();
    let adjusted = chain.headers[RETARGET_HEIGHT].bits.to_consensus();
    let tip = &chain.headers[RETARGET_HEIGHT + 1];
    if previous != 0x1d00ffff || adjusted != 0x1d00d86a || tip.block_hash().to_string() != TIP_HASH {
        return Err("unexpected pinned mainnet retarget and tip".into());
    }
    println!(
        "PASS: verified {HEADER_COUNT} mainnet headers and retarget at height {RETARGET_HEIGHT} from {previous:08x} to {adjusted:08x}"
    );
    println!("PASS: matched historical tip {TIP_HASH} with accumulated work {}", chain.work);
    Ok(())
}

fn main() -> Result<()> {
    let mut args = env::args_os().skip(1);
    let first = args.next().ok_or("expected a Bitcoin proof fixture")?;
    if first == "--csv-refund" {
        return csv_refund::verify(args);
    }
    if first == "--vault-funding" {
        return vault_funding::verify(args);
    }
    if first == "--select-regtest-tip" {
        return regtest_chain::select(args);
    }
    if first == "--mainnet-retarget" {
        let path = args.next().ok_or("expected the mainnet header file")?;
        return verify_mainnet_retarget(Path::new(&path));
    }
    if first == "--stage-2-script" || first == "--stage-2" {
        let digest_path = args.next().ok_or("expected the fixture QC digest file")?;
        let digest = read_bounded(Path::new(&digest_path), 32)?
            .try_into()
            .map_err(|_| "expected a 32-byte checkpoint digest")?;
        if first == "--stage-2-script" {
            println!("{}", stage2_script(digest)?.to_hex_string());
            return Ok(());
        }
        let directory = args.next().ok_or("expected Bitcoin inclusion evidence")?;
        return verify_stage2_anchor(Path::new(&directory), digest);
    }
    verify_regtest_anchor(Path::new(&first))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::absolute::LockTime;
    use bitcoin::transaction::Version;
    use bitcoin::{OutPoint, Sequence, TxIn, TxOut, Witness};

    #[test]
    fn refuses_a_64_byte_transaction_before_reading_the_proof() {
        let transaction = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::ZERO,
                script_pubkey: ScriptBuf::from_bytes(vec![0x51; 4]),
            }],
        };
        assert_eq!(transaction.base_size(), 64);
        let header = genesis_block(Network::Regtest).header;
        let proof =
            MerkleBlock::from_header_txids_with_predicate(&header, &[transaction.compute_txid()], |_| true);
        let reason = HeaderChain::new(Network::Regtest)
            .verify_inclusion(&proof, &transaction, 0)
            .expect_err("a 64-byte transaction must be refused");
        assert!(reason.to_string().contains("64-byte transaction"));
    }
}
