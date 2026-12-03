//! Independent Bitcoin header and anchor checks for the Phase A fixtures.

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
use bitcoin::{Amount, Network, Transaction};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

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

    fn verify_inclusion(&self, proof: &MerkleBlock, transaction: &Transaction) -> Result<usize> {
        let height = self
            .headers
            .iter()
            .position(|header| *header == proof.header)
            .ok_or("anchor is outside the selected branch")?;
        if self.headers.len() - height < 2 {
            return Err("anchor requires two confirmations".into());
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

fn verify_regtest_anchor(directory: &Path) -> Result<()> {
    let header_limit = 256 * Header::SIZE;
    let prefix_bytes = read_bounded(&directory.join("prefix.headers"), header_limit)?;
    let original_bytes = read_bounded(&directory.join("original.headers"), header_limit)?;
    let replacement_bytes = read_bounded(&directory.join("replacement.headers"), header_limit)?;
    let old_proof = deserialize(&read_bounded(&directory.join("original.proof"), 4096)?)?;
    let new_proof = deserialize(&read_bounded(&directory.join("replacement.proof"), 4096)?)?;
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

    let mut prefix = HeaderChain::new(Network::Regtest);
    prefix.extend(&prefix_bytes)?;
    let mut original = prefix.clone();
    original.extend(&original_bytes)?;
    let initial_height = original.verify_inclusion(&old_proof, &transaction)?;

    let mut one_confirmation = prefix.clone();
    one_confirmation.extend(&original_bytes[..Header::SIZE])?;
    let reason = one_confirmation
        .verify_inclusion(&old_proof, &transaction)
        .expect_err("the one-confirmation anchor must be refused");
    if reason.to_string() != "anchor requires two confirmations" {
        return Err(reason);
    }

    let mut replacement = prefix;
    replacement.extend(&replacement_bytes)?;
    if replacement.work <= original.work {
        return Err("expected the replacement branch to carry strictly more work".into());
    }
    let replacement_height = replacement.verify_inclusion(&new_proof, &transaction)?;
    if initial_height != replacement_height {
        return Err("the fixture must reconfirm the transaction at the same height".into());
    }
    let reason = replacement
        .verify_inclusion(&old_proof, &transaction)
        .expect_err("the selected branch must refuse the original anchor proof");
    if reason.to_string() != "anchor is outside the selected branch" {
        return Err(reason);
    }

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

    println!(
        "PASS: independently verified anchor at height {replacement_height} on the heavier branch (work {} > {})",
        replacement.work, original.work
    );
    println!("PASS: refused an underconfirmed anchor and the proof from the other branch");
    Ok(())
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
    if first == "--mainnet-retarget" {
        let path = args.next().ok_or("expected the mainnet header file")?;
        return verify_mainnet_retarget(Path::new(&path));
    }
    verify_regtest_anchor(Path::new(&first))
}
