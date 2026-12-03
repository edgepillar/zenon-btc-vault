//! Independent verification of the private Phase A regtest anchor fixture.

use std::env;
use std::error::Error;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use bitcoin::block::Header;
use bitcoin::blockdata::constants::genesis_block;
use bitcoin::consensus::deserialize;
use bitcoin::merkle_tree::MerkleBlock;
use bitcoin::pow::Work;
use bitcoin::{Amount, Network, Transaction};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

fn read_bounded(directory: &Path, name: &str, limit: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(directory.join(name))?
        .take((limit + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.is_empty() || bytes.len() > limit {
        return Err("invalid fixture field size".into());
    }
    Ok(bytes)
}

#[derive(Clone)]
struct RegtestChain {
    headers: Vec<Header>,
    work: Work,
}

impl RegtestChain {
    fn new() -> Self {
        Self {
            headers: Vec::new(),
            work: Work::from_be_bytes([0; 32]),
        }
    }

    fn extend(&mut self, bytes: &[u8]) -> Result<()> {
        if bytes.is_empty() || bytes.len() % Header::SIZE != 0 {
            return Err("expected complete Bitcoin headers".into());
        }
        let genesis = genesis_block(Network::Regtest).header;
        for raw in bytes.chunks_exact(Header::SIZE) {
            let header: Header = deserialize(raw)?;
            match self.headers.last() {
                None if header != genesis => return Err("unexpected Bitcoin genesis".into()),
                Some(parent) if header.prev_blockhash != parent.block_hash() => {
                    return Err("disconnected Bitcoin header".into());
                }
                _ => {}
            }
            if header.bits != genesis.bits {
                return Err("unexpected fixed regtest difficulty".into());
            }
            header.validate_pow(genesis.target())?;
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

fn main() -> Result<()> {
    let directory = env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .ok_or("expected a regtest evidence directory")?;
    let header_limit = 256 * Header::SIZE;
    let prefix_bytes = read_bounded(&directory, "prefix.headers", header_limit)?;
    let original_bytes = read_bounded(&directory, "original.headers", header_limit)?;
    let replacement_bytes = read_bounded(&directory, "replacement.headers", header_limit)?;
    let old_proof = deserialize(&read_bounded(&directory, "original.proof", 4096)?)?;
    let new_proof = deserialize(&read_bounded(&directory, "replacement.proof", 4096)?)?;
    let transaction: Transaction = deserialize(&read_bounded(&directory, "anchor.tx", 4096)?)?;
    let expected_script = read_bounded(&directory, "anchor.script", 50)?;
    let outputs: Vec<_> = transaction
        .output
        .iter()
        .filter(|output| output.script_pubkey.is_op_return())
        .collect();
    if outputs.len() != 1
        || outputs[0].value != Amount::ZERO
        || outputs[0].script_pubkey.as_bytes() != expected_script.as_slice()
    {
        return Err("transaction must carry the exact zero-value checkpoint script".into());
    }

    let mut prefix = RegtestChain::new();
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

    println!(
        "PASS: independently verified anchor at height {replacement_height} on the heavier branch (work {} > {})",
        replacement.work, original.work
    );
    println!("PASS: refused an underconfirmed anchor and the proof from the other branch");
    Ok(())
}
