use std::ffi::{OsStr, OsString};
use std::path::Path;

use bitcoin::block::Header;
use bitcoin::consensus::deserialize;
use bitcoin::merkle_tree::MerkleBlock;
use bitcoin::{BlockHash, Network, OutPoint, Transaction, TxOut};

use super::{read_bounded, HeaderChain, Result};

pub(super) fn utf8(value: &OsStr) -> Result<&str> {
    value
        .to_str()
        .ok_or_else(|| "expected UTF-8 registration fields".into())
}

pub(super) fn regtest_chain(headers: &Path, tip: BlockHash) -> Result<HeaderChain> {
    let mut chain = HeaderChain::new(Network::Regtest);
    chain.extend(&read_bounded(headers, 256 * Header::SIZE)?)?;
    if chain.headers.last().map(Header::block_hash) != Some(tip) {
        return Err("headers do not end at the selected Bitcoin tip".into());
    }
    Ok(chain)
}

pub(super) fn verify_output(
    chain: &HeaderChain,
    directory: &Path,
    outpoint: OutPoint,
    funding_block: BlockHash,
    sats: u64,
    burial: usize,
) -> Result<(usize, TxOut)> {
    let funding: Transaction = deserialize(&read_bounded(&directory.join("funding.tx"), 4096)?)?;
    let proof: MerkleBlock = deserialize(&read_bounded(&directory.join("funding.proof"), 4096)?)?;
    if funding.compute_txid() != outpoint.txid || proof.header.block_hash() != funding_block {
        return Err("funding proof does not match the registered outpoint and block".into());
    }
    let height = chain.verify_inclusion(&proof, &funding, burial)?;
    let output = funding
        .output
        .get(outpoint.vout as usize)
        .ok_or("missing registered funding output")?;
    if output.value.to_sat() != sats || !output.script_pubkey.is_p2tr() {
        return Err("funding output must match the registered amount and use Taproot".into());
    }
    Ok((height, output.clone()))
}

pub fn verify(args: impl Iterator<Item = OsString>) -> Result<()> {
    let args: Vec<_> = args.take(8).collect();
    let [directory, headers, tip, outpoint, block, sats, vault_script] = args.as_slice() else {
        return Err("expected the funding evidence files and registered vault fields".into());
    };
    let chain = regtest_chain(Path::new(headers), utf8(tip)?.parse()?)?;
    let (height, output) = verify_output(
        &chain,
        Path::new(directory),
        utf8(outpoint)?.parse()?,
        utf8(block)?.parse()?,
        utf8(sats)?.parse()?,
        1,
    )?;
    if output.script_pubkey.to_hex_string() != utf8(vault_script)? {
        return Err("funding output differs from the registered Taproot script".into());
    }
    println!("{height}");
    Ok(())
}
