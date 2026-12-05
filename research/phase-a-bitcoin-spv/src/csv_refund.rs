use std::ffi::OsString;
use std::path::Path;

use bitcoin::block::Header;
use bitcoin::consensus::{deserialize, serialize};
use bitcoin::hashes::{sha256, Hash};
use bitcoin::merkle_tree::MerkleBlock;
use bitcoin::opcodes::all::{OP_CHECKSIGVERIFY, OP_CSV};
use bitcoin::script::Builder;
use bitcoin::secp256k1::{schnorr, Message, PublicKey, Secp256k1, XOnlyPublicKey};
use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
use bitcoin::taproot::{ControlBlock, LeafVersion, TapLeafHash};
use bitcoin::{Block, BlockHash, Network, OutPoint, Sequence, Transaction, TxOut};

use super::{read_bounded, HeaderChain, Result};

const CSV_DELAY: u16 = 6;
const BURIAL: usize = 6;

fn utf8(value: &OsString) -> Result<&str> {
    value
        .to_str()
        .ok_or_else(|| "expected UTF-8 registration fields".into())
}

pub fn verify(args: impl Iterator<Item = OsString>) -> Result<()> {
    let args: Vec<_> = args.take(9).collect();
    let [directory, headers, tip, outpoint, funding_block, sats, key, refund_digest] =
        args.as_slice()
    else {
        return Err("expected the CSV refund evidence files and registration fields".into());
    };
    let directory = Path::new(directory);
    let tip: BlockHash = utf8(tip)?.parse()?;
    let outpoint: OutPoint = utf8(outpoint)?.parse()?;
    let funding_block: BlockHash = utf8(funding_block)?.parse()?;
    let sats: u64 = utf8(sats)?.parse()?;
    let key: PublicKey = utf8(key)?.parse()?;
    let refund_digest: sha256::Hash = utf8(refund_digest)?.parse()?;

    let mut chain = HeaderChain::new(Network::Regtest);
    chain.extend(&read_bounded(Path::new(headers), 256 * Header::SIZE)?)?;
    if chain.headers.last().map(Header::block_hash) != Some(tip) {
        return Err("headers do not end at the selected Bitcoin tip".into());
    }
    let funding: Transaction = deserialize(&read_bounded(&directory.join("funding.tx"), 4096)?)?;
    let proof: MerkleBlock = deserialize(&read_bounded(&directory.join("funding.proof"), 4096)?)?;
    if funding.compute_txid() != outpoint.txid || proof.header.block_hash() != funding_block {
        return Err("funding proof does not match the registered outpoint and block".into());
    }
    let funded_output = funding
        .output
        .get(outpoint.vout as usize)
        .ok_or("missing registered funding output")?;
    if funded_output.value.to_sat() != sats || !funded_output.script_pubkey.is_p2tr() {
        return Err("funding output must match the registered amount and use Taproot".into());
    }
    let funded_height = chain.verify_inclusion(&proof, &funding, 0)?;

    let block: Block = deserialize(&read_bounded(&directory.join("refund.block"), 32 * 1024)?)?;
    let height = chain
        .headers
        .iter()
        .position(|header| *header == block.header)
        .ok_or("refund block is outside the selected Bitcoin branch")?;
    if height < funded_height + usize::from(CSV_DELAY) || chain.headers.len() - height <= BURIAL {
        return Err("refund must satisfy CSV and have six Bitcoin descendants".into());
    }
    if !block.check_merkle_root() || !block.check_witness_commitment() {
        return Err("invalid refund block transaction or witness commitment".into());
    }
    let refund = block
        .txdata
        .iter()
        .find(|transaction| sha256::Hash::hash(&serialize(*transaction)) == refund_digest)
        .ok_or("refund block must contain the exact registered signed bytes")?;
    verify_spend(refund, outpoint, funded_output, key.x_only_public_key().0)?;
    println!(
        "{height} {} {} {}",
        block.block_hash(),
        refund.compute_txid(),
        chain.work
    );
    Ok(())
}

fn verify_spend(
    refund: &Transaction,
    outpoint: OutPoint,
    funded_output: &TxOut,
    refund_key: XOnlyPublicKey,
) -> Result<()> {
    let ([input], [output]) = (refund.input.as_slice(), refund.output.as_slice()) else {
        return Err("expected one CSV refund input and output".into());
    };
    if input.previous_output != outpoint
        || !input.script_sig.is_empty()
        || input.sequence != Sequence::from_height(CSV_DELAY)
        || refund.version.0 < 2
        || output.value.to_sat() == 0
        || output.value >= funded_output.value
    {
        return Err("the signed transaction does not spend the registered vault via CSV".into());
    }

    let script = Builder::new()
        .push_x_only_key(&refund_key)
        .push_opcode(OP_CHECKSIGVERIFY)
        .push_int(i64::from(CSV_DELAY))
        .push_opcode(OP_CSV)
        .into_script();
    let witness: Vec<_> = input.witness.iter().collect();
    let [signature, leaf, control] = witness.as_slice() else {
        return Err("expected the CSV script-path witness".into());
    };
    if *leaf != script.as_bytes() || signature.len() != 64 {
        return Err("expected the registered refund key and a default Taproot signature".into());
    }
    let control = ControlBlock::decode(control)?;
    let output_key = XOnlyPublicKey::from_slice(&funded_output.script_pubkey.as_bytes()[2..])?;
    let secp = Secp256k1::verification_only();
    if control.leaf_version != LeafVersion::TapScript
        || !control.verify_taproot_commitment(&secp, output_key, &script)
    {
        return Err("CSV script is outside the funded Taproot commitment".into());
    }
    let sighash = SighashCache::new(refund).taproot_script_spend_signature_hash(
        0,
        &Prevouts::All(std::slice::from_ref(funded_output)),
        TapLeafHash::from_script(&script, LeafVersion::TapScript),
        TapSighashType::Default,
    )?;
    let signature = schnorr::Signature::from_slice(signature)?;
    secp.verify_schnorr(
        &signature,
        &Message::from_digest(sighash.to_byte_array()),
        &refund_key,
    )?;
    Ok(())
}
