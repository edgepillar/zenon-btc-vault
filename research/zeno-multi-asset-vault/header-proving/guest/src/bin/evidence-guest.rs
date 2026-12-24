//! What a light client would do with a call that needs a Bitcoin transaction: the vault's verifier checks the call's
//! evidence, and the proof shows the chain's tip and the transaction with its block, if the evidence holds one.
#![no_main]
sp1_zkvm::entrypoint!(main);

use sp1_zkvm::io;
use vault_spv::{
    split_evidence, ChainPoint, HeaderChain, Network, TxProof, WitnessProof, COMPACT_HEADER_SIZE,
};

fn main() {
    let base: [u8; 80] = io::read_vec().try_into().expect("a chain point");
    let (confirmations, with_witness) = (io::read::<u32>(), io::read::<bool>());
    let evidence = io::read_vec();
    let (records, proof) = split_evidence(&evidence).expect("evidence");
    let mut hashes = vec![[0; 32]; records.len() / COMPACT_HEADER_SIZE];
    let base = ChainPoint::from_bytes(&base);
    let chain = HeaderChain::verify(Network::Regtest, base, records, &mut hashes).expect("headers");
    io::commit_slice(&chain.tip().hash);
    if proof.is_empty() {
        return;
    }
    let depth = chain.depth_at_checkpoint(confirmations).expect("a depth");
    let found = if with_witness {
        chain.verify_witness(&depth, &WitnessProof::decode(proof).expect("a proof"))
    } else {
        chain.verify_transaction(&depth, &TxProof::decode(proof).expect("a proof"))
    }
    .expect("a transaction of the chain");
    io::commit_slice(&found.txid);
    io::commit_slice(&found.block_hash);
}
