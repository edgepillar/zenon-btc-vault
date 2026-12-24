//! What a Bitcoin light client in the proven part of a domain would do with new headers: the vault's verifier checks
//! them from a trusted point on, and the proof shows the point that they lead to.
#![no_main]
sp1_zkvm::entrypoint!(main);

use sp1_zkvm::io;
use vault_spv::{ChainPoint, HeaderChain, Network, COMPACT_HEADER_SIZE};

fn main() {
    let base: [u8; 80] = io::read_vec().try_into().expect("a chain point");
    let (now, floor) = (io::read::<u64>(), io::read::<u32>());
    let records = io::read_vec();
    let mut hashes = vec![[0; 32]; records.len() / COMPACT_HEADER_SIZE];
    let chain = HeaderChain::verify(
        Network::Bitcoin,
        ChainPoint::from_bytes(&base),
        &records,
        &mut hashes,
    )
    .expect("headers that follow the point");
    chain
        .check_time(now, floor)
        .expect("times within the bounds");
    io::commit_slice(&base);
    io::commit_slice(&chain.tip().to_bytes());
}
