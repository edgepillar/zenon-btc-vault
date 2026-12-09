//! Checks the mainnet difficulty rules on the header range that the Phase A
//! workflow pins. Fetch it as `.github/workflows/regtest.yml` does, then run
//! `MAINNET_HEADERS=<file> cargo test --test mainnet -- --ignored`.

use bitcoin::block::Header;
use bitcoin::consensus::deserialize;
use bitcoin::hashes::{sha256, Hash};
use vault_spv::{ChainPoint, Error, HeaderChain, Network, U256};

const HEADER_COUNT: usize = 32_258;
const HEADERS_SHA256: &str = "7392b8e1a8701a7db4745224e23823c772c5533988b34ad3e56f772781d1e9b3";
const TIP_HASH: &str = "0000000078bb40a0a5aae645f86e144cab79209726b98d74e2f311c6d31aa52e";
const RETARGET_HEIGHT: u32 = 32_256;

#[test]
#[ignore = "needs the pinned mainnet header file in MAINNET_HEADERS"]
fn verifies_the_pinned_mainnet_range_and_its_first_difficulty_change() {
    let path = std::env::var("MAINNET_HEADERS").expect("MAINNET_HEADERS names the header file");
    let bytes = std::fs::read(path).unwrap();
    assert_eq!(bytes.len(), HEADER_COUNT * 80);
    assert_eq!(sha256::Hash::hash(&bytes).to_string(), HEADERS_SHA256);

    let genesis = ChainPoint::genesis(Network::Bitcoin);
    assert_eq!(
        bitcoin::hashes::sha256d::Hash::hash(&bytes[..80]).to_byte_array(),
        genesis.hash
    );
    let chain = HeaderChain::verify(Network::Bitcoin, genesis, &bytes[80..]).unwrap();
    let mut tip = chain.tip().hash;
    tip.reverse();
    assert_eq!(hex(&tip), TIP_HASH);
    assert_eq!(
        chain.header_at(RETARGET_HEIGHT - 1).unwrap().bits(),
        0x1d00_ffff
    );
    assert_eq!(
        chain.header_at(RETARGET_HEIGHT).unwrap().bits(),
        0x1d00_d86a
    );

    let work = bytes
        .as_chunks::<80>()
        .0
        .iter()
        .map(|raw| deserialize::<Header>(raw).unwrap().work())
        .fold(bitcoin::Work::from_be_bytes([0; 32]), |total, work| {
            total + work
        });
    assert_eq!(
        chain.tip().chain_work,
        U256::from_be_bytes(work.to_be_bytes())
    );

    // The retarget follows the first block of the ending period: a different
    // period start time requires different bits for the boundary header.
    let before = chain.point_at(RETARGET_HEIGHT - 1).unwrap();
    let boundary = &bytes[80 * RETARGET_HEIGHT as usize..80 * (RETARGET_HEIGHT as usize + 2)];
    HeaderChain::verify(Network::Bitcoin, before, boundary).unwrap();
    let shifted = ChainPoint {
        period_start_time: before.period_start_time - 86_400,
        ..before
    };
    assert_eq!(
        HeaderChain::verify(Network::Bitcoin, shifted, boundary).unwrap_err(),
        Error::UnexpectedDifficulty
    );
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
