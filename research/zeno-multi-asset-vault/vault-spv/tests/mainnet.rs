//! Checks the mainnet difficulty rules on the header range that the Phase A
//! workflow pins. Fetch it as `.github/workflows/regtest.yml` does, then run
//! `MAINNET_HEADERS=<file> cargo test --test mainnet -- --ignored`.

use bitcoin::block::Header;
use bitcoin::consensus::deserialize;
use bitcoin::hashes::{sha256, Hash};
use vault_spv::{
    compact_header, median_time, ChainHashes, ChainPoint, Error, HeaderChain, Network,
    ANCESTOR_TIMES, COMPACT_HEADER_SIZE, MAX_HEADERS, U256,
};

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
    let headers = bytes.as_chunks::<80>().0;
    let records: Vec<u8> = headers[1..].iter().flat_map(compact_header).collect();
    let real_hash = |height: u32| {
        bitcoin::hashes::sha256d::Hash::hash(&headers[height as usize]).to_byte_array()
    };

    let genesis = ChainPoint::genesis(Network::Bitcoin);
    assert_eq!(real_hash(0), genesis.hash);
    // One chain holds at most MAX_HEADERS records, so the range is checked
    // in chains that each extend the tip of the one before. The records
    // carry no bits: every header hashes to its real hash only with the
    // bits that the verifier derived. Every header is later than the median
    // time past of the chain it extends, which the floor stands for.
    let mut tip = genesis;
    // The genesis block has no ancestors; its own time stands for them.
    let mut below = [genesis.time; ANCESTOR_TIMES];
    let mut floor = genesis.time;
    let mut before = None;
    for segment in records.chunks(COMPACT_HEADER_SIZE * MAX_HEADERS) {
        let chain = HeaderChain::verify(Network::Bitcoin, tip, segment, hashes()).unwrap();
        assert_eq!(chain.check_time(u64::MAX, floor), Ok(()));
        let times = chain.times_to(chain.tip().height, &below).unwrap();
        floor = median_time(&times);
        below.copy_from_slice(&times[..ANCESTOR_TIMES]);
        for height in tip.height + 1..=chain.tip().height {
            assert_eq!(
                chain.hash_at(height),
                Some(real_hash(height)),
                "height {height}"
            );
            if height == RETARGET_HEIGHT - 1 {
                assert_eq!(chain.header_at(height).unwrap().bits(), 0x1d00_ffff);
                before = chain.point_at(height);
            }
            if height == RETARGET_HEIGHT {
                assert_eq!(chain.header_at(height).unwrap().bits(), 0x1d00_d86a);
            }
        }
        tip = *chain.tip();
    }
    let mut tip_hash = tip.hash;
    tip_hash.reverse();
    assert_eq!(hex(&tip_hash), TIP_HASH);

    let work = headers
        .iter()
        .map(|raw| deserialize::<Header>(raw).unwrap().work())
        .fold(bitcoin::Work::from_be_bytes([0; 32]), |total, work| {
            total + work
        });
    assert_eq!(tip.chain_work, U256::from_be_bytes(work.to_be_bytes()));

    // The retarget follows the first block of the ending period: from a
    // different period start time the verifier derives other bits for the
    // boundary header, which then misses the mainnet target.
    let before = before.unwrap();
    let boundary: Vec<u8> = headers[RETARGET_HEIGHT as usize..RETARGET_HEIGHT as usize + 2]
        .iter()
        .flat_map(compact_header)
        .collect();
    HeaderChain::verify(Network::Bitcoin, before, &boundary, hashes()).unwrap();
    let shifted = ChainPoint {
        period_start_time: before.period_start_time - 86_400,
        ..before
    };
    assert_eq!(
        HeaderChain::verify(Network::Bitcoin, shifted, &boundary, hashes()).unwrap_err(),
        Error::InsufficientProofOfWork
    );
}

/// Room for a chain's hashes that lives as long as the test.
fn hashes() -> &'static mut ChainHashes {
    Box::leak(Box::default())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
