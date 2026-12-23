//! Checks the mainnet difficulty rules on the header range that the Phase A
//! workflow pins. Fetch it as `.github/workflows/regtest.yml` does, then run
//! `MAINNET_HEADERS=<file> cargo test --test mainnet -- --ignored`.

use bitcoin::block::Header;
use bitcoin::consensus::deserialize;
use bitcoin::hashes::{sha256, Hash};
use vault_spv::{
    compact_header, median_time, ChainPoint, CheckpointPin, Error, HeaderChain, Network,
    ANCESTOR_TIMES, COMPACT_HEADER_SIZE, U256,
};

const HEADER_COUNT: usize = 32_258;
/// The most headers in one chain here, about what the gas of one call on a
/// mainnet deployment allows.
const MAX_HEADERS: usize = 1_700;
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
    let across = HeaderChain::verify(Network::Bitcoin, before, &boundary, hashes()).unwrap();
    let shifted = ChainPoint {
        period_start_time: before.period_start_time - 86_400,
        ..before
    };
    assert_eq!(
        HeaderChain::verify(Network::Bitcoin, shifted, &boundary, hashes()).unwrap_err(),
        Error::InsufficientProofOfWork
    );

    // A deployment pins a checkpoint's record, its nine nearest ancestors'
    // times and its median time past. Derived from the real headers that
    // reach back to its period's first block and its tenth ancestor, they
    // match the verifier's own at the range's tip, and the verifier's
    // records and the real headers' times on both sides of the first
    // difficulty change.
    let pin = |first: u32, last: u32, chain_work: U256| {
        CheckpointPin::derive(
            Network::Bitcoin,
            first,
            &headers[first as usize..=last as usize],
            chain_work,
        )
    };
    // The times of the block at `height` and its ten ancestors, read from
    // the real headers with rust-bitcoin.
    let real_times = |height: u32| -> [u32; ANCESTOR_TIMES + 1] {
        core::array::from_fn(|index| {
            let raw = &headers[(height - 10) as usize + index];
            deserialize::<Header>(raw).unwrap().time
        })
    };
    let at_tip = pin(tip.height - 10, tip.height, tip.chain_work).unwrap();
    assert_eq!(at_tip.point, tip);
    assert_eq!(at_tip.ancestor_times[..], below[1..]);
    assert_eq!(at_tip.floor, floor);
    assert_eq!(median_time(&real_times(tip.height)), floor);
    // The last block before the change keeps its period's start, 2,015
    // blocks lower, so its pin needs every header from there.
    let period_start = RETARGET_HEIGHT - 2016;
    let last = RETARGET_HEIGHT - 1;
    let ending = pin(period_start, last, before.chain_work).unwrap();
    assert_eq!(ending.point, before);
    let times = real_times(last);
    assert_eq!(ending.ancestor_times[..], times[1..ANCESTOR_TIMES]);
    assert_eq!(ending.floor, median_time(&times));
    assert_eq!(
        pin(period_start + 1, last, before.chain_work),
        Err(Error::Malformed)
    );
    // The first block after it starts its own period, so its pin needs the
    // ten blocks below it and no more.
    let first_of_next = across.point_at(RETARGET_HEIGHT).unwrap();
    let starting = pin(
        RETARGET_HEIGHT - 10,
        RETARGET_HEIGHT,
        first_of_next.chain_work,
    )
    .unwrap();
    assert_eq!(starting.point, first_of_next);
    let times = real_times(RETARGET_HEIGHT);
    assert_eq!(starting.ancestor_times[..], times[1..ANCESTOR_TIMES]);
    assert_eq!(starting.floor, median_time(&times));
    assert_eq!(
        pin(
            RETARGET_HEIGHT - 9,
            RETARGET_HEIGHT,
            first_of_next.chain_work
        ),
        Err(Error::Malformed)
    );
    // The difficulty changes only where a period starts.
    assert_eq!(
        pin(RETARGET_HEIGHT - 10, RETARGET_HEIGHT + 1, U256::ZERO).map(|pin| pin.point.bits),
        Ok(0x1d00_d86a)
    );
}

/// Room for a chain's hashes that lives as long as the test.
fn hashes() -> &'static mut [[u8; 32]] {
    Box::leak(vec![[0; 32]; MAX_HEADERS].into_boxed_slice())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
