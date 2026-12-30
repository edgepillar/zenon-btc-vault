//! Checks the checkpoint-difficulty depth on mainnet headers across a real
//! difficulty drop: the retarget of 3 July 2021 at height 689,472, when the
//! difficulty fell by 27.9 percent.

use bitcoin::hashes::Hash;
use vault_spv::{ChainPoint, Depth, Error, HeaderChain, Network, U256};

/// Room for a chain's hashes that lives as long as the test.
fn hashes() -> &'static mut [[u8; 32]] {
    Box::leak(vec![[0; 32]; 64].into_boxed_slice())
}

const RETARGET_HEIGHT: u32 = 689_472;

struct Block {
    height: u32,
    header: [u8; 80],
}

fn blocks() -> Vec<Block> {
    read(include_str!("mainnet-retarget.txt"))
}

fn read(text: &str) -> Vec<Block> {
    text.lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let header: [u8; 80] = decode(fields[2]).try_into().unwrap();
            let mut hash = bitcoin::hashes::sha256d::Hash::hash(&header).to_byte_array();
            hash.reverse();
            assert_eq!(encode(&hash), fields[1], "height {}", fields[0]);
            Block {
                height: fields[0].parse().unwrap(),
                header,
            }
        })
        .collect()
}

/// The last block of the ending period as a checkpoint. Its chain work is
/// not in the fixture and no check here reads it.
fn checkpoint(period_start: &Block, last: &Block) -> ChainPoint {
    let field =
        |offset: usize| u32::from_le_bytes(last.header[offset..offset + 4].try_into().unwrap());
    ChainPoint {
        hash: bitcoin::hashes::sha256d::Hash::hash(&last.header).to_byte_array(),
        height: last.height,
        bits: field(72),
        time: field(68),
        period_start_time: u32::from_le_bytes(period_start.header[68..72].try_into().unwrap()),
        chain_work: U256::ZERO,
    }
}

/// The blocks' compact records, as a call's evidence carries them.
fn headers(blocks: &[Block]) -> Vec<u8> {
    blocks
        .iter()
        .flat_map(|block| vault_spv::compact_header(&block.header))
        .collect()
}

#[test]
fn a_difficulty_drop_above_the_checkpoint_asks_for_more_blocks() {
    let blocks = blocks();
    assert_eq!(blocks[1].height, RETARGET_HEIGHT - 1);
    assert_eq!(blocks[2].height, RETARGET_HEIGHT);
    let base = checkpoint(&blocks[0], &blocks[1]);
    let above = &blocks[2..];

    // The verifier derives the eased bits from the ending period, as
    // Bitcoin Core does.
    let all = headers(above);
    let chain = HeaderChain::verify(Network::Bitcoin, base, &all, hashes()).unwrap();
    let before = chain.header_at(RETARGET_HEIGHT - 1);
    assert!(before.is_none(), "the checkpoint is not among the headers");
    assert_eq!(base.bits, 0x170e_1ef9);
    assert_eq!(
        chain.header_at(RETARGET_HEIGHT).unwrap().bits(),
        0x1713_98ce
    );
    // The records carry no bits, so each block hashes to its mainnet hash
    // only with the bits that the verifier derived.
    for block in above {
        let hash = bitcoin::hashes::sha256d::Hash::hash(&block.header).to_byte_array();
        assert_eq!(
            chain.hash_at(block.height),
            Some(hash),
            "height {}",
            block.height
        );
        assert_eq!(
            chain.header_at(block.height).unwrap().to_bytes(),
            block.header
        );
    }

    // The depth asks for seven blocks' work at the checkpoint's bits, as
    // rust-bitcoin computes a header's work.
    let header: bitcoin::block::Header =
        bitcoin::consensus::deserialize(&blocks[1].header).unwrap();
    let seven = (0..7).fold(bitcoin::Work::from_be_bytes([0; 32]), |total, _| {
        total + header.work()
    });
    assert_eq!(
        chain.depth_at_checkpoint(7).unwrap().minimum_work,
        U256::from_be_bytes(seven.to_be_bytes())
    );

    // Seven blocks after the drop carry the work of about 5.04 blocks at
    // the checkpoint's difficulty, nine about 6.48 and ten about 7.21.
    for (count, expected) in [
        (7, Err(Error::InsufficientWork)),
        (9, Err(Error::InsufficientWork)),
        (10, Ok(())),
    ] {
        let presented = headers(&above[..count]);
        let chain = HeaderChain::verify(Network::Bitcoin, base, &presented, hashes()).unwrap();
        let depth = chain.depth_at_checkpoint(7).unwrap();
        assert_eq!(
            chain.buried(RETARGET_HEIGHT, &depth).map(|_| ()),
            expected,
            "{count} blocks"
        );
        // Counting blocks alone, seven confirm the first eased block.
        let count_only = Depth {
            minimum_work: U256::ZERO,
            ..depth
        };
        assert!(chain.buried(RETARGET_HEIGHT, &count_only).is_ok());
    }

    // A funding admission's two confirmations need three blocks.
    for (count, expected) in [(2, Err(Error::InsufficientWork)), (3, Ok(()))] {
        let presented = headers(&above[..count]);
        let chain = HeaderChain::verify(Network::Bitcoin, base, &presented, hashes()).unwrap();
        let depth = chain.depth_at_checkpoint(2).unwrap();
        assert_eq!(
            chain.buried(RETARGET_HEIGHT, &depth).map(|_| ()),
            expected,
            "{count} blocks"
        );
    }

    // Once the checkpoint passes the retarget, seven blocks suffice again.
    let passed = chain.point_at(RETARGET_HEIGHT).unwrap();
    let presented = headers(&above[1..8]);
    let chain = HeaderChain::verify(Network::Bitcoin, passed, &presented, hashes()).unwrap();
    let depth = chain.depth_at_checkpoint(7).unwrap();
    chain.buried(RETARGET_HEIGHT + 1, &depth).unwrap();
}

/// One piece with blocks below the retarget and above it. Each of them counts with
/// the work of its own period.
#[test]
fn a_piece_across_the_retarget_counts_each_blocks_own_work() {
    let (blocks, below) = (blocks(), read(include_str!("mainnet-below-retarget.txt")));
    assert_eq!(below[2].height, RETARGET_HEIGHT - 2);
    let base = checkpoint(&blocks[0], &below[0]);
    let piece: Vec<&Block> = below[1..].iter().chain(&blocks[1..6]).collect();
    let records: Vec<u8> = piece
        .iter()
        .flat_map(|block| vault_spv::compact_header(&block.header))
        .collect();
    let chain = HeaderChain::verify(Network::Bitcoin, base, &records, hashes()).unwrap();
    let mut total = bitcoin::Work::from_be_bytes([0; 32]);
    for block in piece {
        let header: bitcoin::block::Header =
            bitcoin::consensus::deserialize(&block.header).unwrap();
        total = total + header.work();
        let point = chain.point_at(block.height).unwrap();
        assert_eq!(point.bits, header.bits.to_consensus());
        assert_eq!(
            point.chain_work,
            U256::from_be_bytes(total.to_be_bytes()),
            "height {}",
            block.height
        );
    }
}

fn decode(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).unwrap())
        .collect()
}

fn encode(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
