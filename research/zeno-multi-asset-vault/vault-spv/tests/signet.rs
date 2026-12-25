//! Checks headers of the public Signet across a retarget. Its targets lie above
//! mainnet's limit, so mainnet's rules refuse them.
#![cfg(feature = "signet")]

use bitcoin::hashes::{sha256d, Hash};
use bitcoin::hex::{DisplayHex, FromHex};
use vault_spv::{compact_header, ChainPoint, Error, HeaderChain, Network, U256};

const RETARGET_HEIGHT: u32 = 336_672;

struct Block {
    height: u32,
    header: [u8; 80],
}

impl Block {
    fn field(&self, offset: usize) -> u32 {
        u32::from_le_bytes(self.header[offset..offset + 4].try_into().unwrap())
    }

    fn hash(&self) -> [u8; 32] {
        sha256d::Hash::hash(&self.header).to_byte_array()
    }
}

fn blocks() -> Vec<Block> {
    let lines = include_str!("signet.txt").lines();
    lines
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let block = Block {
                height: fields[0].parse().unwrap(),
                header: <[u8; 80]>::from_hex(fields[2]).unwrap(),
            };
            let mut hash = block.hash();
            hash.reverse();
            assert_eq!(hash.to_lower_hex_string(), fields[1]);
            block
        })
        .collect()
}

#[test]
fn signets_headers_follow_its_rules_across_a_retarget() {
    let blocks = blocks();
    let base = ChainPoint {
        hash: blocks[1].hash(),
        height: blocks[1].height,
        bits: blocks[1].field(72),
        time: blocks[1].field(68),
        // The first line is the first block of the period.
        period_start_time: blocks[0].field(68),
        chain_work: U256::ZERO,
    };
    let above = &blocks[2..];
    let records: Vec<u8> = above
        .iter()
        .flat_map(|block| compact_header(&block.header))
        .collect();
    let mut hashes = [[0; 32]; 64];
    let chain = HeaderChain::verify(Network::Signet, base, &records, &mut hashes).unwrap();
    let last = above.last().unwrap();
    assert_eq!(
        (chain.tip().height, chain.tip().hash),
        (last.height, last.hash())
    );
    // The records carry no bits, so the chain has derived the ones after the
    // retarget.
    let bits = |height| chain.header_at(height).unwrap().bits();
    assert_eq!(bits(RETARGET_HEIGHT - 1), 0x1d14_93b8);
    assert_eq!(bits(RETARGET_HEIGHT), 0x1d15_18e7);

    let mut hashes = [[0; 32]; 64];
    let refused = HeaderChain::verify(Network::Bitcoin, base, &records, &mut hashes);
    assert_eq!(refused.unwrap_err(), Error::UnexpectedDifficulty);
}
