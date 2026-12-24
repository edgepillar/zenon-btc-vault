//! A regtest miner, a store and random numbers for the tests.
#![allow(dead_code)]

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use btc_light_client::{Hash, Store};
use sha2::{Digest, Sha256};
use vault_spv::{compact_header, HEADER_SIZE};

pub const REGTEST_BITS: u32 = 0x207f_ffff;

#[derive(Clone, Copy, Debug)]
pub struct Mined {
    pub hash: Hash,
    pub parent: Hash,
    pub height: u32,
    pub time: u32,
    pub header: [u8; HEADER_SIZE],
    /// Whether the header meets its target.
    pub works: bool,
}

/// The compact records of the blocks, as a relayer sends them.
pub fn records(blocks: &[Mined]) -> Vec<u8> {
    let records = blocks.iter().map(|block| compact_header(&block.header));
    records.flatten().collect()
}

/// A store that remembers which keys an input read or wrote.
#[derive(Clone, Default)]
pub struct Kept {
    values: BTreeMap<Vec<u8>, Vec<u8>>,
    read: RefCell<BTreeSet<Vec<u8>>>,
    written: BTreeSet<Vec<u8>>,
}

impl Store for Kept {
    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.read.borrow_mut().insert(key.to_vec());
        self.values.get(key).cloned()
    }

    fn set(&mut self, key: &[u8], value: Option<Vec<u8>>) {
        self.written.insert(key.to_vec());
        self.values.set(key, value);
    }
}

impl Kept {
    /// How many blocks the client keeps above its root.
    pub fn blocks(&self) -> usize {
        // A height above the root has its blocks, and one below only a hash.
        let levels = self
            .values
            .iter()
            .filter(|(key, _)| key.starts_with(b"level/"));
        levels.map(|(_, value)| value.len() / 144).sum()
    }

    /// How many bytes the head takes, which every input reads.
    pub fn head(&self) -> usize {
        self.values[&b"head"[..]].len()
    }

    /// The store before the next input, which has touched nothing yet.
    pub fn afresh(&self) -> Self {
        Self {
            values: self.values.clone(),
            ..Self::default()
        }
    }

    /// How many values the inputs touched since, and how many they wrote.
    pub fn touched(&self) -> (usize, usize) {
        let read = self.read.borrow();
        (read.union(&self.written).count(), self.written.len())
    }
}

/// SplitMix64.
pub struct Random(u64);

impl Random {
    pub fn new(seed: u64) -> Self {
        Self(seed)
    }

    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.0;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        mixed ^ (mixed >> 31)
    }

    /// A number below `limit`.
    pub fn below(&mut self, limit: u64) -> u64 {
        self.next() % limit
    }
}

pub fn header_hash(header: &[u8; 80]) -> Hash {
    Sha256::digest(Sha256::digest(header)).into()
}

/// A block on `parent`, whose hash meets regtest's target or, if not `works`,
/// just does not.
pub fn mine(parent: &Mined, time: u32, works: bool, random: &mut Random) -> Mined {
    mine_version(4, parent, time, works, random)
}

pub fn mine_version(
    version: i32,
    parent: &Mined,
    time: u32,
    works: bool,
    random: &mut Random,
) -> Mined {
    let mut header = [0; 80];
    header[..4].copy_from_slice(&version.to_le_bytes());
    header[4..36].copy_from_slice(&parent.hash);
    for word in header[36..68].chunks_mut(8) {
        word.copy_from_slice(&random.next().to_le_bytes());
    }
    header[68..72].copy_from_slice(&time.to_le_bytes());
    header[72..76].copy_from_slice(&REGTEST_BITS.to_le_bytes());
    let mut nonce = 0u32;
    let hash = loop {
        header[76..].copy_from_slice(&nonce.to_le_bytes());
        let hash = header_hash(&header);
        // The target is 7fffff and zeros, from the highest byte down.
        if (hash[31] < 0x80 && hash[29..] != [0xff, 0xff, 0x7f]) == works {
            break hash;
        }
        nonce += 1;
    };
    Mined {
        hash,
        parent: parent.hash,
        height: parent.height + 1,
        time,
        header,
        works,
    }
}
