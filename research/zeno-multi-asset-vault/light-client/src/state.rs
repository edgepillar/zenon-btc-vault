//! How the client's state lies in the domain's store.

use alloc::vec;
use alloc::vec::Vec;

use vault_spv::{ChainPoint, ANCESTOR_TIMES, U256};

use crate::Hash;

/// The part of a domain's state that is the client's own.
pub trait Store {
    fn get(&self, key: &[u8]) -> Option<Vec<u8>>;
    /// Writes a value, or removes it.
    fn set(&mut self, key: &[u8], value: Option<Vec<u8>>);
}

impl Store for alloc::collections::BTreeMap<Vec<u8>, Vec<u8>> {
    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.get(key).cloned()
    }

    fn set(&mut self, key: &[u8], value: Option<Vec<u8>>) {
        match value {
            Some(value) => self.insert(key.to_vec(), value),
            None => self.remove(key),
        };
    }
}

/// A block and the times of its ten ancestors, oldest first, which is all that
/// a header on it has to fit.
#[derive(Clone, Copy, Debug)]
pub struct Place {
    pub point: ChainPoint,
    pub times: [u32; ANCESTOR_TIMES],
}

/// Blocks one upon the other, without a fork. The first child of a block that
/// the client learns of goes on with its parent's line, and every other child
/// starts a line of its own. A line is named after its first block: by its
/// height, and by its place among the blocks of that height.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Line {
    pub start: u32,
    pub index: u32,
}

/// The part of the best chain from a height on, up to the next part. It lies in
/// one line.
#[derive(Clone, Copy, Debug)]
pub struct Part {
    pub from: u32,
    pub line: Line,
    /// The clock's time when it became a part of the best chain.
    pub since: u64,
}

/// What every input reads.
#[derive(Clone, Debug)]
pub struct Head {
    pub root: Place,
    /// The tip of the best chain.
    pub tip: Place,
    pub clock: u64,
    /// The height of the last input's Momentum.
    pub last: u64,
    /// The best chain from the root up. A part begins wherever the chain once
    /// changed, so there are few of them.
    pub parts: Vec<Part>,
}

/// A block above the root, on whichever branch.
#[derive(Clone, Copy, Debug)]
pub struct Block {
    pub place: Place,
    pub line: Line,
    /// Its parent's line.
    pub from: Line,
    /// The clock's time when the client learned of it.
    pub since: u64,
}

const HEAD: &[u8] = b"head";

/// What the records take: a place and a line, the head besides its parts, one
/// part, and a block.
const PLACE_SIZE: usize = 80 + 4 * ANCESTOR_TIMES;
const LINE_SIZE: usize = 8;
const HEAD_SIZE: usize = 2 * PLACE_SIZE + 16;
const PART_SIZE: usize = 4 + LINE_SIZE + 8;
const BLOCK_SIZE: usize = PLACE_SIZE + 2 * LINE_SIZE + 8;

fn level_key(height: u32) -> [u8; 10] {
    let mut key = *b"level/....";
    key[6..].copy_from_slice(&height.to_be_bytes());
    key
}

/// Numbers of four bytes at fixed places, which take no checks of the length.
struct Shorts<'a, const N: usize>(&'a [u8; N]);

impl<const N: usize> Shorts<'_, N> {
    #[inline(always)]
    fn at(&self, index: usize) -> u32 {
        u32::from_be_bytes(self.0.as_chunks::<4>().0[index])
    }
}

/// Takes the values of a record one after another.
struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn take<const N: usize>(&mut self) -> [u8; N] {
        let (value, rest) = self.0.split_first_chunk().expect("a whole record");
        self.0 = rest;
        *value
    }

    fn short(&mut self) -> u32 {
        u32::from_be_bytes(self.take())
    }

    fn long(&mut self) -> u64 {
        u64::from_be_bytes(self.take())
    }

    fn place(&mut self) -> Place {
        let (hash, numbers, chain_work, times) = (
            self.take(),
            Shorts(&self.take::<16>()),
            U256::from_be_bytes(self.take()),
            Shorts(&self.take::<{ 4 * ANCESTOR_TIMES }>()),
        );
        Place {
            point: ChainPoint {
                hash,
                height: numbers.at(0),
                bits: numbers.at(1),
                time: numbers.at(2),
                period_start_time: numbers.at(3),
                chain_work,
            },
            times: [
                times.at(0),
                times.at(1),
                times.at(2),
                times.at(3),
                times.at(4),
                times.at(5),
                times.at(6),
                times.at(7),
                times.at(8),
                times.at(9),
            ],
        }
    }

    fn line(&mut self) -> Line {
        Line {
            start: self.short(),
            index: self.short(),
        }
    }
}

/// Puts values into a record of the right length one after another, which takes a
/// contract much less gas than to append each of them.
struct Writer<'a>(&'a mut [u8]);

impl Writer<'_> {
    fn put<const N: usize>(&mut self, value: [u8; N]) {
        let rest = core::mem::take(&mut self.0);
        let (place, rest) = rest.split_first_chunk_mut().expect("room for the value");
        *place = value;
        self.0 = rest;
    }

    fn short(&mut self, value: u32) {
        self.put(value.to_be_bytes());
    }

    fn long(&mut self, value: u64) {
        self.put(value.to_be_bytes());
    }

    fn place(&mut self, place: &Place) {
        let ChainPoint {
            hash,
            height,
            bits,
            time,
            period_start_time,
            chain_work,
        } = place.point;
        self.put(hash);
        let numbers = [height, bits, time, period_start_time];
        self.shorts(&numbers);
        self.put(chain_work.to_be_bytes());
        self.shorts(&place.times);
    }

    /// Numbers of four bytes, each at a place that takes no check of the length.
    #[inline(always)]
    fn shorts<const N: usize>(&mut self, values: &[u32; N]) {
        let rest = core::mem::take(&mut self.0);
        let (places, rest) = rest.split_at_mut(4 * N);
        for (place, value) in places.as_chunks_mut::<4>().0.iter_mut().zip(values) {
            *place = value.to_be_bytes();
        }
        self.0 = rest;
    }

    fn line(&mut self, line: &Line) {
        self.short(line.start);
        self.short(line.index);
    }
}

/// The client's records in any store.
pub trait Records: Store {
    fn head(&self) -> Option<Head> {
        let record = self.get(HEAD)?;
        let mut reader = Reader(&record);
        let (root, tip) = (reader.place(), reader.place());
        let (clock, last) = (reader.long(), reader.long());
        let mut parts = Vec::with_capacity(reader.0.len() / PART_SIZE);
        while !reader.0.is_empty() {
            parts.push(Part {
                from: reader.short(),
                line: reader.line(),
                since: reader.long(),
            });
        }
        Some(Head {
            root,
            tip,
            clock,
            last,
            parts,
        })
    }

    fn put_head(&mut self, head: &Head) {
        let mut record = vec![0; HEAD_SIZE + PART_SIZE * head.parts.len()];
        let mut writer = Writer(&mut record);
        writer.place(&head.root);
        writer.place(&head.tip);
        writer.long(head.clock);
        writer.long(head.last);
        for part in &head.parts {
            writer.short(part.from);
            writer.line(&part.line);
            writer.long(part.since);
        }
        self.set(HEAD, Some(record));
    }

    /// The blocks at a height above the root, in the order in which the client
    /// learned of them.
    fn level(&self, height: u32) -> Vec<Block> {
        let record = self.get(&level_key(height)).unwrap_or_default();
        let mut reader = Reader(&record);
        let mut blocks = Vec::with_capacity(reader.0.len() / BLOCK_SIZE);
        while !reader.0.is_empty() {
            blocks.push(Block {
                place: reader.place(),
                line: reader.line(),
                from: reader.line(),
                since: reader.long(),
            });
        }
        blocks
    }

    fn put_level(&mut self, height: u32, blocks: &[Block]) {
        let mut record = vec![0; BLOCK_SIZE * blocks.len()];
        let mut writer = Writer(&mut record);
        for block in blocks {
            writer.place(&block.place);
            writer.line(&block.line);
            writer.line(&block.from);
            writer.long(block.since);
        }
        self.set(&level_key(height), Some(record));
    }

    /// The hash of the final block at a height below the root's, if it was kept.
    /// Nothing else stays of its level.
    fn final_hash(&self, height: u32) -> Option<Hash> {
        self.get(&level_key(height))?.try_into().ok()
    }

    fn put_final(&mut self, height: u32, hash: Option<&Hash>) {
        self.set(&level_key(height), hash.map(|hash| hash.to_vec()));
    }
}

impl<S: Store> Records for S {}
