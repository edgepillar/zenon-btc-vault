//! How the client's state lies in the domain's store.

use alloc::vec::Vec;

use vault_spv::{ChainPoint, ANCESTOR_TIMES};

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
        Place {
            point: ChainPoint::from_bytes(&self.take()),
            times: core::array::from_fn(|_| self.short()),
        }
    }

    fn line(&mut self) -> Line {
        Line {
            start: self.short(),
            index: self.short(),
        }
    }
}

fn put_place(record: &mut Vec<u8>, place: &Place) {
    record.extend_from_slice(&place.point.to_bytes());
    for time in &place.times {
        record.extend_from_slice(&time.to_be_bytes());
    }
}

fn put_line(record: &mut Vec<u8>, line: &Line) {
    record.extend_from_slice(&line.start.to_be_bytes());
    record.extend_from_slice(&line.index.to_be_bytes());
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
        let mut record = Vec::with_capacity(HEAD_SIZE + PART_SIZE * head.parts.len());
        put_place(&mut record, &head.root);
        put_place(&mut record, &head.tip);
        record.extend_from_slice(&head.clock.to_be_bytes());
        record.extend_from_slice(&head.last.to_be_bytes());
        for part in &head.parts {
            record.extend_from_slice(&part.from.to_be_bytes());
            put_line(&mut record, &part.line);
            record.extend_from_slice(&part.since.to_be_bytes());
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
        let mut record = Vec::with_capacity(BLOCK_SIZE * blocks.len());
        for block in blocks {
            put_place(&mut record, &block.place);
            put_line(&mut record, &block.line);
            put_line(&mut record, &block.from);
            record.extend_from_slice(&block.since.to_be_bytes());
        }
        self.set(&level_key(height), Some(record));
    }

    /// The hash of the final block at a height up to the root's, which is all
    /// that stays of its level.
    fn final_hash(&self, height: u32) -> Option<Hash> {
        self.get(&level_key(height))?.try_into().ok()
    }

    fn put_final(&mut self, height: u32, hash: &Hash) {
        self.set(&level_key(height), Some(hash.to_vec()));
    }
}

impl<S: Store> Records for S {}
