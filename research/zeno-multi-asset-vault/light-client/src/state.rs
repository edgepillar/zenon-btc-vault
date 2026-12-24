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

/// What every input reads.
#[derive(Clone, Copy, Debug)]
pub struct Head {
    pub root: Place,
    /// The tip of the best chain.
    pub tip: Place,
    pub clock: u64,
    /// The height of the last input's Momentum.
    pub last: u64,
}

/// A block above the root.
#[derive(Clone, Copy, Debug)]
pub struct Block {
    pub place: Place,
    pub parent: Hash,
}

impl Block {
    pub fn hash(&self) -> &Hash {
        &self.place.point.hash
    }
}

/// The blocks at one height above the root, on whichever branch. If the best
/// chain reaches the height, its block comes first.
#[derive(Clone, Debug, Default)]
pub struct Level {
    /// The clock's time when that block joined the best chain. No block joined
    /// it before its parent.
    pub since: Option<u64>,
    pub blocks: Vec<Block>,
}

impl Level {
    /// The best chain's block.
    pub fn best(&self) -> Option<&Block> {
        self.since.and(self.blocks.first())
    }

    pub fn find(&self, hash: &Hash) -> Option<usize> {
        self.blocks.iter().position(|block| block.hash() == hash)
    }
}

const HEAD: &[u8] = b"head";

fn level_key(height: u32) -> Vec<u8> {
    [b"level/", &height.to_be_bytes()[..]].concat()
}

/// Takes the values of a record one after another.
struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn take<const N: usize>(&mut self) -> [u8; N] {
        let (value, rest) = self.0.split_first_chunk().expect("a whole record");
        self.0 = rest;
        *value
    }

    fn place(&mut self) -> Place {
        Place {
            point: ChainPoint::from_bytes(&self.take()),
            times: core::array::from_fn(|_| u32::from_be_bytes(self.take())),
        }
    }
}

fn put_place(record: &mut Vec<u8>, place: &Place) {
    record.extend(place.point.to_bytes());
    record.extend(place.times.iter().flat_map(|time| time.to_be_bytes()));
}

/// The client's records in any store.
pub trait Records: Store {
    fn head(&self) -> Option<Head> {
        let record = self.get(HEAD)?;
        let mut reader = Reader(&record);
        Some(Head {
            root: reader.place(),
            tip: reader.place(),
            clock: u64::from_be_bytes(reader.take()),
            last: u64::from_be_bytes(reader.take()),
        })
    }

    fn put_head(&mut self, head: &Head) {
        let mut record = Vec::new();
        put_place(&mut record, &head.root);
        put_place(&mut record, &head.tip);
        record.extend(head.clock.to_be_bytes());
        record.extend(head.last.to_be_bytes());
        self.set(HEAD, Some(record));
    }

    /// The blocks at a height above the root.
    fn level(&self, height: u32) -> Level {
        let Some(record) = self.get(&level_key(height)) else {
            return Level::default();
        };
        let mut reader = Reader(&record);
        let since = (reader.take() == [1], u64::from_be_bytes(reader.take()));
        let mut blocks = Vec::new();
        while !reader.0.is_empty() {
            blocks.push(Block {
                place: reader.place(),
                parent: reader.take(),
            });
        }
        Level {
            since: since.0.then_some(since.1),
            blocks,
        }
    }

    fn put_level(&mut self, height: u32, level: &Level) {
        if level.blocks.is_empty() {
            return self.set(&level_key(height), None);
        }
        let mut record = [u8::from(level.since.is_some())].to_vec();
        record.extend(level.since.unwrap_or(0).to_be_bytes());
        for block in &level.blocks {
            put_place(&mut record, &block.place);
            record.extend(block.parent);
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
