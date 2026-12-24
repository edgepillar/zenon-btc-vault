//! How the client's state lies in the domain's store.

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

/// What every input reads.
#[derive(Clone, Copy, Debug)]
pub struct Head {
    pub root: ChainPoint,
    /// The times of the root's ten ancestors, oldest first.
    pub below: [u32; ANCESTOR_TIMES],
    /// The tip of the best chain.
    pub tip: ChainPoint,
    pub clock: u64,
    /// The height of the last input's Momentum.
    pub last: u64,
}

/// A block above the root.
#[derive(Clone, Copy, Debug)]
pub struct Block {
    pub point: ChainPoint,
    pub parent: Hash,
    /// The times of its ten ancestors, oldest first.
    pub times: [u32; ANCESTOR_TIMES],
}

/// A block of the best chain, and the clock's time when it joined it. No block
/// joined it before its parent.
#[derive(Clone, Copy, Debug)]
pub struct Link {
    pub hash: Hash,
    pub since: u64,
    pub work: U256,
}

/// The blocks at one height above the root.
#[derive(Clone, Debug, Default)]
pub struct Level {
    pub best: Option<Link>,
    /// All of them, on whichever branch.
    pub known: Vec<Hash>,
}

const HEAD: &[u8] = b"head";

fn block_key(hash: &Hash) -> Vec<u8> {
    [b"block/", &hash[..]].concat()
}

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

    fn times(&mut self) -> [u32; ANCESTOR_TIMES] {
        core::array::from_fn(|_| u32::from_be_bytes(self.take()))
    }

    fn point(&mut self) -> ChainPoint {
        ChainPoint::from_bytes(&self.take())
    }
}

fn put_times(record: &mut Vec<u8>, times: &[u32; ANCESTOR_TIMES]) {
    record.extend(times.iter().flat_map(|time| time.to_be_bytes()));
}

/// The client's records in any store.
pub trait Records: Store {
    fn head(&self) -> Option<Head> {
        let record = self.get(HEAD)?;
        let mut reader = Reader(&record);
        Some(Head {
            root: reader.point(),
            below: reader.times(),
            tip: reader.point(),
            clock: u64::from_be_bytes(reader.take()),
            last: u64::from_be_bytes(reader.take()),
        })
    }

    fn put_head(&mut self, head: &Head) {
        let mut record = head.root.to_bytes().to_vec();
        put_times(&mut record, &head.below);
        record.extend(head.tip.to_bytes());
        record.extend(head.clock.to_be_bytes());
        record.extend(head.last.to_be_bytes());
        self.set(HEAD, Some(record));
    }

    fn block(&self, hash: &Hash) -> Option<Block> {
        let record = self.get(&block_key(hash))?;
        let mut reader = Reader(&record);
        Some(Block {
            point: reader.point(),
            parent: reader.take(),
            times: reader.times(),
        })
    }

    fn put_block(&mut self, block: &Block) {
        let mut record = block.point.to_bytes().to_vec();
        record.extend(block.parent);
        put_times(&mut record, &block.times);
        self.set(&block_key(&block.point.hash), Some(record));
    }

    fn remove_block(&mut self, hash: &Hash) {
        self.set(&block_key(hash), None);
    }

    /// The blocks at a height above the root.
    fn level(&self, height: u32) -> Level {
        let Some(record) = self.get(&level_key(height)) else {
            return Level::default();
        };
        let mut reader = Reader(&record);
        let best = (reader.take() == [1]).then(|| Link {
            hash: reader.take(),
            since: u64::from_be_bytes(reader.take()),
            work: U256::from_be_bytes(reader.take()),
        });
        Level {
            best,
            known: reader.0.as_chunks().0.to_vec(),
        }
    }

    fn put_level(&mut self, height: u32, level: &Level) {
        if level.known.is_empty() {
            return self.set(&level_key(height), None);
        }
        let mut record = [u8::from(level.best.is_some())].to_vec();
        if let Some(link) = &level.best {
            record.extend(link.hash);
            record.extend(link.since.to_be_bytes());
            record.extend(link.work.to_be_bytes());
        }
        record.extend(level.known.as_flattened());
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
