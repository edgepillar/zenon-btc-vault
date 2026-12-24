//! A Bitcoin light client for the runtime of a Zeno domain.
//!
//! Anyone relays headers. The client checks each one once, with the vault's
//! verifier, and keeps every known block above its root, on whichever branch,
//! so a heavier branch may arrive piece by piece. The best chain is the one
//! with the most work, and the first of equals.
//!
//! The client sees only what somebody relays, so a miner's private branch is
//! the best chain until somebody relays the public one. A caller therefore
//! asks for how long a block has been so deep in the best chain, and waits
//! long enough for others to answer. The root moves the same way: to the
//! highest block that has been `depth` blocks deep for `delay`. No branch from
//! below it counts afterwards.
//!
//! Time runs in Momentums, but only as far as somebody could answer. While
//! Settlement takes no inputs nobody can, so between two inputs the client's
//! clock moves by `patience` at most. After a pause of any length others still
//! have `delay` less `patience` to answer.
//!
//! `../registrar-spv.md` gives the reasons. This is a prototype, and no part
//! of Zeno.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use vault_spv::{
    median_time, ChainPoint, FinalChain, HeaderChain, Network, ANCESTOR_TIMES, COMPACT_HEADER_SIZE,
    MAX_FUTURE_BLOCK_TIME, U256,
};

pub type Hash = [u8; 32];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rules {
    pub network: Network,
    /// How deep a block must be, itself included, for the root to pass it.
    pub depth: u32,
    /// For how many Momentums it must have been so deep.
    pub delay: u64,
    /// The most that the clock moves between two inputs.
    pub patience: u64,
}

/// When an input arrives: its Momentum's height and time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Momentum {
    pub height: u64,
    pub time: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The headers follow no block that the client knows, or one below its
    /// root.
    UnknownParent,
    /// The verifier refused them.
    Headers(vault_spv::Error),
    /// A header's time is not after the median time past of its parent.
    TimeTooOld,
    /// A header's time is more than two hours after the Momentum's.
    TimeTooNew,
    /// The client knows all of the headers.
    NothingNew,
}

/// A block above the root.
#[derive(Clone, Copy, Debug)]
struct Block {
    point: ChainPoint,
    parent: Hash,
}

/// A block of the best chain, and the clock's time when it joined it.
#[derive(Clone, Copy, Debug)]
struct Link {
    hash: Hash,
    since: u64,
}

#[derive(Clone, Debug)]
pub struct LightClient {
    rules: Rules,
    root: ChainPoint,
    /// The times of the root's ten ancestors, oldest first.
    below: [u32; ANCESTOR_TIMES],
    /// Every known block that descends from the root.
    blocks: BTreeMap<Hash, Block>,
    /// The same blocks by height.
    levels: BTreeMap<u32, Vec<Hash>>,
    /// The best chain by height, from the first root on. No block joined it
    /// before its parent.
    best: BTreeMap<u32, Link>,
    clock: u64,
    last: u64,
}

/// For how long the best chain has had the blocks that make one so deep.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Depth {
    For(u64),
    Final,
}

impl LightClient {
    /// A client that trusts `root`, whose ten ancestors have the times `below`,
    /// oldest first.
    pub fn new(rules: Rules, root: ChainPoint, below: [u32; ANCESTOR_TIMES], height: u64) -> Self {
        assert!(rules.depth > 0 && rules.patience < rules.delay);
        let link = Link {
            hash: root.hash,
            since: 0,
        };
        Self {
            rules,
            root,
            below,
            blocks: BTreeMap::new(),
            levels: BTreeMap::new(),
            best: BTreeMap::from([(root.height, link)]),
            clock: 0,
            last: height,
        }
    }

    pub fn root(&self) -> &ChainPoint {
        &self.root
    }

    /// The tip of the best chain.
    pub fn tip(&self) -> &ChainPoint {
        let (_, link) = self.best.last_key_value().expect("the root at least");
        self.point(&link.hash)
    }

    /// How many blocks the client keeps above its root.
    pub fn known(&self) -> usize {
        self.blocks.len()
    }

    /// The hash of the best chain's block at `height`, from the first root on.
    pub fn hash_at(&self, height: u32) -> Option<Hash> {
        self.best.get(&height).map(|link| link.hash)
    }

    /// Lets the clock run up to an input of any kind, and moves the root.
    pub fn tick(&mut self, now: Momentum) {
        let passed = now.height.saturating_sub(self.last);
        self.clock += passed.min(self.rules.patience);
        self.last = self.last.max(now.height);
        self.settle();
    }

    /// Takes the compact records of headers that follow the block `parent`,
    /// as many as the verifier checks at once. Those that the client knows
    /// already do no harm.
    pub fn relay(&mut self, parent: &Hash, records: &[u8], now: Momentum) -> Result<(), Refusal> {
        self.tick(now);
        if *parent != self.root.hash && !self.blocks.contains_key(parent) {
            return Err(Refusal::UnknownParent);
        }
        let base = *self.point(parent);
        let mut hashes = vec![[0; 32]; records.len() / COMPACT_HEADER_SIZE];
        let chain = HeaderChain::verify(self.rules.network, base, records, &mut hashes)
            .map_err(Refusal::Headers)?;
        let mut times = self.times(&base);
        let mut new = Vec::new();
        for height in base.height + 1..=chain.tip().height {
            let point = chain.point_at(height).expect("a checked header");
            if point.time <= median_time(&times) {
                return Err(Refusal::TimeTooOld);
            }
            if u64::from(point.time) > now.time.saturating_add(MAX_FUTURE_BLOCK_TIME) {
                return Err(Refusal::TimeTooNew);
            }
            times.rotate_left(1);
            times[ANCESTOR_TIMES] = point.time;
            if !self.blocks.contains_key(&point.hash) {
                let parent = chain.hash_at(height - 1).unwrap_or(base.hash);
                new.push(Block { point, parent });
            }
        }
        self.accept(new)
    }

    /// Keeps blocks that the verifier checked, each with a known parent, and
    /// lets the last one lead if it has more work than the tip.
    fn accept(&mut self, new: Vec<Block>) -> Result<(), Refusal> {
        let tip = *new.last().ok_or(Refusal::NothingNew)?;
        for block in new {
            let level = self.levels.entry(block.point.height).or_default();
            level.push(block.point.hash);
            self.blocks.insert(block.point.hash, block);
        }
        if tip.point.chain_work > self.tip().chain_work {
            self.lead(tip);
        }
        Ok(())
    }

    /// For how long the best chain has held the block at `height` together with
    /// those above it that make it `depth` blocks deep, itself included. That
    /// many blocks must also carry the work of as many at the root's
    /// difficulty. The time counts Momentums that others could answer in. A
    /// block that the root has passed is final.
    pub fn deep_for(&self, height: u32, depth: u32) -> Option<Depth> {
        if height <= self.root.height {
            return self.best.get(&height).map(|_| Depth::Final);
        }
        let work = |height: u32| Some(self.point(&self.best.get(&height)?.hash).chain_work);
        let goal = work(height - 1)?.checked_add(self.work_of(depth)?)?;
        let tip = self.tip();
        let mut top = height.checked_add(depth.max(1) - 1)?;
        if tip.height < top || tip.chain_work < goal {
            return None;
        }
        // Work only grows along the chain, so the lowest block that reaches
        // the goal is the one that made the block deep enough.
        let mut end = tip.height;
        while top < end {
            let middle = top + (end - top) / 2;
            if work(middle)? < goal {
                top = middle + 1;
            } else {
                end = middle;
            }
        }
        Some(Depth::For(self.clock - self.best[&top].since))
    }

    /// The links from a final block down to an older one, whose whole headers
    /// the caller brings, for proofs of the transactions in them.
    pub fn settled<'a>(&self, headers: &'a [u8], top: u32) -> Option<FinalChain<'a>> {
        let hash = self.hash_at(top).filter(|_| top <= self.root.height)?;
        FinalChain::verify(headers, top, &hash).ok()
    }

    /// The root or a known block above it.
    fn point(&self, hash: &Hash) -> &ChainPoint {
        self.blocks
            .get(hash)
            .map_or(&self.root, |block| &block.point)
    }

    /// The work of `depth` blocks at the root's difficulty.
    fn work_of(&self, depth: u32) -> Option<U256> {
        let mut part = U256::block_work(U256::from_compact(self.root.bits)?);
        let (mut work, mut rest) = (U256::ZERO, depth);
        while rest > 0 {
            if rest % 2 == 1 {
                work = work.checked_add(part)?;
            }
            rest /= 2;
            part = part.checked_add(part)?;
        }
        Some(work)
    }

    /// The times of a known block and its ten ancestors, oldest first.
    fn times(&self, point: &ChainPoint) -> [u32; ANCESTOR_TIMES + 1] {
        let mut times = [0; ANCESTOR_TIMES + 1];
        let mut hash = point.hash;
        let mut slots = times.iter_mut().rev();
        while let Some(block) = self.blocks.get(&hash) {
            match slots.next() {
                Some(slot) => *slot = block.point.time,
                None => return times,
            }
            hash = block.parent;
        }
        let trusted = core::iter::once(self.root.time).chain(self.below.into_iter().rev());
        for (slot, time) in slots.zip(trusted) {
            *slot = time;
        }
        times
    }

    /// Makes the chain up to `tip` the best one. The blocks that it shares
    /// with the last one keep their times.
    fn lead(&mut self, tip: Block) {
        self.best.split_off(&(tip.point.height + 1));
        let mut block = tip;
        loop {
            let Block { point, parent } = block;
            let link = Link {
                hash: point.hash,
                since: self.clock,
            };
            match self.best.get(&point.height) {
                Some(known) if known.hash == link.hash => return,
                _ => self.best.insert(point.height, link),
            };
            match self.blocks.get(&parent) {
                Some(next) => block = *next,
                None => return,
            }
        }
    }

    /// Moves the root up as long as the block above it has been deep enough for
    /// long enough. Each step asks for work at its own root's difficulty, so it
    /// does not matter how many steps one input takes.
    fn settle(&mut self) {
        let Rules { depth, delay, .. } = self.rules;
        loop {
            let next = self.root.height + 1;
            match self.deep_for(next, depth) {
                Some(Depth::For(time)) if time >= delay => {}
                _ => return,
            }
            let root = self.blocks[&self.best[&next].hash].point;
            self.below.rotate_left(1);
            self.below[ANCESTOR_TIMES - 1] = self.root.time;
            self.root = root;
            self.prune();
        }
    }

    /// Drops the root from the blocks above it, and every branch that does not
    /// descend from it.
    fn prune(&mut self) {
        let mut height = self.root.height;
        let mut gone = self.levels.remove(&height).expect("the root's level");
        for hash in &gone {
            self.blocks.remove(hash);
        }
        gone.retain(|hash| *hash != self.root.hash);
        // A block goes with its parent, so the search ends at the first height
        // where none goes.
        while !gone.is_empty() {
            height += 1;
            let Some(level) = self.levels.get_mut(&height) else {
                return;
            };
            let blocks = &mut self.blocks;
            gone = level
                .extract_if(.., |hash| gone.contains(&blocks[hash].parent))
                .collect();
            for hash in &gone {
                blocks.remove(hash);
            }
        }
    }
}

#[cfg(test)]
mod tests;
