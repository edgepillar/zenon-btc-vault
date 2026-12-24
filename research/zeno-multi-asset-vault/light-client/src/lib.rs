//! A Bitcoin light client for the runtime of a Zeno domain.
//!
//! Anyone relays headers. The client checks each one once, with the vault's
//! verifier and the rules on times and versions, and takes those that Bitcoin
//! Core takes. It keeps every known block above its root, on whichever branch,
//! so a heavier branch may arrive piece by piece. The best chain is the one
//! with the most work, and the first of equals, as in Bitcoin Core.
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
//! The state lies in the domain's store, where a proof has to show every value
//! that an input reads or writes. That costs more than to check a header, so
//! the client keeps together what it needs together: an ordinary block touches
//! eight values, however deep the root lies.
//!
//! `../registrar-spv.md` gives the reasons. This is a prototype, and no part
//! of Zeno.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;

mod state;

pub use state::Store;
use state::{Block, Head, Link, Records};

use vault_spv::{
    median_time, ChainPoint, Error, FinalChain, HeaderChain, Inclusion, Network, TxProof,
    WitnessProof, ANCESTOR_TIMES, COMPACT_HEADER_SIZE, HEADER_SIZE, MAX_FUTURE_BLOCK_TIME, U256,
};

pub type Hash = [u8; 32];

/// The least version of a header since BIP 65, which mainnet follows from block
/// 388,381 on. Every root lies above that.
const MIN_VERSION: i32 = 4;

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
    Headers(Error),
    /// A header's time is not after the median time past of its parent.
    TimeTooOld,
    /// A header's time is more than two hours after the Momentum's.
    TimeTooNew,
    /// A header's version is below 4, the least since BIP 65.
    VersionTooOld,
    /// The client knows all of the headers.
    NothingNew,
}

/// A Bitcoin chain in the state of a domain.
#[derive(Clone, Debug)]
pub struct LightClient<S> {
    rules: Rules,
    head: Head,
    store: S,
}

/// For how long the best chain has had the blocks that make one so deep.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Depth {
    For(u64),
    Final,
}

impl<S: Store> LightClient<S> {
    /// Puts a client into `store` that trusts `root`, whose ten ancestors have
    /// the times `below`, oldest first.
    pub fn new(
        rules: Rules,
        root: ChainPoint,
        below: [u32; ANCESTOR_TIMES],
        height: u64,
        mut store: S,
    ) -> Self {
        let head = Head {
            root,
            below,
            tip: root,
            clock: 0,
            last: height,
        };
        store.put_final(root.height, &root.hash);
        store.put_head(&head);
        Self::open(rules, store).expect("the head")
    }

    /// The client that `store` holds.
    pub fn open(rules: Rules, store: S) -> Option<Self> {
        assert!(rules.depth > 0 && rules.patience < rules.delay);
        let head = store.head()?;
        Some(Self { rules, head, store })
    }

    pub fn store(&self) -> &S {
        &self.store
    }

    pub fn root(&self) -> &ChainPoint {
        &self.head.root
    }

    /// The tip of the best chain.
    pub fn tip(&self) -> &ChainPoint {
        &self.head.tip
    }

    /// The hash of the best chain's block at `height`, from the first root on.
    pub fn hash_at(&self, height: u32) -> Option<Hash> {
        if height <= self.head.root.height {
            return self.store.final_hash(height);
        }
        Some(self.store.level(height).best?.hash)
    }

    /// Lets the clock run up to an input of any kind, and moves the root.
    pub fn tick(&mut self, now: Momentum) {
        let passed = now.height.saturating_sub(self.head.last);
        self.head.clock += passed.min(self.rules.patience);
        self.head.last = self.head.last.max(now.height);
        self.settle();
        self.store.put_head(&self.head);
    }

    /// Takes the compact records of headers that follow the block `parent`,
    /// as many as the verifier checks at once. Those that the client knows
    /// already do no harm.
    pub fn relay(&mut self, parent: &Hash, records: &[u8], now: Momentum) -> Result<(), Refusal> {
        self.tick(now);
        let (base, mut times) = if *parent == self.head.root.hash {
            (self.head.root, self.head.below)
        } else {
            let block = self.store.block(parent).ok_or(Refusal::UnknownParent)?;
            (block.point, block.times)
        };
        let mut hashes = vec![[0; 32]; records.len() / COMPACT_HEADER_SIZE];
        let chain = HeaderChain::verify(self.rules.network, base, records, &mut hashes)
            .map_err(Refusal::Headers)?;
        let mut before = base;
        let mut new = Vec::new();
        let versions = records.chunks(COMPACT_HEADER_SIZE).map(version);
        for (height, version) in (base.height + 1..).zip(versions) {
            let point = chain.point_at(height).expect("a checked header");
            let mut last = [before.time; ANCESTOR_TIMES + 1];
            last[..ANCESTOR_TIMES].copy_from_slice(&times);
            if point.time <= median_time(&last) {
                return Err(Refusal::TimeTooOld);
            }
            if u64::from(point.time) > now.time.saturating_add(MAX_FUTURE_BLOCK_TIME) {
                return Err(Refusal::TimeTooNew);
            }
            if version < MIN_VERSION {
                return Err(Refusal::VersionTooOld);
            }
            times.copy_from_slice(&last[1..]);
            // Those that the client knows come first.
            if !new.is_empty() || self.store.block(&point.hash).is_none() {
                let parent = before.hash;
                new.push(Block {
                    point,
                    parent,
                    times,
                });
            }
            before = point;
        }
        self.accept(new)
    }

    /// Keeps blocks that the verifier checked, a chain on a known parent, and
    /// lets the last one lead if it has more work than the tip.
    fn accept(&mut self, new: Vec<Block>) -> Result<(), Refusal> {
        let tip = *new.last().ok_or(Refusal::NothingNew)?;
        for block in new {
            let height = block.point.height;
            let mut level = self.store.level(height);
            level.known.push(block.point.hash);
            self.store.put_level(height, &level);
            self.store.put_block(&block);
        }
        if tip.point.chain_work > self.head.tip.chain_work {
            self.lead(tip);
            self.store.put_head(&self.head);
        }
        Ok(())
    }

    /// For how long the best chain has held the block at `height` together with
    /// those above it that make it `depth` blocks deep, itself included. That
    /// many blocks must also carry the work of as many at the root's
    /// difficulty. The time counts Momentums that others could answer in. A
    /// block that the root has passed is final.
    pub fn deep_for(&self, height: u32, depth: u32) -> Option<Depth> {
        let Head { root, tip, .. } = &self.head;
        if height <= root.height {
            return self.store.final_hash(height).map(|_| Depth::Final);
        }
        let link = |height: u32| self.store.level(height).best;
        let before = match height - 1 {
            below if below == root.height => root.chain_work,
            below => link(below)?.work,
        };
        let goal = before.checked_add(self.work_of(depth)?)?;
        let top = height.checked_add(depth.max(1) - 1)?;
        if tip.height < top || tip.chain_work < goal {
            return None;
        }
        // The lowest block that reaches the goal is the one that made the
        // block deep enough. It is the first possible one, unless the
        // difficulty has fallen. Work only grows along the chain.
        let (mut low, mut high) = (top, top);
        if link(top)?.work < goal {
            (low, high) = (top + 1, tip.height);
        }
        while low < high {
            let middle = low + (high - low) / 2;
            if link(middle)?.work < goal {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        Some(Depth::For(self.head.clock - link(low)?.since))
    }

    /// A transaction in the block of the best chain that has this whole header,
    /// however long ago. How deep the block lies says `deep_for`.
    pub fn transaction<'a>(
        &self,
        header: &'a [u8; HEADER_SIZE],
        proof: &TxProof<'a>,
    ) -> Result<Inclusion<'a>, Error> {
        let block = self.block_at(proof.height, header)?;
        Ok(self.counted(block.verify_transaction(proof)?))
    }

    /// The same for a transaction with its witnesses.
    pub fn witness<'a>(
        &self,
        header: &'a [u8; HEADER_SIZE],
        proof: &WitnessProof<'a>,
    ) -> Result<Inclusion<'a>, Error> {
        let block = self.block_at(proof.height, header)?;
        Ok(self.counted(block.verify_witness(proof)?))
    }

    fn block_at<'a>(
        &self,
        height: u32,
        header: &'a [u8; HEADER_SIZE],
    ) -> Result<FinalChain<'a>, Error> {
        let hash = self.hash_at(height).ok_or(Error::BlockNotInChain)?;
        FinalChain::verify(header, height, &hash).map_err(|_| Error::BlockNotInChain)
    }

    /// Counts the confirmations up to the best chain's tip.
    fn counted<'a>(&self, inclusion: Inclusion<'a>) -> Inclusion<'a> {
        Inclusion {
            confirmations: self.head.tip.height - inclusion.height + 1,
            ..inclusion
        }
    }

    /// The work of `depth` blocks at the root's difficulty.
    fn work_of(&self, depth: u32) -> Option<U256> {
        let mut part = U256::block_work(U256::from_compact(self.head.root.bits)?);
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

    /// Makes the chain up to `tip` the best one. The blocks that it shares
    /// with the last one keep their times.
    fn lead(&mut self, tip: Block) {
        for height in tip.point.height + 1..=self.head.tip.height {
            let mut level = self.store.level(height);
            level.best = None;
            self.store.put_level(height, &level);
        }
        let before = core::mem::replace(&mut self.head.tip, tip.point);
        let mut block = tip;
        loop {
            let Block { point, parent, .. } = block;
            let mut level = self.store.level(point.height);
            if level.best.is_some_and(|link| link.hash == point.hash) {
                return;
            }
            level.best = Some(Link {
                hash: point.hash,
                since: self.head.clock,
                work: point.chain_work,
            });
            self.store.put_level(point.height, &level);
            if parent == before.hash || parent == self.head.root.hash {
                return;
            }
            block = self.store.block(&parent).expect("a known parent");
        }
    }

    /// Moves the root up as long as the block above it has been deep enough for
    /// long enough. Each step asks for work at its own root's difficulty, so it
    /// does not matter how many steps one input takes.
    fn settle(&mut self) {
        let Rules { depth, delay, .. } = self.rules;
        loop {
            let next = self.head.root.height + 1;
            match self.deep_for(next, depth) {
                Some(Depth::For(time)) if time >= delay => self.pass(next),
                _ => return,
            }
        }
    }

    /// Makes the best chain's block at `height` the root, and drops every
    /// branch that does not descend from it.
    fn pass(&mut self, height: u32) {
        let level = self.store.level(height);
        let hash = level.best.expect("a block of the best chain").hash;
        let root = self.store.block(&hash).expect("a known block");
        self.head.root = root.point;
        self.head.below = root.times;
        self.store.put_final(height, &hash);
        for hash in &level.known {
            self.store.remove_block(hash);
        }
        let mut gone = level.known;
        gone.retain(|other| *other != hash);
        // A block goes with its parent, so the search ends at the first height
        // where none goes.
        let mut height = height;
        while !gone.is_empty() {
            height += 1;
            let mut level = self.store.level(height);
            let orphans = level.known.extract_if(.., |hash| {
                let block = self.store.block(hash).expect("a known block");
                gone.contains(&block.parent)
            });
            gone = orphans.collect();
            for hash in &gone {
                self.store.remove_block(hash);
            }
            if !gone.is_empty() {
                self.store.put_level(height, &level);
            }
        }
    }
}

/// The version of a header, which its compact record starts with.
fn version(record: &[u8]) -> i32 {
    i32::from_le_bytes(record[..4].try_into().expect("four bytes"))
}

#[cfg(test)]
mod tests;
