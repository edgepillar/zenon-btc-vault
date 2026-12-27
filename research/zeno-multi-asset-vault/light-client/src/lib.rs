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
//! five values, however deep the root lies. And a domain bounds the work of an
//! input, so none may have to go through a whole branch. When another branch
//! takes the lead, only the head changes, and the root moves by a few blocks in
//! each input.
//!
//! `../light-vault-design.md` gives the reasons. This is a prototype, and no part
//! of Zeno.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;
use core::cell::{Cell, RefCell};

mod state;

pub use state::Store;
use state::{Block, Head, Line, Part, Place, Records};

#[cfg(feature = "pieces")]
use vault_spv::Coinbase;
use vault_spv::{
    median_time, ChainPoint, Error, FinalChain, HeaderChain, Inclusion, Network, TxProof,
    WitnessProof, ANCESTOR_TIMES, COMPACT_HEADER_SIZE, MAX_FUTURE_BLOCK_TIME, U256,
};

pub type Hash = [u8; 32];

/// The least version of a header since BIP 65, which mainnet follows from block
/// 388,381 on. Every root lies above that.
const MIN_VERSION: i32 = 4;
/// How many looks a search takes by the blocks' own work before it halves what
/// is left. On mainnet the difficulty changes every 2,016 blocks, so a few do.
const GUESSES: u32 = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rules {
    pub network: Network,
    /// How deep a block must be, itself included, for the root to pass it.
    pub depth: u32,
    /// For how many Momentums it must have been so deep.
    pub delay: u64,
    /// The most that the clock moves between two inputs.
    pub patience: u64,
    /// How many blocks the root passes at most in one input.
    pub steps: u32,
    /// Below the root the client keeps the hash of every block whose height is a
    /// multiple of this. A proof for another one carries the headers up to it.
    pub kept: u32,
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
}

/// A Bitcoin chain in the state of a domain.
#[derive(Clone, Debug)]
pub struct LightClient<S> {
    rules: Rules,
    head: Head,
    store: S,
    /// The work of a block by its bits, which takes a long division. It is no part
    /// of the state.
    works: RefCell<Vec<(u32, U256)>>,
    /// Where the last search for a block that brings the work ended.
    near: Cell<u32>,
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
        let root = Place {
            point: root,
            times: below,
        };
        let start = root.point.height;
        let head = Head {
            root,
            tip: root,
            clock: 0,
            last: height,
            parts: vec![Part {
                from: start,
                line: Line { start, index: 0 },
                since: 0,
            }],
        };
        store.put_head(&head);
        let mut client = Self::open(rules, store).expect("the head");
        if start.is_multiple_of(rules.kept) {
            client.keep(&root.point);
        }
        client
    }

    /// The client that `store` holds.
    pub fn open(rules: Rules, store: S) -> Option<Self> {
        assert!(rules.depth > 0 && rules.steps > 0 && rules.kept > 0);
        assert!(rules.patience < rules.delay);
        let head = store.head()?;
        let works = RefCell::new(Vec::new());
        Some(Self {
            rules,
            head,
            store,
            works,
            near: Cell::new(0),
        })
    }

    pub fn store(&self) -> &S {
        &self.store
    }

    pub fn root(&self) -> &ChainPoint {
        &self.head.root.point
    }

    /// The tip of the best chain.
    pub fn tip(&self) -> &ChainPoint {
        &self.head.tip.point
    }

    /// The hash of the best chain's block at `height`, if the client has it: from
    /// the root on, and that of every `kept`-th block between the first root and
    /// this one.
    pub fn hash_at(&self, height: u32) -> Option<Hash> {
        let root = self.root();
        if height == root.height {
            return Some(root.hash);
        }
        if height < root.height {
            return self.store.final_hash(height);
        }
        self.best(height).map(|(block, _)| block.place.point.hash)
    }

    /// The best chain's block at a height above the root, and the clock's time
    /// when it joined that chain. No block joined it before its parent.
    fn best(&self, height: u32) -> Option<(Block, u64)> {
        let mut parts = self.head.parts.iter().rev();
        let part = parts.find(|part| part.from <= height)?;
        let mut blocks = self.store.level(height).into_iter();
        let block = blocks.find(|block| block.line == part.line)?;
        let since = block.since.max(part.since);
        Some((block, since))
    }

    /// A block from the root on that the client knows at `height`, and its line.
    fn place(&self, height: u32, hash: &Hash) -> Option<(Place, Line)> {
        let Head {
            root, tip, parts, ..
        } = &self.head;
        if *hash == tip.point.hash {
            return Some((*tip, parts.last()?.line));
        }
        if *hash == root.point.hash {
            return Some((*root, parts.first()?.line));
        }
        if height <= root.point.height {
            return None;
        }
        let mut blocks = self.store.level(height).into_iter();
        let block = blocks.find(|block| block.place.point.hash == *hash)?;
        self.leave(height, block.line)?;
        Some((block.place, block.line))
    }

    /// Where the chain up to a line's block at `height` leaves the best chain:
    /// the height of the last block that both have, and the parts of the other
    /// one above it, highest first. Nothing if that lies below the root.
    fn leave(&self, mut height: u32, mut line: Line) -> Option<(u32, Vec<Part>)> {
        let mut parts = Vec::new();
        let mut part = |from, line| {
            let since = self.head.clock;
            parts.push(Part { from, line, since });
        };
        loop {
            // The best chain may hold a part of the same line.
            let mut end = self.tip().height;
            for held in self.head.parts.iter().rev() {
                if held.line == line {
                    let shared = end.min(height);
                    if shared < height {
                        part(shared + 1, line);
                    }
                    return Some((shared, parts));
                }
                end = held.from.saturating_sub(1);
            }
            if line.start <= self.root().height {
                return None;
            }
            part(line.start, line);
            height = line.start - 1;
            line = self.store.level(line.start)[line.index as usize].from;
        }
    }

    /// Lets the clock run up to an input, and moves the root. An input that does
    /// not call this only makes the clock slower.
    #[inline(never)]
    pub fn tick(&mut self, now: Momentum) {
        let passed = now.height.saturating_sub(self.head.last);
        self.head.clock += passed.min(self.rules.patience);
        self.head.last = self.head.last.max(now.height);
        self.settle();
        self.store.put_head(&self.head);
    }

    /// Takes the compact records of headers that follow the block `parent` at
    /// `height`, as many as the verifier checks at once. Those that the client
    /// knows already do no harm. If it knows all of them, this still keeps the
    /// clock running, so a relayer that comes second loses nothing by it.
    pub fn relay(
        &mut self,
        height: u32,
        parent: &Hash,
        records: &[u8],
        now: Momentum,
    ) -> Result<(), Refusal> {
        self.tick(now);
        let parent = self.place(height, parent);
        let (parent, mut line) = parent.ok_or(Refusal::UnknownParent)?;
        let Place {
            point: base,
            mut times,
        } = parent;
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
            before = point;
            // Those that the client knows come first.
            if new.is_empty() {
                let mut blocks = self.store.level(height).into_iter();
                if let Some(known) = blocks.find(|block| block.place.point.hash == point.hash) {
                    line = known.line;
                    continue;
                }
            }
            new.push(Place { point, times });
        }
        self.accept(line, &new)
    }

    /// Keeps blocks that the verifier checked, a chain on a known parent in
    /// `line`, and lets the last one lead if it has more work than the tip.
    fn accept(&mut self, mut line: Line, new: &[Place]) -> Result<(), Refusal> {
        let Some(tip) = new.last() else {
            return Ok(());
        };
        for place in new {
            let start = place.point.height;
            let mut blocks = self.store.level(start);
            let from = line;
            if blocks.iter().any(|block| block.line == from) {
                let index = blocks.len() as u32;
                line = Line { start, index };
            }
            blocks.push(Block {
                place: *place,
                line,
                from,
                since: self.head.clock,
            });
            self.store.put_level(start, &blocks);
        }
        if tip.point.chain_work > self.tip().chain_work {
            self.lead(tip, line);
            self.store.put_head(&self.head);
        }
        Ok(())
    }

    /// For how long the best chain has held the block at `height` together with
    /// those above it that make it `depth` blocks deep, itself included. That
    /// many blocks must also carry the work of as many at the root's
    /// difficulty. The time counts Momentums that others could answer in. A
    /// block up to the root is final.
    pub fn deep_for(&self, height: u32, depth: u32) -> Option<Depth> {
        let (root, tip) = (self.root(), self.tip());
        if height <= root.height {
            return Some(Depth::Final);
        }
        let before = if height == root.height + 1 {
            root.chain_work
        } else {
            let block = self.best(height)?.0.place.point;
            block.chain_work.checked_sub(self.work(block.bits)?)?
        };
        let goal = before.checked_add(self.work_of(depth)?)?;
        let top = height.checked_add(depth.max(1) - 1)?;
        if tip.height < top || tip.chain_work < goal {
            return None;
        }
        Some(Depth::For(self.head.clock - self.since(goal, top)?))
    }

    /// Since when the best chain has had the lowest block, from `top` on, that
    /// brings it to the work `goal`, which the tip has. That is the block at `top`
    /// itself, unless the difficulty has fallen.
    ///
    /// Each block that this looks at costs a proof. A block's own work tells how
    /// many of its kind lie between it and the goal, so a look within the right
    /// stretch of one difficulty leads to the block at once. The root's next step
    /// starts where the last one ended.
    fn since(&self, goal: U256, top: u32) -> Option<u64> {
        let (mut low, mut high) = (top, self.tip().height);
        let mut at = self.near.get().clamp(low, high);
        let mut guesses = 0..GUESSES;
        loop {
            let (block, since) = self.best(at)?;
            let ChainPoint {
                bits, chain_work, ..
            } = block.place.point;
            let own = self.work(bits)?;
            let guess = match goal.checked_sub(chain_work).filter(|work| !work.is_zero()) {
                Some(missing) => {
                    low = at + 1;
                    let (blocks, rest) = times(missing, own);
                    let blocks = blocks.saturating_add(u32::from(rest));
                    at.saturating_add(blocks)
                }
                None => {
                    let (blocks, _) = times(chain_work.checked_sub(goal)?, own);
                    // The block below has less, or does not count.
                    if at == low || blocks == 0 {
                        self.near.set(at);
                        return Some(since);
                    }
                    high = at - 1;
                    at.saturating_sub(blocks)
                }
            };
            // Work only grows along the chain, so halves always find it.
            at = match guesses.next() {
                Some(_) => guess.clamp(low, high),
                None => low + (high - low) / 2,
            };
        }
    }

    /// A transaction in a block of the best chain, however long ago. The whole
    /// headers link that block to the one at `top`, whose hash the client has. One
    /// header is enough from the root on. How deep the block lies says `deep_for`.
    pub fn transaction<'a>(
        &self,
        top: u32,
        headers: &'a [u8],
        proof: &TxProof<'a>,
    ) -> Result<Inclusion<'a>, Error> {
        let chain = self.linked(top, headers)?;
        Ok(self.counted(chain.verify_transaction(proof)?))
    }

    /// The same for a transaction with its witnesses.
    pub fn witness<'a>(
        &self,
        top: u32,
        headers: &'a [u8],
        proof: &WitnessProof<'a>,
    ) -> Result<Inclusion<'a>, Error> {
        let chain = self.linked(top, headers)?;
        Ok(self.counted(chain.verify_witness(proof)?))
    }

    /// `transaction` with a coinbase that the caller has read, whose own field in
    /// the proof does not count.
    #[cfg(feature = "pieces")]
    pub fn transaction_under<'a>(
        &self,
        top: u32,
        headers: &'a [u8],
        coinbase: &Coinbase,
        proof: &TxProof<'a>,
    ) -> Result<Inclusion<'a>, Error> {
        let chain = self.linked(top, headers)?;
        Ok(self.counted(chain.verify_transaction_under(coinbase, proof)?))
    }

    /// `witness` with a coinbase that the caller has read.
    #[cfg(feature = "pieces")]
    pub fn witness_under<'a>(
        &self,
        top: u32,
        headers: &'a [u8],
        coinbase: &Coinbase,
        proof: &WitnessProof<'a>,
    ) -> Result<Inclusion<'a>, Error> {
        let chain = self.linked(top, headers)?;
        Ok(self.counted(chain.verify_witness_under(coinbase, proof)?))
    }

    fn linked<'a>(&self, top: u32, headers: &'a [u8]) -> Result<FinalChain<'a>, Error> {
        let hash = self.hash_at(top).ok_or(Error::BlockNotInChain)?;
        FinalChain::verify(headers, top, &hash).map_err(|error| match error {
            // The headers end at another block.
            Error::UnknownCheckpoint => Error::BlockNotInChain,
            other => other,
        })
    }

    /// Counts the confirmations up to the best chain's tip.
    fn counted<'a>(&self, inclusion: Inclusion<'a>) -> Inclusion<'a> {
        Inclusion {
            confirmations: self.tip().height - inclusion.height + 1,
            ..inclusion
        }
    }

    /// The work of `depth` blocks at the root's difficulty.
    fn work_of(&self, depth: u32) -> Option<U256> {
        let mut part = self.work(self.root().bits)?;
        let (mut work, mut rest) = (U256::ZERO, depth);
        while rest > 0 {
            if rest % 2 == 1 {
                work = work.checked_add(part)?;
            }
            rest /= 2;
            part = double(part)?;
        }
        Some(work)
    }

    /// The work of one block with these bits.
    fn work(&self, bits: u32) -> Option<U256> {
        let mut works = self.works.borrow_mut();
        if let Some((_, work)) = works.iter().find(|(of, _)| *of == bits) {
            return Some(*work);
        }
        let work = U256::block_work(U256::from_compact(bits)?);
        works.push((bits, work));
        Some(work)
    }

    /// Makes the chain up to `tip` the best one. The blocks that it shares
    /// with the last one keep their times.
    fn lead(&mut self, tip: &Place, line: Line) {
        let left = self.leave(tip.point.height, line);
        let (shared, mut parts) = left.expect("a branch above the root");
        // Blocks on the old tip go on with its line and have times of their own.
        if shared == self.tip().height {
            parts.pop();
        }
        self.head.parts.retain(|part| part.from <= shared);
        self.head.parts.extend(parts.into_iter().rev());
        self.head.tip = *tip;
    }

    /// Moves the root up as long as the block above it has been deep enough for
    /// long enough. Each step asks for work at its own root's difficulty, so it
    /// does not matter how many steps one input takes.
    fn settle(&mut self) {
        let Rules {
            depth,
            delay,
            steps,
            ..
        } = self.rules;
        for _ in 0..steps {
            let next = self.root().height + 1;
            match self.deep_for(next, depth) {
                Some(Depth::For(time)) if time >= delay => self.pass(next),
                _ => return,
            }
        }
    }

    /// Leaves the hash of a block that has become the root in the place of its
    /// level, or nothing.
    fn keep(&mut self, root: &ChainPoint) {
        let hash = root
            .height
            .is_multiple_of(self.rules.kept)
            .then_some(&root.hash);
        self.store.put_final(root.height, hash);
    }

    /// Makes the best chain's block at `height` the root. The others at this
    /// height go. Those above that do not descend from it stay until the root
    /// passes them, but nothing leads to them any more.
    fn pass(&mut self, height: u32) {
        let (block, _) = self.best(height).expect("a block of the best chain");
        self.head.root = block.place;
        self.keep(&block.place.point);
        // The first part holds the root.
        let below = self.head.parts.iter().filter(|part| part.from <= height);
        self.head.parts.drain(..below.count() - 1);
    }
}

/// How many times `part` fits into `work`, and whether something is left.
fn times(mut work: U256, part: U256) -> (u32, bool) {
    let mut parts = vec![part];
    while let Some(twice) = double(parts[parts.len() - 1]).filter(|part| *part <= work) {
        parts.push(twice);
    }
    let mut times = 0u32;
    for part in parts.iter().rev() {
        times = times.saturating_mul(2);
        if let Some(rest) = work.checked_sub(*part) {
            (times, work) = (times.saturating_add(1), rest);
        }
    }
    (times, !work.is_zero())
}

fn double(work: U256) -> Option<U256> {
    work.checked_add(work)
}

/// The version of a header, which its compact record starts with.
fn version(record: &[u8]) -> i32 {
    i32::from_le_bytes(record[..4].try_into().expect("four bytes"))
}

#[cfg(test)]
mod tests;
