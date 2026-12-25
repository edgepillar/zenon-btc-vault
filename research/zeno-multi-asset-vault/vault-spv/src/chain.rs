use core::cmp::Ordering;

use crate::hash::sha256d;
use crate::{Error, U256};

/// The size of a serialized Bitcoin block header.
pub const HEADER_SIZE: usize = 80;
/// The size of a header above the checkpoint in a call's evidence: its
/// version, Merkle root, time and nonce. The verifier takes the previous
/// block's hash from the header before it and the bits from the difficulty
/// rule, so the evidence carries neither.
pub const COMPACT_HEADER_SIZE: usize = 44;
const RETARGET_INTERVAL: u32 = 2016;
const TARGET_TIMESPAN: u64 = 14 * 24 * 60 * 60;
/// How far a header's time may run ahead of the clock that checks it, in
/// seconds: Bitcoin Core's `MAX_FUTURE_BLOCK_TIME`.
pub const MAX_FUTURE_BLOCK_TIME: u64 = 2 * 60 * 60;
/// The ancestors whose times join a block's own in its median time past,
/// which every child's time must exceed.
pub const ANCESTOR_TIMES: usize = 10;

/// The median of a block's time and its ten ancestors' times: its median
/// time past.
pub fn median_time(times: &[u32; ANCESTOR_TIMES + 1]) -> u32 {
    let mut sorted = *times;
    sorted.sort_unstable();
    sorted[ANCESTOR_TIMES / 2]
}

/// The consensus profile whose difficulty rules a chain must follow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Network {
    /// Mainnet: the target changes every 2016 blocks within a factor of four.
    Bitcoin,
    /// Bitcoin Core regtest: every block uses the minimum difficulty.
    Regtest,
    /// The public Signet: mainnet's rules with an easier limit. The headers do
    /// not show that its signers made a block, only the block's work.
    #[cfg(feature = "signet")]
    Signet,
}

impl Network {
    fn pow_limit(self) -> U256 {
        match self {
            Self::Bitcoin => U256::from_limbs([u64::MAX, u64::MAX, u64::MAX, 0xffff_ffff]),
            Self::Regtest => U256::from_limbs([u64::MAX, u64::MAX, u64::MAX, u64::MAX >> 1]),
            // 0x377ae << 216, as Core's chain parameters have it.
            #[cfg(feature = "signet")]
            Self::Signet => U256::from_limbs([0, 0, 0, 0x0000_0377_ae00_0000]),
        }
    }

    /// The bits a header at a period boundary must carry, as Bitcoin Core's
    /// `CalculateNextWorkRequired` derives them from the ending period.
    fn next_bits(self, parent: &ChainPoint) -> Result<u32, Error> {
        if self == Self::Regtest {
            return Ok(parent.bits);
        }
        let elapsed = u64::from(parent.time.saturating_sub(parent.period_start_time))
            .clamp(TARGET_TIMESPAN / 4, TARGET_TIMESPAN * 4);
        let target = U256::from_compact(parent.bits).ok_or(Error::UnexpectedDifficulty)?;
        let target = target
            .scale(elapsed, TARGET_TIMESPAN)
            .ok_or(Error::UnexpectedDifficulty)?;
        Ok(target.min(self.pow_limit()).to_compact())
    }
}

/// A read-only view of one 80-byte header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header<'a>(pub(crate) &'a [u8]);

impl<'a> Header<'a> {
    fn field(&self, offset: usize) -> u32 {
        u32::from_le_bytes(self.0[offset..offset + 4].try_into().expect("4-byte field"))
    }

    pub fn bytes(&self) -> &'a [u8] {
        self.0
    }

    pub fn prev_hash(&self) -> &'a [u8; 32] {
        self.0[4..36].try_into().expect("32-byte field")
    }

    pub fn merkle_root(&self) -> &'a [u8; 32] {
        self.0[36..68].try_into().expect("32-byte field")
    }

    pub fn time(&self) -> u32 {
        self.field(68)
    }

    pub fn bits(&self) -> u32 {
        self.field(72)
    }

    /// The block hash in internal byte order.
    pub fn hash(&self) -> [u8; 32] {
        sha256d(self.0)
    }
}

/// The compact record of an 80-byte header, as a call's evidence carries
/// it above the checkpoint.
pub fn compact_header(header: &[u8; HEADER_SIZE]) -> [u8; COMPACT_HEADER_SIZE] {
    let mut record = [0; COMPACT_HEADER_SIZE];
    record[..4].copy_from_slice(&header[..4]);
    record[4..40].copy_from_slice(&header[36..72]);
    record[40..].copy_from_slice(&header[76..]);
    record
}

/// The 80-byte header that a compact record stands for, with the previous
/// block's hash and the bits that the chain derives.
fn assemble(record: &[u8], prev_hash: &[u8; 32], bits: u32) -> [u8; HEADER_SIZE] {
    let mut header = [0; HEADER_SIZE];
    fill(&mut header, record, prev_hash, bits);
    header
}

/// Writes the header that a compact record stands for into `header`.
fn fill(header: &mut [u8; HEADER_SIZE], record: &[u8], prev_hash: &[u8; 32], bits: u32) {
    header[..4].copy_from_slice(&record[..4]);
    header[4..36].copy_from_slice(prev_hash);
    header[36..72].copy_from_slice(&record[4..40]);
    header[72..76].copy_from_slice(&bits.to_le_bytes());
    header[76..].copy_from_slice(&record[40..44]);
}

fn record_time(record: &[u8]) -> u32 {
    u32::from_le_bytes(record[36..40].try_into().expect("4-byte field"))
}

/// A header above the checkpoint: its compact record, with the previous
/// block's hash and the bits that the chain derived for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainHeader<'a> {
    record: &'a [u8],
    prev_hash: [u8; 32],
    bits: u32,
}

impl<'a> ChainHeader<'a> {
    pub fn prev_hash(&self) -> &[u8; 32] {
        &self.prev_hash
    }

    pub fn merkle_root(&self) -> &'a [u8; 32] {
        self.record[4..36].try_into().expect("32-byte field")
    }

    pub fn time(&self) -> u32 {
        record_time(self.record)
    }

    pub fn bits(&self) -> u32 {
        self.bits
    }

    /// The 80-byte header that the block hash commits to.
    pub fn to_bytes(&self) -> [u8; HEADER_SIZE] {
        assemble(self.record, &self.prev_hash, self.bits)
    }
}

/// A block whose header and cumulative work the verifier relies on: a
/// trusted checkpoint, or the tip of a checked chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainPoint {
    /// Block hash in internal byte order.
    pub hash: [u8; 32],
    pub height: u32,
    pub bits: u32,
    pub time: u32,
    /// Timestamp of the first block of this block's difficulty period.
    pub period_start_time: u32,
    /// Work of every block up to and including this one.
    pub chain_work: U256,
}

impl ChainPoint {
    /// The genesis block of a network, the checkpoint of the fixtures.
    pub fn genesis(network: Network) -> Self {
        let (hash, time, bits) = match network {
            Network::Bitcoin => (
                "6fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000",
                1_231_006_505,
                0x1d00_ffff,
            ),
            Network::Regtest => (
                "06226e46111a0b59caaf126043eb5bbf28c34f3a5e332a1fc7b2b73cf188910f",
                1_296_688_602,
                0x207f_ffff,
            ),
            #[cfg(feature = "signet")]
            Network::Signet => (
                "f61eee3b63a380a477a063af32b2bbc97c9ff9f01f2c4225e973988108000000",
                1_598_918_400,
                0x1e03_77ae,
            ),
        };
        let mut bytes = [0; 32];
        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hash[2 * index..2 * index + 2], 16).expect("hex constant");
        }
        Self {
            hash: bytes,
            height: 0,
            bits,
            time,
            period_start_time: time,
            chain_work: U256::block_work(U256::from_compact(bits).expect("genesis target")),
        }
    }

    /// The 80-byte record a contract stores for a checkpoint.
    pub fn to_bytes(&self) -> [u8; 80] {
        let mut bytes = [0; 80];
        bytes[..32].copy_from_slice(&self.hash);
        bytes[32..36].copy_from_slice(&self.height.to_be_bytes());
        bytes[36..40].copy_from_slice(&self.bits.to_be_bytes());
        bytes[40..44].copy_from_slice(&self.time.to_be_bytes());
        bytes[44..48].copy_from_slice(&self.period_start_time.to_be_bytes());
        bytes[48..].copy_from_slice(&self.chain_work.to_be_bytes());
        bytes
    }

    pub fn from_bytes(bytes: &[u8; 80]) -> Self {
        let word = |offset: usize| {
            u32::from_be_bytes(bytes[offset..offset + 4].try_into().expect("4-byte field"))
        };
        Self {
            hash: bytes[..32].try_into().expect("32-byte field"),
            height: word(32),
            bits: word(36),
            time: word(40),
            period_start_time: word(44),
            chain_work: U256::from_be_bytes(bytes[48..].try_into().expect("32-byte field")),
        }
    }
}

/// What a deployment pins for its checkpoint: the record that
/// `ChainPoint::to_bytes` makes, the times of the checkpoint's nine nearest
/// ancestors, oldest first, and its median time past, the first floor on
/// the headers above it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CheckpointPin {
    pub point: ChainPoint,
    pub ancestor_times: [u32; ANCESTOR_TIMES - 1],
    pub floor: u32,
}

impl CheckpointPin {
    /// Derives the pin of the last of `headers`, 80 bytes each, the first
    /// at `first_height`. Each header must commit to the hash of the one
    /// before, meet its own target within the network's limit and keep the
    /// bits of the one before unless it starts a period. The headers must
    /// reach back to the first block of the checkpoint's period, whose time
    /// sets the next target, and to its tenth ancestor, or else start at
    /// the network's genesis block, whose time then stands for the missing
    /// ancestors, as in `HeaderChain::times_to`. A header carries neither
    /// its height nor the chain's cumulative work, so `first_height` and
    /// `chain_work` come from the caller, as a node reports them, and a wrong
    /// height moves the period start that the record keeps. Only headers
    /// from the genesis block prove both, and then `chain_work` must equal
    /// their work. The hash, bits and times follow from the headers.
    pub fn derive(
        network: Network,
        first_height: u32,
        headers: &[[u8; HEADER_SIZE]],
        chain_work: U256,
    ) -> Result<Self, Error> {
        let last = u32::try_from(headers.len())
            .ok()
            .and_then(|count| count.checked_sub(1))
            .and_then(|above| first_height.checked_add(above))
            .ok_or(Error::Malformed)?;
        let period_start = last - last % RETARGET_INTERVAL;
        let tenth = last.saturating_sub(ANCESTOR_TIMES as u32);
        if first_height > period_start.min(tenth) {
            return Err(Error::Malformed);
        }
        let pow_limit = network.pow_limit();
        let mut before: Option<([u8; 32], u32)> = None;
        let mut work = U256::ZERO;
        for (offset, raw) in headers.iter().enumerate() {
            // At most `last`, which fits.
            let height = first_height + offset as u32;
            let header = Header(raw);
            let hash = header.hash();
            match before {
                None if height == 0 && hash != ChainPoint::genesis(network).hash => {
                    return Err(Error::Disconnected);
                }
                Some((hash, _)) if header.prev_hash() != &hash => {
                    return Err(Error::Disconnected);
                }
                Some((_, bits)) if height % RETARGET_INTERVAL != 0 && header.bits() != bits => {
                    return Err(Error::UnexpectedDifficulty);
                }
                _ => {}
            }
            let target = U256::from_compact(header.bits())
                .filter(|target| *target <= pow_limit)
                .ok_or(Error::UnexpectedDifficulty)?;
            if U256::from_le_bytes(hash) > target {
                return Err(Error::InsufficientProofOfWork);
            }
            work = work
                .checked_add(U256::block_work(target))
                .ok_or(Error::Malformed)?;
            before = Some((hash, header.bits()));
        }
        if first_height == 0 && work != chain_work {
            return Err(Error::Malformed);
        }
        let time = |height: u32| Header(&headers[(height - first_height) as usize]).time();
        let times: [u32; ANCESTOR_TIMES + 1] = core::array::from_fn(|index| {
            let back = (ANCESTOR_TIMES - index) as u32;
            time(last.saturating_sub(back).max(first_height))
        });
        let checkpoint = Header(&headers[headers.len() - 1]);
        Ok(Self {
            point: ChainPoint {
                hash: checkpoint.hash(),
                height: last,
                bits: checkpoint.bits(),
                time: checkpoint.time(),
                period_start_time: time(period_start),
                chain_work,
            },
            ancestor_times: times[1..ANCESTOR_TIMES].try_into().expect("nine ancestors"),
            floor: median_time(&times),
        })
    }
}

/// The heaviest tip a contract has accepted so far.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BestTip {
    pub hash: [u8; 32],
    pub chain_work: U256,
}

/// How deep a block must be before a call relies on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Depth {
    /// The block itself counts as the first confirmation.
    pub confirmations: u32,
    /// Work that the block and its descendants must carry together.
    pub minimum_work: U256,
}

/// Headers that extend a checkpoint, from their compact records.
/// Construction links each header to its parent, gives it the bits of the
/// difficulty rule and checks its proof of work.
#[derive(Clone, Copy, Debug)]
pub struct HeaderChain<'a> {
    network: Network,
    base: ChainPoint,
    /// The headers' compact records, from the checkpoint's child upwards.
    headers: &'a [u8],
    /// The hash of each header, as `verify` derived it.
    hashes: &'a [[u8; 32]],
    tip: ChainPoint,
    /// The bits and block work of the first and the last period that the
    /// headers reach, as `verify` derived them, so that later checks need
    /// not divide 256-bit numbers again. Zero bits mark an empty slot.
    works: [(u32, U256); 2],
}

impl<'a> HeaderChain<'a> {
    /// Checks compact records, `COMPACT_HEADER_SIZE` bytes each, from the
    /// child of `base` upwards, and keeps their hashes in `hashes`, whose
    /// length bounds the chain. The chain only borrows them, so moving it
    /// does not copy the hashes. A chain holds fewer headers than a period,
    /// so it reaches at most two of them.
    pub fn verify(
        network: Network,
        base: ChainPoint,
        headers: &'a [u8],
        hashes: &'a mut [[u8; 32]],
    ) -> Result<Self, Error> {
        let records = headers.len() / COMPACT_HEADER_SIZE;
        if !headers.len().is_multiple_of(COMPACT_HEADER_SIZE)
            || records > hashes.len()
            || records >= RETARGET_INTERVAL as usize
        {
            return Err(Error::Malformed);
        }
        let pow_limit = network.pow_limit();
        let mut tip = base;
        // The target and work only change with the bits, so each period
        // decodes them once: (bits, target, work).
        let mut cached = (0, U256::ZERO, U256::ZERO);
        let mut first = (0, U256::ZERO);
        let records = headers.as_chunks::<COMPACT_HEADER_SIZE>().0;
        // Each record overwrites every field of the header it stands for.
        let mut header = [0; HEADER_SIZE];
        for (record, slot) in records.iter().zip(hashes.iter_mut()) {
            let height = tip.height.checked_add(1).ok_or(Error::Malformed)?;
            let starts_period = height % RETARGET_INTERVAL == 0;
            let expected = if starts_period {
                network.next_bits(&tip)?
            } else {
                tip.bits
            };
            if cached.0 != expected || cached.1.is_zero() {
                let target = U256::from_compact(expected)
                    .filter(|target| *target <= pow_limit)
                    .ok_or(Error::UnexpectedDifficulty)?;
                cached = (expected, target, U256::block_work(target));
                if first.0 == 0 {
                    first = (cached.0, cached.2);
                }
            }
            fill(&mut header, record, &tip.hash, expected);
            let hash = sha256d(&header);
            if U256::from_le_bytes(hash) > cached.1 {
                return Err(Error::InsufficientProofOfWork);
            }
            *slot = hash;
            let time = record_time(record);
            tip = ChainPoint {
                hash,
                height,
                bits: expected,
                time,
                period_start_time: if starts_period {
                    time
                } else {
                    tip.period_start_time
                },
                chain_work: tip
                    .chain_work
                    .checked_add(cached.2)
                    .ok_or(Error::Malformed)?,
            };
        }
        let hashes: &'a [[u8; 32]] = hashes;
        Ok(Self {
            network,
            base,
            headers,
            hashes: &hashes[..records.len()],
            tip,
            works: [first, (cached.0, cached.2)],
        })
    }

    /// The first height above the checkpoint that starts a period. Fewer
    /// than `RETARGET_INTERVAL` headers fit in a chain, so the headers below
    /// it carry the first period's bits and those from it the last's.
    fn boundary(&self) -> u32 {
        (self.base.height + 1).next_multiple_of(RETARGET_INTERVAL)
    }

    /// The bits of the header at `height`, as `verify` derived them.
    fn bits_at(&self, height: u32) -> u32 {
        if height >= self.boundary() {
            self.works[1].0
        } else {
            self.works[0].0
        }
    }

    /// The compact record of the header at `height` above the checkpoint.
    fn record_at(&self, height: u32) -> Option<&'a [u8]> {
        let offset = height.checked_sub(self.base.height)?.checked_sub(1)? as usize;
        let start = offset.checked_mul(COMPACT_HEADER_SIZE)?;
        self.headers.get(start..start + COMPACT_HEADER_SIZE)
    }

    /// The work of one block with these bits, from the periods that
    /// `verify` derived when it can.
    fn block_work(&self, bits: u32) -> Option<U256> {
        match self
            .works
            .iter()
            .find(|(known, _)| *known == bits && bits != 0)
        {
            Some((_, work)) => Some(*work),
            None => U256::from_compact(bits).map(U256::block_work),
        }
    }

    pub fn network(&self) -> Network {
        self.network
    }

    pub fn base(&self) -> &ChainPoint {
        &self.base
    }

    pub fn tip(&self) -> &ChainPoint {
        &self.tip
    }

    /// The header at `height`, which must be above the checkpoint.
    pub fn header_at(&self, height: u32) -> Option<ChainHeader<'a>> {
        let record = self.record_at(height)?;
        Some(ChainHeader {
            record,
            prev_hash: self.hash_at(height - 1)?,
            bits: self.bits_at(height),
        })
    }

    /// The hash of the block at `height`, from the checkpoint to the tip.
    pub fn hash_at(&self, height: u32) -> Option<[u8; 32]> {
        if height == self.base.height {
            return Some(self.base.hash);
        }
        let offset = height.checked_sub(self.base.height)?.checked_sub(1)?;
        self.hashes.get(offset as usize).copied()
    }

    /// Whether the chain holds the block with this hash: the checkpoint or
    /// one of the headers above it. A chain usually extends the best tip
    /// by a few blocks, so the search starts at the tip.
    pub fn holds(&self, hash: &[u8; 32]) -> bool {
        self.hashes.iter().rev().any(|known| known == hash) || self.base.hash == *hash
    }

    /// Refuses a header whose time is more than `MAX_FUTURE_BLOCK_TIME`
    /// after `now`, as Bitcoin Core refuses a block that far ahead of its
    /// clock, or not after `floor`. The time of a period's last block sets
    /// the next period's difficulty, so without these bounds a private
    /// branch across a retarget could forge that time and mine the next
    /// blocks at up to a quarter of the difficulty, or at up to four times
    /// it, which packs more work into fewer headers. With the first, the
    /// period can end at most two hours late. Bitcoin requires each block's
    /// time to exceed the median time past of its parent, which never falls
    /// along a chain, so every block above the checkpoint is later than the
    /// checkpoint's own median time past. With that as `floor`, the period
    /// can end early only by the time from the checkpoint's median time
    /// past to its last block. `times_to` and `median_time` derive it.
    pub fn check_time(&self, now: u64, floor: u32) -> Result<(), Error> {
        let latest = now.saturating_add(MAX_FUTURE_BLOCK_TIME);
        for record in self.headers.as_chunks::<COMPACT_HEADER_SIZE>().0 {
            let time = record_time(record);
            if u64::from(time) > latest {
                return Err(Error::TimeTooNew);
            }
            if time <= floor {
                return Err(Error::TimeTooOld);
            }
        }
        Ok(())
    }

    /// The times of the block at `height` and its ten ancestors, oldest
    /// first, from the checkpoint up to the tip. `below` holds the times of
    /// the checkpoint's ten ancestors, oldest first, for the blocks below it.
    /// Only the checkpoint's own height reads `below[0]`, its tenth
    /// ancestor, so a caller that keeps nine asks only for higher blocks.
    pub fn times_to(
        &self,
        height: u32,
        below: &[u32; ANCESTOR_TIMES],
    ) -> Option<[u32; ANCESTOR_TIMES + 1]> {
        if height < self.base.height || height > self.tip.height {
            return None;
        }
        let mut times = [0; ANCESTOR_TIMES + 1];
        // Near the genesis block `below` stands for blocks that do not
        // exist, so the offsets count back from `height`.
        let above = (height - self.base.height) as usize;
        for (index, time) in times.iter_mut().enumerate() {
            let back = ANCESTOR_TIMES - index;
            *time = if back < above {
                record_time(self.record_at(height - back as u32)?)
            } else if back == above {
                self.base.time
            } else {
                below[ANCESTOR_TIMES + above - back]
            };
        }
        Some(times)
    }

    /// Work of the block at `height` and its descendants up to the tip.
    pub fn work_from(&self, height: u32) -> U256 {
        let first = height.max(self.base.height + 1);
        let end = self.tip.height + 1;
        let boundary = self.boundary();
        // The blocks below the boundary carry the first period's work and
        // those from it the last period's.
        let early = boundary.min(end).saturating_sub(first);
        let late = end.saturating_sub(first.max(boundary));
        let part = |blocks: u32, work: U256| {
            work.checked_mul_u64(u64::from(blocks))
                .expect("checked chain work")
        };
        part(early, self.works[0].1)
            .checked_add(part(late, self.works[1].1))
            .expect("checked chain work")
    }

    /// The checked block at `height`, as a checkpoint record.
    pub fn point_at(&self, height: u32) -> Option<ChainPoint> {
        if height == self.base.height {
            return Some(self.base);
        }
        let record = self.record_at(height)?;
        let period_start = height - height % RETARGET_INTERVAL;
        let period_start_time = if period_start > self.base.height {
            record_time(self.record_at(period_start)?)
        } else {
            self.base.period_start_time
        };
        let above = self.work_from(height.checked_add(1)?);
        Some(ChainPoint {
            hash: self.hash_at(height)?,
            height,
            bits: self.bits_at(height),
            time: record_time(record),
            period_start_time,
            chain_work: self.tip.chain_work.checked_sub(above)?,
        })
    }

    /// Fork choice: the presented chain must carry at least the work of the
    /// best tip the contract knows. Equal work counts only for the same tip.
    pub fn check_fork_choice(&self, best: &BestTip) -> Result<(), Error> {
        match self.tip.chain_work.cmp(&best.chain_work) {
            Ordering::Greater => Ok(()),
            Ordering::Equal if self.tip.hash == best.hash => Ok(()),
            Ordering::Equal => Err(Error::EqualWorkFork),
            Ordering::Less => Err(Error::StaleChain),
        }
    }

    pub fn best_tip(&self) -> BestTip {
        BestTip {
            hash: self.tip.hash,
            chain_work: self.tip.chain_work,
        }
    }

    /// The depth of `confirmations` blocks at the checkpoint's difficulty.
    /// The block and its descendants must also carry the work of that many
    /// blocks at the target of the checkpoint that the chain extends.
    ///
    /// A retarget above the checkpoint can ease the target, honestly when
    /// hashrate falls and on a private branch when its miner sets the time
    /// that ends a period. Counting blocks alone would then let easier
    /// blocks confirm a call. With this depth a branch must carry as much
    /// work as at the checkpoint's difficulty, and after a real drop a call
    /// waits for more blocks until the checkpoint passes the retarget.
    pub fn depth_at_checkpoint(&self, confirmations: u32) -> Result<Depth, Error> {
        let minimum_work = self
            .block_work(self.base.bits)
            .ok_or(Error::UnexpectedDifficulty)?
            .checked_mul_u64(u64::from(confirmations))
            .ok_or(Error::UnexpectedDifficulty)?;
        Ok(Depth {
            confirmations,
            minimum_work,
        })
    }

    /// The header of a block above the checkpoint that satisfies `depth`.
    pub fn buried(&self, height: u32, depth: &Depth) -> Result<ChainHeader<'a>, Error> {
        let header = self.header_at(height).ok_or(Error::BlockNotInChain)?;
        if self.tip.height - height + 1 < depth.confirmations {
            return Err(Error::InsufficientConfirmations);
        }
        if self.work_from(height) < depth.minimum_work {
            return Err(Error::InsufficientWork);
        }
        Ok(header)
    }

    /// Shows that this chain no longer holds `block` at `height`, and that it
    /// carries more work than the chain on which the block was recorded.
    pub fn check_reorganized(
        &self,
        recorded_work: U256,
        block: &[u8; 32],
        height: u32,
    ) -> Result<(), Error> {
        if self.tip.chain_work <= recorded_work {
            return Err(Error::StaleChain);
        }
        if height <= self.base.height {
            return Err(Error::BelowCheckpoint);
        }
        if self.hash_at(height).as_ref() == Some(block) {
            return Err(Error::BlockStillInChain);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::vec;

    use super::{ChainPoint, Network, TARGET_TIMESPAN};
    use crate::U256;
    use bitcoin::CompactTarget;

    /// A deterministic generator for targets and timespans.
    fn sequence(seed: &mut u64) -> u64 {
        *seed = seed
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        *seed >> 11
    }

    #[test]
    fn retargets_as_rust_bitcoin_does() {
        let networks = [
            (Network::Bitcoin, bitcoin::Network::Bitcoin.params()),
            #[cfg(feature = "signet")]
            (Network::Signet, bitcoin::Network::Signet.params()),
        ];
        let mut seed = 0x5eed;
        let mut cases = vec![
            (0x1d00_ffff, 0),
            (0x1d00_ffff, u32::MAX),
            (0x1d00_d86a, 1_000_000),
            (0x1e03_77ae, 0),
            (0x1e03_77ae, u32::MAX),
        ];
        for _ in 0..4000 {
            let exponent = 0x04 + (sequence(&mut seed) % 0x1a) as u32;
            let mantissa = 0x8000 + (sequence(&mut seed) % 0x7f_8000) as u32;
            let elapsed = (sequence(&mut seed) % (6 * TARGET_TIMESPAN)) as u32;
            cases.push((exponent << 24 | mantissa, elapsed));
        }
        for (bits, elapsed) in cases {
            let Some(target) = U256::from_compact(bits) else {
                continue;
            };
            let parent = ChainPoint {
                hash: [0; 32],
                height: 2015,
                bits,
                time: elapsed,
                period_start_time: 0,
                chain_work: U256::ZERO,
            };
            for (network, params) in networks {
                if target > network.pow_limit() {
                    continue;
                }
                let expected = CompactTarget::from_next_work_required(
                    CompactTarget::from_consensus(bits),
                    u64::from(elapsed),
                    params,
                );
                assert_eq!(
                    network.next_bits(&parent),
                    Ok(expected.to_consensus()),
                    "bits {bits:08x} over {elapsed} seconds on {network:?}"
                );
            }
            assert_eq!(Network::Regtest.next_bits(&parent), Ok(bits));
        }
    }
}
