//! Multi-asset vault fixture that checks Bitcoin SPV evidence in place of a
//! registrar.
//!
//! It keeps the deposit, registration, authorization and refund rules of
//! `../contract`. Each call that the registrar attested there takes headers
//! and an inclusion proof here, which `vault-spv` verifies. Anyone may relay
//! the evidence. The funding transaction commits to the outpoint's
//! assignment, so a relayer cannot redirect an admission.
//!
//! The contract keeps the hash of the current checkpoint and of every height
//! that is a multiple of `MAX_ADVANCE` it has passed. An advance proposes a
//! checkpoint, which `finalize_checkpoint` stores `CHECKPOINT_DELAY`
//! Momentums later unless a heavier chain without it replaced the proposal.
//! A higher block on a chain that holds the proposal waits out its own
//! delay beside it, and no proposal on that chain removes another, so a
//! short or late proposal never holds back a longer one.
//! Every evidence-carrying call except the advance and its finalization also
//! accepts a block that the checkpoint has passed, through header links from
//! that block to a stored checkpoint, so an advance cannot strand an
//! admission or a refund. Headers above the checkpoint may not run more than
//! two hours ahead of the Momentum's time, the limit that Bitcoin Core sets
//! against its own clock, and must be later than the checkpoint's median
//! time past, which Bitcoin's own rule implies.
//!
//! The fixture runs on regtest and starts at its genesis block. A mainnet
//! deployment changes `NETWORK`, pins a recent `CHECKPOINT` with its nine
//! nearest ancestors' times and its median time past, which
//! `vault_spv::CheckpointPin::derive` takes from the real headers, and sets
//! its own depths. See `../registrar-spv.md` for the design and what stays
//! trusted.
#![no_std]

use core::cell::UnsafeCell;
use sha3::{Digest, Sha3_256};
use vault_spv::{
    ANCESTOR_TIMES, BestTip, ChainPoint, FinalChain, FundingTerms, HeaderChain, Inclusion, Network,
    RefundTerms, TxProof, U256 as Work, WitnessProof, check_csv_refund, check_funding, median_time,
    split_evidence, split_final_evidence,
};
use zeno_contract::prelude::*;

// The L1 ZNN and QSR token standard bytes, wrapped using the SDK's AssetId layout.
const ZNN: AssetId =
    AssetId::from_zts([0x14, 0xe6, 0x63, 0x18, 0xc6, 0x31, 0x8c, 0x63, 0x18, 0xc6]);
const QSR: AssetId =
    AssetId::from_zts([0x04, 0x06, 0x63, 0x18, 0xc6, 0x31, 0x8c, 0x63, 0x18, 0xc6]);

const NETWORK: Network = Network::Regtest;
/// The regtest genesis block as an 80-byte checkpoint record: hash,
/// height, bits, time, period start time and chain work. A test checks it
/// against `ChainPoint::genesis`, which the contract does not call because
/// deriving the work divides 256-bit numbers on every call.
const CHECKPOINT: [u8; 80] = [
    0x06, 0x22, 0x6e, 0x46, 0x11, 0x1a, 0x0b, 0x59, 0xca, 0xaf, 0x12, 0x60, 0x43, 0xeb, 0x5b, 0xbf,
    0x28, 0xc3, 0x4f, 0x3a, 0x5e, 0x33, 0x2a, 0x1f, 0xc7, 0xb2, 0xb7, 0x3c, 0xf1, 0x88, 0x91, 0x0f,
    0x00, 0x00, 0x00, 0x00, 0x20, 0x7f, 0xff, 0xff, 0x4d, 0x49, 0xe5, 0xda, 0x4d, 0x49, 0xe5, 0xda,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
];
/// The times of the nine blocks below `CHECKPOINT`, oldest first. With
/// its own time and its tenth ancestor's, they make its median time past,
/// and a finalization, which moves the checkpoint at least one block,
/// needs no older one for the next. The regtest genesis block has no
/// ancestors, so its own time stands for them, which can only lower the
/// median; a mainnet deployment pins the real times of its checkpoint's
/// ancestors.
const CHECKPOINT_ANCESTOR_TIMES: [u32; ANCESTORS] = [1_296_688_602; ANCESTORS];
/// The median time past of `CHECKPOINT`, which every block above it must
/// be later than; a mainnet deployment derives it from the checkpoint and
/// its ten ancestors. A test checks all three pins against the pin that
/// `vault_spv::CheckpointPin::derive` takes from the genesis header.
const CHECKPOINT_FLOOR: u32 = 1_296_688_602;
/// The ancestors' times that the vault keeps: all but the tenth.
const ANCESTORS: usize = ANCESTOR_TIMES - 1;

/// The stored checkpoint, with the floor on the times of the headers above
/// it, its median time past; the times of its two nearest ancestors, whose
/// other seven only a finalization reads; and the Momentum height of the
/// finalization that stored it, if any.
struct Checkpoint {
    point: ChainPoint,
    floor: u32,
    nearest: [u32; 2],
    moved: Option<u64>,
}
const CSV_DELAY: u16 = 6;
/// The Phase A funding check: the block and one descendant. Together they
/// must also carry the work of two blocks at the checkpoint's difficulty.
const FUNDING_CONFIRMATIONS: u32 = 2;
/// The ZNN, in its smallest unit, that each admission pays for the storage
/// quota that its eight leaves take, 704 bytes. Without it anyone could fill
/// a vault's quota with dust outputs that they spend back. A deployment sets
/// it at least at its domain's state price for those bytes; the fixture asks
/// for one ZNN.
const ADMISSION_FEE: u64 = 100_000_000;
/// The Phase A refund check: the block and six descendants, with the work
/// of seven blocks at the checkpoint's difficulty.
const REFUND_CONFIRMATIONS: u32 = 7;
/// An advanced checkpoint trails the presented tip by this many blocks. The
/// design requires at least the deepest call's depth, the refund's seven
/// blocks. With the probe's six, the advance that a refund's seventh
/// confirmation allows would move the checkpoint onto the refund block.
const CHECKPOINT_DEPTH: u32 = 7;
/// The most blocks one advance moves the checkpoint. A final proof carries
/// the headers from its block up to the next stored checkpoint, so the gap
/// between stored checkpoints bounds it. 48 whole headers take 3,840 bytes,
/// which leaves most final proofs room in a payload of 8,192 bytes, below
/// which Settlement takes it in one send. The proposals' bits also fit one
/// 64-bit leaf this way.
///
/// Checkpoint hashes stay stored at its multiples, so a final link stays
/// within 48 headers when an advance drops the previous checkpoint's hash.
/// Stored hashes then grow by one per 48 blocks, however often anyone
/// advances.
const MAX_ADVANCE: u32 = 48;
/// Momentums between a checkpoint's proposal and its finalization. A miner
/// that mines `CHECKPOINT_DEPTH + 1` blocks on a private branch can propose
/// a checkpoint on it, but it is finalized only if a chain that holds it is
/// still the best presented tip after the delay. Until then any relayer can
/// present the heavier public chain. The regtest fixture uses about five
/// minutes of Momentums.
pub const CHECKPOINT_DELAY: u64 = 30;
/// Momentums after its proposal within which a finalization stores a
/// checkpoint at once. The delays run on while Settlement takes no inputs,
/// as while its domain is paused, so a block proposed just before a pause
/// could become the checkpoint right after it, before any relayer could
/// answer. A later finalization therefore starts a second delay, unless its
/// chain has `MAX_HEADERS`: no relayer could present a heavier one then, and
/// only a move of the checkpoint lets a call reach higher. The regtest
/// fixture uses twice the delay.
pub const PROPOSAL_LIFE: u64 = 60;
/// The fewest blocks by which a proposal must lie above the highest one
/// already waiting, unless it is the full move of `MAX_ADVANCE` blocks.
const PROPOSAL_STEP: u32 = 8;
/// A block short of the full move is proposed only while fewer than this
/// many proposals wait. No proposal on a chain replaces a lower one, and the
/// full move is taken beside any number, so at most eight wait at once.
const MAX_PROPOSALS: u32 = 7;
/// The most compact headers that one call carries above the checkpoint.
/// Settlement takes a payload of more than 8,192 bytes, 185 headers, in
/// chunks, so gas bounds a chain and not the payload. A header costs about
/// 52,000 gas and an input may use 100 million, so a mainnet deployment can
/// take 1,700, about twelve days of blocks. The regtest fixture takes 370.
pub const MAX_HEADERS: u32 = 370;
/// A call that records a best tip at least this far above the checkpoint,
/// with no proposal waiting, also proposes the block that an advance over
/// its chain would. A heavier chain must then outweigh that tip within the
/// rest of `MAX_HEADERS`, which a branch at that edge can tie and a branch
/// of harder blocks can outweigh. The proposal keeps the checkpoint moving:
/// once its delay has passed, a chain that holds it finalizes it without
/// outweighing the best tip, and a call reaches higher again.
const EDGE: u32 = MAX_HEADERS - MAX_ADVANCE;

/// Room for the hashes of the headers that a call presents. A module has 32
/// KiB of stack, too little for `MAX_HEADERS` of them, so they take static
/// memory, which every call finds cleared.
struct Room(UnsafeCell<[[u8; 32]; MAX_HEADERS as usize]>);

// SAFETY: a module runs on one thread.
unsafe impl Sync for Room {}

static ROOM: Room = Room(UnsafeCell::new([[0; 32]; MAX_HEADERS as usize]));
/// Momentums that must pass between a refund's claim and its delivery. A
/// forged refund on a private branch can be delivered only while no relayer
/// presents the heavier public chain, and the depositor chooses when to
/// claim and approve. The delay gives relayers that time: once the public
/// chain is the best tip, the forged chain is stale for the approval. A
/// delivery from evidence above the checkpoint proves the claim's anchor and
/// also waits as long after the best tip last moved to a chain without the
/// one before, so a branch that a relayer overtook must outweigh the public
/// chain again for a whole delay, not only the tip that the relayer last
/// presented. The regtest fixture uses about ten minutes of Momentums.
pub const DELIVERY_DELAY: u64 = 60;
/// Momentums after its claim within which a refund can be delivered. Like a
/// proposal's, a claim's delay can run out while nobody could answer, so the
/// owner of an older claim has to claim again. The regtest fixture uses
/// twice the delay.
pub const CLAIM_LIFE: u64 = 120;
/// Momentums that a delivery from evidence above the checkpoint waits after
/// the checkpoint moves. A branch that ties the public chain with
/// `MAX_HEADERS` cannot deliver, but a move lets a call reach up to
/// `MAX_ADVANCE` blocks higher, so the branch could deliver then before
/// relayers present the heavier public chain. The wait gives them an
/// interval and a call; the regtest fixture uses about three minutes of
/// Momentums.
pub const MOVE_DELAY: u64 = 18;

#[contract]
mod vault {
    use super::*;

    const P2TR_DUST_SATS: u64 = 330;
    const MAX_BITCOIN_SATS: u64 = 21_000_000 * 100_000_000;

    // The registrar-backed contract's leaves, at its namespaces.
    #[storage(0x01, key(owner, funding_txid, funding_vout))]
    const ASSETS: Map<(Caller, Hash32, u32), AssetId> = Map::new();

    #[storage(0x02, key(owner, funding_txid, funding_vout))]
    const PAYOUTS: Map<(Caller, Hash32, u32), u64> = Map::new();

    #[storage(0x03, key(owner, funding_txid, funding_vout))]
    const RECIPIENTS: Map<(Caller, Hash32, u32), Hash32> = Map::new();

    #[storage(0x04, key(owner, funding_txid, funding_vout))]
    const AUTHORIZATIONS: Map<(Caller, Hash32, u32), u64> = Map::new();

    #[storage(0x05, key(funding_txid, funding_vout))]
    const FUNDING_OWNERS: Map<(Hash32, u32), Caller> = Map::new();

    #[storage(0x06, key(funding_txid, funding_vout))]
    const REGISTRATIONS: Map<(Hash32, u32), u64> = Map::new();

    #[storage(0x07, key(funding_txid, funding_vout))]
    const DEPOSITORS: Map<(Hash32, u32), L1Address> = Map::new();

    #[storage(0x08, key(funding_txid, funding_vout))]
    const BITCOIN_REFUNDS: Map<(Hash32, u32), Hash32> = Map::new();

    #[storage(0x09, key(funding_txid, funding_vout))]
    const REFUND_CLAIMS: Map<(Hash32, u32), u64> = Map::new();

    /// The block of the active refund anchor. A claim records against it,
    /// and anchor changes stop once a claim exists.
    #[storage(0x0a, key(funding_txid, funding_vout))]
    const REFUND_ANCHORS: Map<(Hash32, u32), Hash32> = Map::new();

    #[storage(0x0b, key(funding_txid, funding_vout))]
    const REFUND_ANCHOR_REVISIONS: Map<(Hash32, u32), u64> = Map::new();

    #[storage(0x0c, key(funding_txid, funding_vout))]
    const REFUND_DELIVERIES: Map<(Hash32, u32), u64> = Map::new();

    /// The block that proved the refund when the withdrawal was emitted.
    #[storage(0x0d, key(funding_txid, funding_vout))]
    const REFUND_DELIVERY_BLOCKS: Map<(Hash32, u32), Hash32> = Map::new();

    #[storage(0x0e, key(funding_txid, funding_vout))]
    const REFUND_DELIVERY_COMMITMENTS: Map<(Hash32, u32), Hash32> = Map::new();

    // The SPV state that replaces the registrar. Until the first advance,
    // the checkpoint is `CHECKPOINT`, and until a chain is accepted the best
    // tip is the checkpoint.
    #[storage(0x10)]
    const CHECKPOINT_HASH: Item<Hash32> = Item::new();

    #[storage(0x11)]
    const CHECKPOINT_WORK: Item<U256> = Item::new();

    /// Height, bits, time and period start time; the floor on the times of
    /// the headers above the checkpoint; the Momentum height of the
    /// finalization that stored it, from which `MOVE_DELAY` runs; and the
    /// times of its two nearest ancestors, the nearer last; all big-endian.
    #[storage(0x12)]
    const CHECKPOINT_FIELDS: Item<[u8; 32]> = Item::new();

    #[storage(0x13)]
    const BEST_HASH: Item<Hash32> = Item::new();

    #[storage(0x14)]
    const BEST_WORK: Item<U256> = Item::new();

    #[storage(0x15, key(funding_txid, funding_vout))]
    const FUNDING_BLOCKS: Map<(Hash32, u32), Hash32> = Map::new();

    #[storage(0x16, key(funding_txid, funding_vout))]
    const FUNDING_HEIGHTS: Map<(Hash32, u32), u32> = Map::new();

    #[storage(0x17, key(funding_txid, funding_vout))]
    const REFUND_KEYS: Map<(Hash32, u32), Hash32> = Map::new();

    #[storage(0x18, key(funding_txid, funding_vout))]
    const REFUND_ANCHOR_HEIGHTS: Map<(Hash32, u32), u32> = Map::new();

    /// The chain work recorded with the anchor. A hold needs a heavier
    /// chain; an anchor proven below the checkpoint records the maximum.
    #[storage(0x19, key(funding_txid, funding_vout))]
    const REFUND_ANCHOR_WORK: Map<(Hash32, u32), U256> = Map::new();

    /// The hash of the current checkpoint and of each multiple of
    /// `MAX_ADVANCE` that the checkpoint has passed, by height. Final proofs
    /// link a block at or below the checkpoint to one of them.
    #[storage(0x1a, key(height))]
    const CHECKPOINT_HASHES: Map<u32, Hash32> = Map::new();

    /// The Momentum height of each refund claim.
    #[storage(0x1b, key(funding_txid, funding_vout))]
    const REFUND_CLAIM_MOMENTUMS: Map<(Hash32, u32), u64> = Map::new();

    /// The heights of the proposed checkpoints, one bit each above the
    /// current checkpoint: bit `k` stands for the block `k + 1` above it.
    /// Every proposal lies at most `MAX_ADVANCE` blocks above it.
    #[storage(0x1c)]
    const PROPOSED: Item<u64> = Item::new();

    /// The hash of the block proposed at each height.
    #[storage(0x1d, key(height))]
    const PROPOSAL_HASHES: Map<u32, Hash32> = Map::new();

    /// The Momentum height of each proposal, from which its delay runs.
    #[storage(0x1e, key(height))]
    const PROPOSAL_MOMENTUMS: Map<u32, u64> = Map::new();

    /// The times of the checkpoint's seven other ancestors that the vault
    /// keeps, oldest first, big-endian. Only a finalization reads them.
    #[storage(0x1f)]
    const CHECKPOINT_ANCESTORS: Item<[u8; 28]> = Item::new();

    /// The Momentum height at which the best tip last moved to a chain that
    /// does not hold the one before, from which a recent delivery waits
    /// `DELIVERY_DELAY`. The first best tip writes zero, so that recording
    /// a reorganization never needs a new leaf.
    #[storage(0x20)]
    const REORGANIZED: Item<u64> = Item::new();

    /// While no proposal waits, these three leaves hold the storage quota
    /// that the first proposal's leaves take: the proposals' bits, its hash
    /// and its Momentum. The first proposal removes them and the last
    /// proposal's removal writes them again, so a call that makes the first
    /// proposal, as `present_chain` does at the edge, writes no net
    /// new storage. The first best tip writes them.
    #[storage(0x21)]
    const RESERVED_BITS: Item<u64> = Item::new();

    #[storage(0x22)]
    const RESERVED_HASH: Item<Hash32> = Item::new();

    #[storage(0x23)]
    const RESERVED_MOMENTUM: Item<u64> = Item::new();

    /// The Momentum height at which a finalization last came more than
    /// `PROPOSAL_LIFE` after its proposal, from which a second delay runs.
    /// The first best tip writes zero, so that a late finalization never
    /// needs a new leaf.
    #[storage(0x24)]
    const LATE: Item<u64> = Item::new();

    /// How many admissions a caller has paid for and not made yet.
    #[storage(0x25, key(caller))]
    const PREPAID: Map<Caller, u64> = Map::new();

    #[contract_error]
    pub enum VaultError {
        /// The Bitcoin evidence failed a check; `reason` is the vault-spv error index.
        Bitcoin { reason: u8 } = 1,
        /// The presented chain would not move the checkpoint forward.
        Checkpoint = 2,
        /// The outpoint, recipient program or payout amount is invalid.
        InvalidTarget = 3,
        /// Registration or admission requires a deposit.
        MissingDeposit = 4,
        /// The source deposit does not match the fixed satoshi payout.
        DepositAmountMismatch = 5,
        /// This caller has already registered the outpoint.
        AlreadyRegistered = 6,
        /// The outpoint has no vault record for this caller.
        UnknownVault = 7,
        /// The asset, amount or recipient differs from the registration.
        TargetMismatch = 8,
        /// The registered vault has already issued its authorization.
        AlreadyAuthorized = 9,
        /// The fixture admits deposits of L1 ZNN and QSR only.
        UnsupportedAsset = 10,
        /// The outpoint already has an immutable assignment.
        FundingAlreadyAdmitted = 11,
        /// No funding is admitted for this outpoint.
        FundingNotAdmitted = 12,
        /// The caller or terms differ from the admitted funding record.
        FundingTermsMismatch = 13,
        /// No longer raised: a recorded refund spends the admitted outpoint,
        /// which fixes the funding. Kept so that the codes stay stable.
        FundingReorganized = 14,
        /// The proven transaction is not the recorded refund, or it confirmed before CSV maturity.
        InvalidBitcoinRefund = 15,
        /// The admitted outpoint already has a Bitcoin refund record.
        RefundAlreadyRecorded = 16,
        /// No Bitcoin refund is recorded for the outpoint.
        RefundNotRecorded = 17,
        /// The owner has already recorded a refund claim.
        RefundAlreadyClaimed = 18,
        /// The refund anchor is on hold until the refund reconfirms.
        RefundOnHold = 19,
        /// The expected anchor or revision differs from the active one.
        RefundAnchorMismatch = 20,
        /// A new anchor needs the current one on hold first.
        RefundAnchorMustBeHeld = 21,
        /// The anchor is already on hold.
        RefundAnchorUnchanged = 22,
        /// Delivery must refer to the recorded refund claim.
        RefundClaimMismatch = 23,
        /// The refund has already emitted its withdrawal message.
        RefundDeliveryExists = 24,
        /// The contract never stored a checkpoint at the named height.
        UnknownCheckpoint = 25,
        /// `DELIVERY_DELAY` Momentums have not passed since the claim.
        DeliveryTooEarly = 26,
        /// The presented chain ends at the best tip, holds every proposed
        /// checkpoint and has no block that the vault takes beside them.
        CheckpointPending = 27,
        /// `CHECKPOINT_DELAY` Momentums have not passed since any proposal,
        /// or since the finalization that started a second delay.
        CheckpointTooEarly = 28,
        /// No checkpoint is proposed.
        NoPendingCheckpoint = 29,
        /// The presented chain holds none of the proposed checkpoints.
        PendingCheckpointDropped = 30,
        /// `MOVE_DELAY` Momentums have not passed since the checkpoint moved.
        CheckpointJustMoved = 31,
        /// `DELIVERY_DELAY` Momentums have not passed since the best tip
        /// moved to a chain without the one before, or the call's chain
        /// would move it so.
        ChainJustReorganized = 32,
        /// The presented chain's tip is already the vault's best tip.
        KnownTip = 33,
        /// The admission's or prepayment's deposit is not `ADMISSION_FEE` in
        /// ZNN.
        AdmissionFee = 34,
        /// `CLAIM_LIFE` Momentums have passed since the claim, so the owner
        /// has to claim again.
        ClaimExpired = 35,
        /// The delivery's chain has `MAX_HEADERS`, so no relayer could
        /// answer it with a heavier one.
        DeliveryAtEdge = 36,
    }

    impl From<vault_spv::Error> for VaultError {
        fn from(error: vault_spv::Error) -> Self {
            VaultError::Bitcoin {
                reason: error as u8,
            }
        }
    }

    fn work(value: Work) -> U256 {
        U256::from_be_bytes(value.to_be_bytes())
    }

    /// The stored checkpoint, or `CHECKPOINT` until the first finalization,
    /// with the floor on the times of the headers above it and the Momentum
    /// height of the finalization that stored it.
    fn checkpoint(ctx: &Ctx) -> Checkpoint {
        match (
            CHECKPOINT_HASH.may_load(ctx),
            CHECKPOINT_WORK.may_load(ctx),
            CHECKPOINT_FIELDS.may_load(ctx),
        ) {
            (Some(hash), Some(chain_work), Some(fields)) => {
                let word = |offset: usize| {
                    u32::from_be_bytes([
                        fields[offset],
                        fields[offset + 1],
                        fields[offset + 2],
                        fields[offset + 3],
                    ])
                };
                Checkpoint {
                    point: ChainPoint {
                        hash: hash.to_bytes(),
                        height: word(0),
                        bits: word(4),
                        time: word(8),
                        period_start_time: word(12),
                        chain_work: Work::from_be_bytes(chain_work.to_be_bytes()),
                    },
                    floor: word(16),
                    nearest: [word(24), word(28)],
                    moved: Some(u64::from(word(20))),
                }
            }
            _ => Checkpoint {
                point: ChainPoint::from_bytes(&CHECKPOINT),
                floor: CHECKPOINT_FLOOR,
                nearest: [
                    CHECKPOINT_ANCESTOR_TIMES[ANCESTORS - 2],
                    CHECKPOINT_ANCESTOR_TIMES[ANCESTORS - 1],
                ],
                moved: None,
            },
        }
    }

    /// The current checkpoint's height, read from its fields alone.
    fn checkpoint_height(ctx: &Ctx) -> u32 {
        CHECKPOINT_FIELDS
            .may_load(ctx)
            .map_or(ChainPoint::from_bytes(&CHECKPOINT).height, |fields| {
                u32::from_be_bytes([fields[0], fields[1], fields[2], fields[3]])
            })
    }

    /// The height of the highest proposal in `bits` above `base`.
    fn highest(bits: u64, base: u32) -> Option<u32> {
        (bits != 0).then(|| base + 64 - bits.leading_zeros())
    }

    /// Saves the proposals' bits, which were `before`. The first proposal
    /// takes the reserve's leaves, and the last one's removal returns them.
    fn save_proposed(ctx: &mut Ctx, before: u64, bits: u64) {
        if bits == 0 {
            PROPOSED.remove(ctx);
            reserve(ctx, true);
        } else {
            if before == 0 {
                reserve(ctx, false);
            }
            PROPOSED.save(ctx, &bits);
        }
    }

    /// Writes or removes the reserve for the first proposal's leaves.
    fn reserve(ctx: &mut Ctx, held: bool) {
        if held {
            RESERVED_BITS.save(ctx, &0);
            RESERVED_HASH.save(ctx, &Hash32::default());
            RESERVED_MOMENTUM.save(ctx, &0);
        } else {
            RESERVED_BITS.remove(ctx);
            RESERVED_HASH.remove(ctx);
            RESERVED_MOMENTUM.remove(ctx);
        }
    }

    fn drop_proposal(ctx: &mut Ctx, height: u32) {
        PROPOSAL_HASHES.remove(ctx, &height);
        PROPOSAL_MOMENTUMS.remove(ctx, &height);
    }

    /// The times of the checkpoint's ten ancestors, oldest first, for the
    /// next finalization. The tenth is never needed and repeats the ninth.
    fn ancestor_times(ctx: &Ctx, base: &Checkpoint) -> [u32; ANCESTOR_TIMES] {
        let mut kept = CHECKPOINT_ANCESTOR_TIMES;
        if let Some(older) = CHECKPOINT_ANCESTORS.may_load(ctx) {
            for (time, field) in kept.iter_mut().zip(older.chunks_exact(4)) {
                *time = u32::from_be_bytes([field[0], field[1], field[2], field[3]]);
            }
            kept[ANCESTORS - 2..].copy_from_slice(&base.nearest);
        }
        let mut times = [kept[0]; ANCESTOR_TIMES];
        times[1..].copy_from_slice(&kept);
        times
    }

    /// Stores the checkpoint, with `times`, those of its block and its ten
    /// ancestors, and the finalization's Momentum.
    fn save_checkpoint(
        ctx: &mut Ctx,
        point: &ChainPoint,
        times: &[u32; ANCESTOR_TIMES + 1],
        moved: u64,
    ) {
        let mut fields = [0; 32];
        fields[..4].copy_from_slice(&point.height.to_be_bytes());
        fields[4..8].copy_from_slice(&point.bits.to_be_bytes());
        fields[8..12].copy_from_slice(&point.time.to_be_bytes());
        fields[12..16].copy_from_slice(&point.period_start_time.to_be_bytes());
        fields[16..20].copy_from_slice(&median_time(times).to_be_bytes());
        // Momentum heights fit 32 bits for over a thousand years.
        fields[20..24].copy_from_slice(&u32::try_from(moved).unwrap_or(u32::MAX).to_be_bytes());
        fields[24..28].copy_from_slice(&times[ANCESTOR_TIMES - 2].to_be_bytes());
        fields[28..].copy_from_slice(&times[ANCESTOR_TIMES - 1].to_be_bytes());
        let mut older = [0; 28];
        for (field, time) in older.chunks_exact_mut(4).zip(&times[1..ANCESTOR_TIMES - 2]) {
            field.copy_from_slice(&time.to_be_bytes());
        }
        CHECKPOINT_ANCESTORS.save(ctx, &older);
        CHECKPOINT_HASH.save(ctx, &Hash32::new(point.hash));
        CHECKPOINT_WORK.save(ctx, &work(point.chain_work));
        CHECKPOINT_FIELDS.save(ctx, &fields);
        CHECKPOINT_HASHES.save(ctx, &point.height, &Hash32::new(point.hash));
    }

    /// Checks a final proof: the height of a stored checkpoint, then headers
    /// that run from the lowest block the call needs up to that checkpoint.
    fn finalized<'a>(
        ctx: &Ctx,
        evidence: &'a [u8],
    ) -> Result<(FinalChain<'a>, &'a [u8]), VaultError> {
        let (checkpoint_height, headers, proof) = split_final_evidence(evidence)?;
        let first = ChainPoint::from_bytes(&CHECKPOINT);
        let hash = match CHECKPOINT_HASHES.may_load(ctx, &checkpoint_height) {
            Some(hash) => hash.to_bytes(),
            None if checkpoint_height == first.height => first.hash,
            None => return Err(VaultError::UnknownCheckpoint),
        };
        Ok((
            FinalChain::verify(headers, checkpoint_height, &hash)?,
            proof,
        ))
    }

    /// The chain work recorded for an anchor that no heavier chain can
    /// replace, because its block is at or below the checkpoint.
    fn final_work() -> U256 {
        U256::from_be_bytes([0xff; 32])
    }

    /// Checks the evidence's headers from the checkpoint, refuses a header
    /// more than two hours after the Momentum's time, and applies fork
    /// choice against the best tip any earlier call presented. Returns the
    /// chain and the rest of the evidence.
    fn presented<'a>(
        ctx: &Ctx,
        evidence: &'a [u8],
    ) -> Result<(HeaderChain<'a>, &'a [u8]), VaultError> {
        let (chain, proof) = verified(ctx, &checkpoint(ctx), evidence)?;
        chain.check_fork_choice(&best_tip(ctx, chain.base()))?;
        Ok((chain, proof))
    }

    /// Checks the evidence's headers from the checkpoint and refuses a
    /// header more than two hours after the Momentum's time or not after
    /// the checkpoint's floor, without fork choice. Returns the chain and
    /// the rest of the evidence. A call presents one chain at most.
    fn verified<'a>(
        ctx: &Ctx,
        base: &Checkpoint,
        evidence: &'a [u8],
    ) -> Result<(HeaderChain<'a>, &'a [u8]), VaultError> {
        let (headers, proof) = split_evidence(evidence)?;
        // SAFETY: the runtime starts a new instance for every call, each
        // method verifies one chain, and nothing else touches the room.
        let hashes: &'static mut [[u8; 32]] = unsafe { &mut *ROOM.0.get() };
        let chain = HeaderChain::verify(NETWORK, base.point, headers, hashes)?;
        chain.check_time(ctx.momentum().time, base.floor)?;
        Ok((chain, proof))
    }

    /// The best tip any earlier call presented, or the checkpoint.
    fn best_tip(ctx: &Ctx, base: &ChainPoint) -> BestTip {
        match (BEST_HASH.may_load(ctx), BEST_WORK.may_load(ctx)) {
            (Some(hash), Some(chain_work)) => BestTip {
                hash: hash.to_bytes(),
                chain_work: Work::from_be_bytes(chain_work.to_be_bytes()),
            },
            _ => BestTip {
                hash: base.hash,
                chain_work: base.chain_work,
            },
        }
    }

    /// Records a heavier presented tip as the best tip. Every proposal that
    /// the heavier chain does not hold is dropped, whichever call presents
    /// that chain, so a proposal's branch can only move the checkpoint after
    /// a new proposal's full delay, and every proposal that waits lies on
    /// the best chain. The proposals lie on one chain, so the ones that it
    /// holds are the lowest. A tip at least `EDGE` blocks above the
    /// checkpoint with no proposal left also proposes the block that an
    /// advance over the chain would. A chain without the old best tip records
    /// the Momentum as a reorganization. Returns whether the tip is new.
    fn accept(ctx: &mut Ctx, chain: &HeaderChain<'_>) -> bool {
        let tip = chain.tip();
        let best = BEST_HASH.may_load(ctx);
        if best == Some(Hash32::new(tip.hash)) {
            return false;
        }
        match best {
            None => {
                REORGANIZED.save(ctx, &0);
                LATE.save(ctx, &0);
                reserve(ctx, true);
            }
            Some(best) if !chain.holds(&best.to_bytes()) => {
                REORGANIZED.save(ctx, &ctx.momentum().height)
            }
            Some(_) => {}
        }
        BEST_HASH.save(ctx, &Hash32::new(tip.hash));
        BEST_WORK.save(ctx, &work(tip.chain_work));
        let base = chain.base().height;
        let start = PROPOSED.may_load(ctx).unwrap_or(0);
        let mut bits = start;
        while let Some(height) = highest(bits, base) {
            let hash = PROPOSAL_HASHES.may_load(ctx, &height);
            if hash.is_some() && hash.map(|hash| hash.to_bytes()) == chain.hash_at(height) {
                break;
            }
            drop_proposal(ctx, height);
            bits &= !(1 << (height - base - 1));
        }
        if bits == 0 && tip.height >= base.saturating_add(EDGE) {
            let height = tip
                .height
                .saturating_sub(CHECKPOINT_DEPTH)
                .min(base.saturating_add(MAX_ADVANCE));
            if let Some(hash) = chain.hash_at(height).filter(|_| height > base) {
                PROPOSAL_HASHES.save(ctx, &height, &Hash32::new(hash));
                PROPOSAL_MOMENTUMS.save(ctx, &height, &ctx.momentum().height);
                bits = 1 << (height - base - 1);
            }
        }
        if bits != start {
            save_proposed(ctx, start, bits);
        }
        true
    }

    fn l1_caller(address: L1Address) -> Caller {
        let mut hash = Sha3_256::new_with_prefix(b"L1_CALLER:");
        hash.update(address.to_bytes());
        Caller::new(hash.finalize().into())
    }

    fn check_target(
        funding_txid: Hash32,
        payout_sats: u64,
        recipient_program: Hash32,
    ) -> Result<(), VaultError> {
        if funding_txid == Hash32::default()
            || recipient_program == Hash32::default()
            || !(P2TR_DUST_SATS..=MAX_BITCOIN_SATS).contains(&payout_sats)
        {
            return Err(VaultError::InvalidTarget);
        }
        Ok(())
    }

    fn check_asset(asset: AssetId) -> Result<(), VaultError> {
        if asset != ZNN && asset != QSR {
            return Err(VaultError::UnsupportedAsset);
        }
        Ok(())
    }

    fn matches_terms(
        ctx: &Ctx,
        key: &(Caller, Hash32, u32),
        asset: AssetId,
        payout_sats: u64,
        recipient_program: Hash32,
    ) -> bool {
        ASSETS.may_load(ctx, key) == Some(asset)
            && PAYOUTS.may_load(ctx, key) == Some(payout_sats)
            && RECIPIENTS.may_load(ctx, key) == Some(recipient_program)
    }

    /// Requires the caller's admitted and registered vault at the outpoint.
    fn registered_owner(ctx: &Ctx, outpoint: &(Hash32, u32)) -> Result<Caller, VaultError> {
        let owner = ctx.caller();
        if FUNDING_OWNERS.may_load(ctx, outpoint) != Some(owner)
            || REGISTRATIONS.may_load(ctx, outpoint).is_none()
        {
            return Err(VaultError::UnknownVault);
        }
        Ok(owner)
    }

    /// The commitment that a zero-value OP_RETURN output of the funding
    /// transaction carries. It binds the outpoint's Zeno assignment,
    /// including the chain and this contract, so anyone may relay the
    /// admission and no other deployment accepts the same funding.
    #[allow(clippy::too_many_arguments)]
    fn admission_commitment(
        ctx: &Ctx,
        funding_vout: u32,
        depositor: L1Address,
        asset: AssetId,
        payout_sats: u64,
        recipient_program: Hash32,
        refund_key: Hash32,
    ) -> [u8; 32] {
        let mut hash = Sha3_256::new_with_prefix(b"zenon-btc-vault/spv-admission/v2\0");
        hash.update(ctx.chain_id().to_bytes());
        hash.update(ctx.contract_id().to_bytes());
        hash.update(funding_vout.to_be_bytes());
        hash.update(depositor.to_bytes());
        hash.update(asset.to_bytes());
        hash.update(payout_sats.to_be_bytes());
        hash.update(recipient_program.to_bytes());
        hash.update(refund_key.to_bytes());
        hash.update(CSV_DELAY.to_be_bytes());
        hash.finalize().into()
    }

    /// The chain ID that the admission commitment binds.
    #[method(returns(chain_id))]
    pub fn context(ctx: &Ctx) -> Hash32 {
        ctx.chain_id()
    }

    /// Proposes a checkpoint `CHECKPOINT_DEPTH` blocks below the presented
    /// tip, or `MAX_ADVANCE` blocks above the current one if that is lower.
    /// A chain that does not hold some proposals, which fork choice makes at
    /// least as heavy, drops them. A higher block on the chain that holds
    /// the rest waits out its own delay beside them, if it makes the full
    /// move, or lies `PROPOSAL_STEP` blocks above the highest while fewer
    /// than `MAX_PROPOSALS` wait. No proposal on a chain removes another, so
    /// a caller who cuts the chain just above the checkpoint, or who
    /// proposes a block just above another's, restarts no other proposal's
    /// delay. A call that presents a heavier chain succeeds even when it
    /// proposes nothing, so a heavier chain of up to `MAX_HEADERS` can always
    /// be presented.
    #[method]
    pub fn advance_checkpoint(ctx: &mut Ctx, evidence: &[u8]) -> Result<(), VaultError> {
        let (chain, _) = presented(ctx, evidence)?;
        let heavier = accept(ctx, &chain);
        let base = chain.base().height;
        let full = base.saturating_add(MAX_ADVANCE);
        let height = chain
            .tip()
            .height
            .saturating_sub(CHECKPOINT_DEPTH)
            .min(full);
        let bits = PROPOSED.may_load(ctx).unwrap_or(0);
        let top = highest(bits, base);
        let room = match top {
            None => height > base,
            Some(top) => {
                height > top
                    && (height == full
                        || (height - top >= PROPOSAL_STEP && bits.count_ones() < MAX_PROPOSALS))
            }
        };
        if !room {
            return match (heavier, top) {
                (true, _) => Ok(()),
                (false, Some(_)) => Err(VaultError::CheckpointPending),
                (false, None) => Err(VaultError::Checkpoint),
            };
        }
        let hash = chain.hash_at(height).ok_or(VaultError::Checkpoint)?;
        PROPOSAL_HASHES.save(ctx, &height, &Hash32::new(hash));
        PROPOSAL_MOMENTUMS.save(ctx, &height, &ctx.momentum().height);
        save_proposed(ctx, bits, bits | 1 << (height - base - 1));
        Ok(())
    }

    /// Presents a heavier chain as the best tip, as any call does, and
    /// proposes no block of its own. Every proposal that the chain does not
    /// hold is dropped, and a tip `EDGE` blocks above the checkpoint with no
    /// proposal left proposes the full move, as from any call, so a tie at
    /// that edge cannot stop the checkpoint. Once the vault has a
    /// best tip, the call writes no net new storage, since that proposal
    /// takes the reserve's leaves, so it lands even when the vault's storage
    /// quota is used up, where an advance that proposes beside another would
    /// fail. A caller who can buy quota for its own calls then still cannot
    /// keep a private branch the best tip.
    #[method]
    pub fn present_chain(ctx: &mut Ctx, evidence: &[u8]) -> Result<(), VaultError> {
        let (chain, _) = presented(ctx, evidence)?;
        if !accept(ctx, &chain) {
            return Err(VaultError::KnownTip);
        }
        Ok(())
    }

    /// Moves the checkpoint to the highest proposal whose own
    /// `CHECKPOINT_DELAY` Momentums have passed, if the presented chain holds
    /// it. A chain that passes fork choice becomes the best tip first, which
    /// drops the proposals it does not hold. A chain that does not is not
    /// recorded: every proposal that waits lies on the best chain, so a chain
    /// that holds that proposal finalizes it without outweighing the best
    /// tip, and a tie of `MAX_HEADERS` cannot stop the checkpoint. Lower
    /// proposals go with the old checkpoint, and higher ones keep waiting.
    /// Reorganizations below the new checkpoint can no longer be followed.
    ///
    /// The delays run on while nobody can call the vault, so a finalization
    /// more than `PROPOSAL_LIFE` after its proposal moves nothing. It starts
    /// a second delay, and a finalization between `CHECKPOINT_DELAY` and
    /// `PROPOSAL_LIFE` Momentums later stores the proposal, unless a heavier
    /// chain dropped it. A chain of `MAX_HEADERS` does not wait: nobody
    /// could present a heavier one before the checkpoint moves. No call
    /// changes a proposal's own Momentum, so a caller cannot make an older
    /// proposal wait for a younger one that way.
    ///
    /// The finalization keeps the hash of a multiple of `MAX_ADVANCE` that
    /// the checkpoint passes and drops the previous checkpoint's hash unless
    /// it is at one, and records its Momentum, from which `MOVE_DELAY` runs.
    #[method]
    pub fn finalize_checkpoint(ctx: &mut Ctx, evidence: &[u8]) -> Result<(), VaultError> {
        // Proposals come later the higher they are, so the lowest one's
        // delay ends first.
        let bits = PROPOSED
            .may_load(ctx)
            .ok_or(VaultError::NoPendingCheckpoint)?;
        let lowest = checkpoint_height(ctx) + 1 + bits.trailing_zeros();
        let first = PROPOSAL_MOMENTUMS
            .may_load(ctx, &lowest)
            .ok_or(VaultError::NoPendingCheckpoint)?;
        let now = ctx.momentum().height;
        if now < first.saturating_add(CHECKPOINT_DELAY) {
            return Err(VaultError::CheckpointTooEarly);
        }
        let base = checkpoint(ctx);
        let (chain, _) = verified(ctx, &base, evidence)?;
        let choice = chain.check_fork_choice(&best_tip(ctx, chain.base()));
        if choice.is_ok() {
            accept(ctx, &chain);
        }
        let bits = PROPOSED
            .may_load(ctx)
            .ok_or(VaultError::PendingCheckpointDropped)?;
        let ancestors = ancestor_times(ctx, &base);
        let base = chain.base().height;
        let mut rest = bits;
        let (height, proposed) = loop {
            // The chain dropped every proposal, and one at the edge may have
            // taken their place.
            let height = highest(rest, base).ok_or(VaultError::PendingCheckpointDropped)?;
            let momentum = PROPOSAL_MOMENTUMS.may_load(ctx, &height).unwrap_or(now);
            if now >= momentum.saturating_add(CHECKPOINT_DELAY) {
                break (height, momentum);
            }
            rest &= !(1 << (height - base - 1));
        };
        let point = chain.point_at(height);
        let stored = PROPOSAL_HASHES.may_load(ctx, &height);
        if point.is_none_or(|point| stored != Some(Hash32::new(point.hash))) {
            // A chain without fork choice must hold the proposal.
            choice?;
        }
        let point = point.ok_or(VaultError::Checkpoint)?;
        if stored != Some(Hash32::new(point.hash)) {
            return Err(VaultError::PendingCheckpointDropped);
        }
        if now >= proposed.saturating_add(PROPOSAL_LIFE)
            && chain.tip().height < base.saturating_add(MAX_HEADERS)
        {
            let late = LATE.may_load(ctx).unwrap_or(0);
            if now >= late.saturating_add(PROPOSAL_LIFE) {
                LATE.save(ctx, &now);
                return Ok(());
            }
            if now < late.saturating_add(CHECKPOINT_DELAY) {
                return Err(VaultError::CheckpointTooEarly);
            }
        }
        // A checkpoint moves at most `MAX_ADVANCE` blocks, so it passes at
        // most one multiple; the new checkpoint stores its own hash.
        let multiple = (base / MAX_ADVANCE)
            .saturating_add(1)
            .saturating_mul(MAX_ADVANCE);
        if multiple < point.height {
            let hash = chain.hash_at(multiple).ok_or(VaultError::Checkpoint)?;
            CHECKPOINT_HASHES.save(ctx, &multiple, &Hash32::new(hash));
        }
        if base % MAX_ADVANCE != 0 {
            CHECKPOINT_HASHES.remove(ctx, &base);
        }
        // The new checkpoint's median time past bounds the times above it.
        let times = chain
            .times_to(height, &ancestors)
            .ok_or(VaultError::Checkpoint)?;
        save_checkpoint(ctx, &point, &times, now);
        // The proposals at or below the new checkpoint go; the rest count
        // from it.
        let moved = height - base;
        let mut passed = bits & ((1 << moved) - 1);
        while passed != 0 {
            drop_proposal(ctx, base + 1 + passed.trailing_zeros());
            passed &= passed - 1;
        }
        save_proposed(ctx, bits, bits >> moved);
        Ok(())
    }

    /// The admission's own terms, before any evidence is read.
    fn check_admission(
        depositor: L1Address,
        asset: AssetId,
        payout_sats: u64,
        recipient_program: Hash32,
    ) -> Result<(), VaultError> {
        if recipient_program == Hash32::default()
            || !(P2TR_DUST_SATS..=MAX_BITCOIN_SATS).contains(&payout_sats)
            || !depositor.is_user()
        {
            return Err(VaultError::InvalidTarget);
        }
        check_asset(asset)
    }

    /// The call's deposit, which must be `ADMISSION_FEE` in ZNN, if it has
    /// one.
    fn admission_fee(ctx: &Ctx) -> Result<Option<U256>, VaultError> {
        match ctx.deposit() {
            None => Ok(None),
            Some(deposit)
                if deposit.asset == ZNN && deposit.amount == U256::from(ADMISSION_FEE) =>
            {
                Ok(Some(deposit.amount))
            }
            Some(_) => Err(VaultError::AdmissionFee),
        }
    }

    /// The admission's fee: its deposit, or one of the caller's prepaid
    /// admissions. A failed admission returns the deposit and keeps the
    /// prepaid one, since nothing of a failed call stays.
    fn take_fee(ctx: &mut Ctx) -> Result<(), VaultError> {
        if let Some(fee) = admission_fee(ctx)? {
            ctx.claim_deposit(fee);
            return Ok(());
        }
        let caller = ctx.caller();
        match PREPAID.may_load(ctx, &caller) {
            None => Err(VaultError::MissingDeposit),
            Some(1) => {
                PREPAID.remove(ctx, &caller);
                Ok(())
            }
            Some(paid) => {
                PREPAID.save(ctx, &caller, &(paid - 1));
                Ok(())
            }
        }
    }

    /// Checks the proven funding output against the committed terms and
    /// records the outpoint's assignment.
    #[allow(clippy::too_many_arguments)]
    fn admit(
        ctx: &mut Ctx,
        funding_vout: u32,
        depositor: L1Address,
        asset: AssetId,
        payout_sats: u64,
        recipient_program: Hash32,
        output_key: Hash32,
        refund_key: Hash32,
        inclusion: &Inclusion<'_>,
    ) -> Result<(), VaultError> {
        let commitment = admission_commitment(
            ctx,
            funding_vout,
            depositor,
            asset,
            payout_sats,
            recipient_program,
            refund_key,
        );
        check_funding(
            &inclusion.tx,
            &FundingTerms {
                vout: funding_vout,
                value: payout_sats,
                output_key: output_key.to_bytes(),
                commitment: Some(commitment),
            },
        )?;
        let funding_txid = Hash32::new(inclusion.txid);
        let outpoint = (funding_txid, funding_vout);
        if FUNDING_OWNERS.may_load(ctx, &outpoint).is_some() {
            return Err(VaultError::FundingAlreadyAdmitted);
        }
        let owner = l1_caller(depositor);
        let key = (owner, funding_txid, funding_vout);
        FUNDING_OWNERS.save(ctx, &outpoint, &owner);
        DEPOSITORS.save(ctx, &outpoint, &depositor);
        ASSETS.save(ctx, &key, &asset);
        PAYOUTS.save(ctx, &key, &payout_sats);
        RECIPIENTS.save(ctx, &key, &recipient_program);
        FUNDING_BLOCKS.save(ctx, &outpoint, &Hash32::new(inclusion.block_hash));
        FUNDING_HEIGHTS.save(ctx, &outpoint, &inclusion.height);
        REFUND_KEYS.save(ctx, &outpoint, &refund_key);
        Ok(())
    }

    /// Pays `ADMISSION_FEE` for one admission that the caller makes later
    /// without a deposit. Settlement takes no deposit with a call in chunks,
    /// which an admission needs when its headers and proof exceed 8,192
    /// bytes, as they do above a deep checkpoint.
    #[method(payable)]
    pub fn prepay_admission(ctx: &mut Ctx) -> Result<(), VaultError> {
        let fee = admission_fee(ctx)?.ok_or(VaultError::MissingDeposit)?;
        let caller = ctx.caller();
        let paid = PREPAID.may_load(ctx, &caller).unwrap_or(0);
        PREPAID.save(ctx, &caller, &paid.saturating_add(1));
        ctx.claim_deposit(fee);
        Ok(())
    }

    /// Admits a funding output proven in a buried block, for
    /// `ADMISSION_FEE` in ZNN, attached or prepaid. Replaces the registrar's
    /// `admit_funding` attestation.
    #[allow(clippy::too_many_arguments)]
    #[method(payable)]
    pub fn admit_funding(
        ctx: &mut Ctx,
        funding_vout: u32,
        depositor: L1Address,
        asset: AssetId,
        payout_sats: u64,
        recipient_program: Hash32,
        output_key: Hash32,
        refund_key: Hash32,
        evidence: &[u8],
    ) -> Result<(), VaultError> {
        check_admission(depositor, asset, payout_sats, recipient_program)?;
        take_fee(ctx)?;
        let (chain, proof) = presented(ctx, evidence)?;
        let inclusion = chain.verify_transaction(
            &chain.depth_at_checkpoint(FUNDING_CONFIRMATIONS)?,
            &TxProof::decode(proof)?,
        )?;
        admit(
            ctx,
            funding_vout,
            depositor,
            asset,
            payout_sats,
            recipient_program,
            output_key,
            refund_key,
            &inclusion,
        )?;
        accept(ctx, &chain);
        Ok(())
    }

    /// Admits a funding output whose block the checkpoint has passed,
    /// through header links from that block to a stored checkpoint, for
    /// `ADMISSION_FEE` in ZNN, attached or prepaid.
    #[allow(clippy::too_many_arguments)]
    #[method(payable)]
    pub fn admit_final_funding(
        ctx: &mut Ctx,
        funding_vout: u32,
        depositor: L1Address,
        asset: AssetId,
        payout_sats: u64,
        recipient_program: Hash32,
        output_key: Hash32,
        refund_key: Hash32,
        evidence: &[u8],
    ) -> Result<(), VaultError> {
        check_admission(depositor, asset, payout_sats, recipient_program)?;
        take_fee(ctx)?;
        let (chain, proof) = finalized(ctx, evidence)?;
        let inclusion = chain.verify_transaction(&TxProof::decode(proof)?)?;
        admit(
            ctx,
            funding_vout,
            depositor,
            asset,
            payout_sats,
            recipient_program,
            output_key,
            refund_key,
            &inclusion,
        )
    }

    /// Claim the attached asset under this caller's admitted vault record.
    /// The fixture maps one source asset unit to one satoshi.
    #[method(payable)]
    pub fn register(
        ctx: &mut Ctx,
        funding_txid: Hash32,
        funding_vout: u32,
        payout_sats: u64,
        recipient_program: Hash32,
    ) -> Result<(), VaultError> {
        check_target(funding_txid, payout_sats, recipient_program)?;
        let deposit = ctx.deposit().ok_or(VaultError::MissingDeposit)?;
        check_asset(deposit.asset)?;
        if deposit.amount != U256::from(payout_sats) {
            return Err(VaultError::DepositAmountMismatch);
        }
        let outpoint = (funding_txid, funding_vout);
        let owner = FUNDING_OWNERS
            .may_load(ctx, &outpoint)
            .ok_or(VaultError::FundingNotAdmitted)?;
        if owner != ctx.caller() {
            return Err(VaultError::FundingTermsMismatch);
        }
        if REGISTRATIONS.may_load(ctx, &outpoint).is_some() {
            return Err(VaultError::AlreadyRegistered);
        }
        let key = (owner, funding_txid, funding_vout);
        if !matches_terms(ctx, &key, deposit.asset, payout_sats, recipient_program) {
            return Err(VaultError::FundingTermsMismatch);
        }
        let input = ctx.input_index();
        REGISTRATIONS.save(ctx, &outpoint, &input);
        ctx.claim_deposit(deposit.amount);
        Ok(())
    }

    /// Consume the caller's one-time authorization under the registered terms.
    /// The accepted input index identifies this transition within the domain.
    #[method]
    pub fn authorize(
        ctx: &mut Ctx,
        funding_txid: Hash32,
        funding_vout: u32,
        asset: AssetId,
        payout_sats: u64,
        recipient_program: Hash32,
    ) -> Result<(), VaultError> {
        let outpoint = (funding_txid, funding_vout);
        let owner = registered_owner(ctx, &outpoint)?;
        if BITCOIN_REFUNDS.may_load(ctx, &outpoint).is_some() {
            return Err(VaultError::RefundAlreadyRecorded);
        }
        let key = (owner, funding_txid, funding_vout);
        if !matches_terms(ctx, &key, asset, payout_sats, recipient_program) {
            return Err(VaultError::TargetMismatch);
        }
        if AUTHORIZATIONS.may_load(ctx, &key).is_some() {
            return Err(VaultError::AlreadyAuthorized);
        }
        let input = ctx.input_index();
        AUTHORIZATIONS.save(ctx, &key, &input);
        Ok(())
    }

    /// The registered vault's refund terms: owner, funded value, refund key,
    /// funding block and funding height.
    /// The registered vault's owner, funded value and refund key.
    fn refund_terms(
        ctx: &Ctx,
        outpoint: &(Hash32, u32),
    ) -> Result<(Caller, u64, Hash32), VaultError> {
        let owner = FUNDING_OWNERS
            .may_load(ctx, outpoint)
            .ok_or(VaultError::UnknownVault)?;
        if REGISTRATIONS.may_load(ctx, outpoint).is_none() {
            return Err(VaultError::UnknownVault);
        }
        let key = (owner, outpoint.0, outpoint.1);
        let funded_value = PAYOUTS
            .may_load(ctx, &key)
            .ok_or(VaultError::UnknownVault)?;
        let refund_key = REFUND_KEYS
            .may_load(ctx, outpoint)
            .ok_or(VaultError::UnknownVault)?;
        Ok((owner, funded_value, refund_key))
    }

    /// The terms of a vault whose refund is not recorded yet.
    fn unrecorded_refund_terms(
        ctx: &Ctx,
        outpoint: &(Hash32, u32),
    ) -> Result<(Caller, u64, Hash32), VaultError> {
        let terms = refund_terms(ctx, outpoint)?;
        if BITCOIN_REFUNDS.may_load(ctx, outpoint).is_some() {
            return Err(VaultError::RefundAlreadyRecorded);
        }
        Ok(terms)
    }

    /// Checks a proven refund against the vault and records it with its
    /// anchor. A valid CSV refund spends the admitted outpoint, so Bitcoin
    /// consensus already fixes that its funding is in the chain and that
    /// the refund came after the CSV delay. The contract does not compare
    /// the funding's admitted block or height, which a reorganization can
    /// move.
    fn record_refund(
        ctx: &mut Ctx,
        outpoint: (Hash32, u32),
        (owner, funded_value, refund_key): (Caller, u64, Hash32),
        inclusion: &Inclusion<'_>,
        anchor_work: U256,
    ) -> Result<(), VaultError> {
        check_csv_refund(
            &inclusion.tx,
            &RefundTerms {
                funding_txid: outpoint.0.to_bytes(),
                funding_vout: outpoint.1,
                funded_value,
                refund_key: refund_key.to_bytes(),
                csv_delay: CSV_DELAY,
            },
        )?;
        BITCOIN_REFUNDS.save(ctx, &outpoint, &Hash32::new(inclusion.txid));
        set_anchor(ctx, &outpoint, inclusion, anchor_work);
        AUTHORIZATIONS.remove(ctx, &(owner, outpoint.0, outpoint.1));
        Ok(())
    }

    fn set_anchor(
        ctx: &mut Ctx,
        outpoint: &(Hash32, u32),
        inclusion: &Inclusion<'_>,
        anchor_work: U256,
    ) {
        REFUND_ANCHORS.save(ctx, outpoint, &Hash32::new(inclusion.block_hash));
        REFUND_ANCHOR_REVISIONS.save(ctx, outpoint, &ctx.input_index());
        REFUND_ANCHOR_HEIGHTS.save(ctx, outpoint, &inclusion.height);
        REFUND_ANCHOR_WORK.save(ctx, outpoint, &anchor_work);
    }

    /// The active anchor, its height and recorded work, for a hold. A
    /// claim does not stop a hold, which cancels it; a delivery does.
    fn holdable_anchor(
        ctx: &Ctx,
        outpoint: &(Hash32, u32),
        expected_revision: u64,
    ) -> Result<(Hash32, u32, U256), VaultError> {
        if REFUND_DELIVERIES.may_load(ctx, outpoint).is_some() {
            return Err(VaultError::RefundDeliveryExists);
        }
        let anchor = REFUND_ANCHORS
            .may_load(ctx, outpoint)
            .ok_or(VaultError::RefundNotRecorded)?;
        if REFUND_ANCHOR_REVISIONS.may_load(ctx, outpoint) != Some(expected_revision) {
            return Err(VaultError::RefundAnchorMismatch);
        }
        if anchor == Hash32::default() {
            return Err(VaultError::RefundAnchorUnchanged);
        }
        let height = REFUND_ANCHOR_HEIGHTS
            .may_load(ctx, outpoint)
            .ok_or(VaultError::RefundNotRecorded)?;
        let recorded = REFUND_ANCHOR_WORK
            .may_load(ctx, outpoint)
            .ok_or(VaultError::RefundNotRecorded)?;
        Ok((anchor, height, recorded))
    }

    /// Puts the anchor on hold and cancels a claim against it. The owner
    /// claims again once the refund is re-anchored or replaced, and the
    /// delivery delay starts again, so it also covers the new record.
    fn put_on_hold(ctx: &mut Ctx, outpoint: &(Hash32, u32)) {
        REFUND_ANCHORS.save(ctx, outpoint, &Hash32::default());
        REFUND_ANCHOR_REVISIONS.save(ctx, outpoint, &ctx.input_index());
        if REFUND_CLAIMS.may_load(ctx, outpoint).is_some() {
            REFUND_CLAIMS.remove(ctx, outpoint);
            REFUND_CLAIM_MOMENTUMS.remove(ctx, outpoint);
        }
    }

    /// The recorded refund of a held anchor, for a re-anchor. A hold
    /// cancelled any claim, and no anchor goes on hold after a delivery.
    fn held_refund(
        ctx: &Ctx,
        outpoint: &(Hash32, u32),
        expected_revision: u64,
    ) -> Result<Hash32, VaultError> {
        let anchor = REFUND_ANCHORS
            .may_load(ctx, outpoint)
            .ok_or(VaultError::RefundNotRecorded)?;
        if REFUND_ANCHOR_REVISIONS.may_load(ctx, outpoint) != Some(expected_revision) {
            return Err(VaultError::RefundAnchorMismatch);
        }
        if anchor != Hash32::default() {
            return Err(VaultError::RefundAnchorMustBeHeld);
        }
        BITCOIN_REFUNDS
            .may_load(ctx, outpoint)
            .ok_or(VaultError::RefundNotRecorded)
    }

    /// The claimed refund awaiting delivery.
    fn deliverable_refund(
        ctx: &Ctx,
        outpoint: &(Hash32, u32),
        claim_input: u64,
    ) -> Result<Hash32, VaultError> {
        if REFUND_DELIVERIES.may_load(ctx, outpoint).is_some() {
            return Err(VaultError::RefundDeliveryExists);
        }
        if REFUND_CLAIMS.may_load(ctx, outpoint) != Some(claim_input) {
            return Err(VaultError::RefundClaimMismatch);
        }
        let claimed = REFUND_CLAIM_MOMENTUMS
            .may_load(ctx, outpoint)
            .ok_or(VaultError::RefundClaimMismatch)?;
        let now = ctx.momentum().height;
        if now < claimed.saturating_add(DELIVERY_DELAY) {
            return Err(VaultError::DeliveryTooEarly);
        }
        if now >= claimed.saturating_add(CLAIM_LIFE) {
            return Err(VaultError::ClaimExpired);
        }
        BITCOIN_REFUNDS
            .may_load(ctx, outpoint)
            .ok_or(VaultError::RefundNotRecorded)
    }

    /// Records the delivery and emits the depositor's withdrawal.
    fn deliver(
        ctx: &mut Ctx,
        outpoint: (Hash32, u32),
        block_hash: [u8; 32],
        commitment: Hash32,
    ) -> Result<(), VaultError> {
        let owner = FUNDING_OWNERS
            .may_load(ctx, &outpoint)
            .ok_or(VaultError::UnknownVault)?;
        let depositor = DEPOSITORS
            .may_load(ctx, &outpoint)
            .ok_or(VaultError::UnknownVault)?;
        let key = (owner, outpoint.0, outpoint.1);
        let asset = ASSETS.may_load(ctx, &key).ok_or(VaultError::UnknownVault)?;
        let amount = PAYOUTS
            .may_load(ctx, &key)
            .ok_or(VaultError::UnknownVault)?;
        REFUND_DELIVERIES.save(ctx, &outpoint, &ctx.input_index());
        REFUND_DELIVERY_BLOCKS.save(ctx, &outpoint, &Hash32::new(block_hash));
        REFUND_DELIVERY_COMMITMENTS.save(ctx, &outpoint, &commitment);
        ctx.withdraw(depositor, asset, U256::from(amount));
        Ok(())
    }

    /// Records the depositor's CSV refund proven through the block's
    /// witness commitment, and closes the payout path. Replaces the
    /// registrar's `record_bitcoin_refund` attestation. Only the owner
    /// records: the record closes the payout path for good, and a private
    /// branch can confirm a refund that the public chain never holds.
    #[method]
    pub fn record_bitcoin_refund(
        ctx: &mut Ctx,
        funding_txid: Hash32,
        funding_vout: u32,
        evidence: &[u8],
    ) -> Result<(), VaultError> {
        let outpoint = (funding_txid, funding_vout);
        let terms = unrecorded_refund_terms(ctx, &outpoint)?;
        if terms.0 != ctx.caller() {
            return Err(VaultError::UnknownVault);
        }
        let (chain, proof) = presented(ctx, evidence)?;
        let inclusion = chain.verify_witness(
            &chain.depth_at_checkpoint(REFUND_CONFIRMATIONS)?,
            &WitnessProof::decode(proof)?,
        )?;
        let tip_work = work(chain.tip().chain_work);
        record_refund(ctx, outpoint, terms, &inclusion, tip_work)?;
        accept(ctx, &chain);
        Ok(())
    }

    /// Records a CSV refund whose block the checkpoint has passed, through
    /// header links from that block to a stored checkpoint. Its funding is
    /// final as well, because the refund spends it. Only the owner records.
    #[method]
    pub fn record_final_bitcoin_refund(
        ctx: &mut Ctx,
        funding_txid: Hash32,
        funding_vout: u32,
        evidence: &[u8],
    ) -> Result<(), VaultError> {
        let outpoint = (funding_txid, funding_vout);
        let terms = unrecorded_refund_terms(ctx, &outpoint)?;
        if terms.0 != ctx.caller() {
            return Err(VaultError::UnknownVault);
        }
        let (chain, proof) = finalized(ctx, evidence)?;
        let inclusion = chain.verify_witness(&WitnessProof::decode(proof)?)?;
        record_refund(ctx, outpoint, terms, &inclusion, final_work())
    }

    /// Puts the anchor on hold when a heavier chain no longer holds its
    /// block. Replaces `update_bitcoin_refund_anchor` with a zero block.
    #[method]
    pub fn hold_bitcoin_refund(
        ctx: &mut Ctx,
        funding_txid: Hash32,
        funding_vout: u32,
        expected_revision: u64,
        evidence: &[u8],
    ) -> Result<(), VaultError> {
        let outpoint = (funding_txid, funding_vout);
        let (anchor, height, recorded) = holdable_anchor(ctx, &outpoint, expected_revision)?;
        let (chain, _) = presented(ctx, evidence)?;
        chain.check_reorganized(
            Work::from_be_bytes(recorded.to_be_bytes()),
            &anchor.to_bytes(),
            height,
        )?;
        put_on_hold(ctx, &outpoint);
        accept(ctx, &chain);
        Ok(())
    }

    /// Puts the anchor on hold when the checkpoint has passed its height on
    /// a chain that holds another block there.
    #[method]
    pub fn hold_final_bitcoin_refund(
        ctx: &mut Ctx,
        funding_txid: Hash32,
        funding_vout: u32,
        expected_revision: u64,
        evidence: &[u8],
    ) -> Result<(), VaultError> {
        let outpoint = (funding_txid, funding_vout);
        let (anchor, height, _) = holdable_anchor(ctx, &outpoint, expected_revision)?;
        let (chain, _) = finalized(ctx, evidence)?;
        let block = chain
            .hash_at(height)
            .ok_or(vault_spv::Error::BlockNotInChain)?;
        if block == anchor.to_bytes() {
            return Err(vault_spv::Error::BlockStillInChain.into());
        }
        put_on_hold(ctx, &outpoint);
        Ok(())
    }

    /// Anchors a held refund to the block that reconfirms the same
    /// transaction. Replaces `update_bitcoin_refund_anchor` with a block.
    #[method]
    pub fn reanchor_bitcoin_refund(
        ctx: &mut Ctx,
        funding_txid: Hash32,
        funding_vout: u32,
        expected_revision: u64,
        evidence: &[u8],
    ) -> Result<(), VaultError> {
        let outpoint = (funding_txid, funding_vout);
        let refund = held_refund(ctx, &outpoint, expected_revision)?;
        let (chain, proof) = presented(ctx, evidence)?;
        let inclusion = chain.verify_transaction(
            &chain.depth_at_checkpoint(REFUND_CONFIRMATIONS)?,
            &TxProof::decode(proof)?,
        )?;
        if inclusion.txid != refund.to_bytes() {
            return Err(VaultError::InvalidBitcoinRefund);
        }
        set_anchor(ctx, &outpoint, &inclusion, work(chain.tip().chain_work));
        accept(ctx, &chain);
        Ok(())
    }

    /// Anchors a held refund to a block at or below the checkpoint that
    /// holds the same transaction.
    #[method]
    pub fn reanchor_final_bitcoin_refund(
        ctx: &mut Ctx,
        funding_txid: Hash32,
        funding_vout: u32,
        expected_revision: u64,
        evidence: &[u8],
    ) -> Result<(), VaultError> {
        let outpoint = (funding_txid, funding_vout);
        let refund = held_refund(ctx, &outpoint, expected_revision)?;
        let (chain, proof) = finalized(ctx, evidence)?;
        let inclusion = chain.verify_transaction(&TxProof::decode(proof)?)?;
        if inclusion.txid != refund.to_bytes() {
            return Err(VaultError::InvalidBitcoinRefund);
        }
        set_anchor(ctx, &outpoint, &inclusion, final_work());
        Ok(())
    }

    /// Replaces a held refund with another CSV refund of the same output,
    /// proven through the block's witness commitment. The depositor can sign
    /// more than one refund, for example to raise its fee, and a heavier
    /// chain may confirm one that was not recorded. Its chain cannot hold
    /// the recorded refund as well, because both spend the same output.
    #[method]
    pub fn replace_bitcoin_refund(
        ctx: &mut Ctx,
        funding_txid: Hash32,
        funding_vout: u32,
        expected_revision: u64,
        evidence: &[u8],
    ) -> Result<(), VaultError> {
        let outpoint = (funding_txid, funding_vout);
        held_refund(ctx, &outpoint, expected_revision)?;
        let terms = refund_terms(ctx, &outpoint)?;
        let (chain, proof) = presented(ctx, evidence)?;
        let inclusion = chain.verify_witness(
            &chain.depth_at_checkpoint(REFUND_CONFIRMATIONS)?,
            &WitnessProof::decode(proof)?,
        )?;
        let tip_work = work(chain.tip().chain_work);
        record_refund(ctx, outpoint, terms, &inclusion, tip_work)?;
        accept(ctx, &chain);
        Ok(())
    }

    /// Replaces a held refund with another CSV refund of the same output in
    /// a block at or below the checkpoint.
    #[method]
    pub fn replace_final_bitcoin_refund(
        ctx: &mut Ctx,
        funding_txid: Hash32,
        funding_vout: u32,
        expected_revision: u64,
        evidence: &[u8],
    ) -> Result<(), VaultError> {
        let outpoint = (funding_txid, funding_vout);
        held_refund(ctx, &outpoint, expected_revision)?;
        let terms = refund_terms(ctx, &outpoint)?;
        let (chain, proof) = finalized(ctx, evidence)?;
        let inclusion = chain.verify_witness(&WitnessProof::decode(proof)?)?;
        record_refund(ctx, outpoint, terms, &inclusion, final_work())
    }

    /// Record the original owner's claim against the active anchor while
    /// the source deposit remains in custody. The claim's Momentum starts
    /// the delivery delay. A hold cancels the claim. The owner claims again
    /// if no delivery came within `CLAIM_LIFE`.
    #[method]
    pub fn claim_refund(
        ctx: &mut Ctx,
        funding_txid: Hash32,
        funding_vout: u32,
        bitcoin_refund_block: Hash32,
        expected_revision: u64,
    ) -> Result<(), VaultError> {
        let outpoint = (funding_txid, funding_vout);
        registered_owner(ctx, &outpoint)?;
        if BITCOIN_REFUNDS.may_load(ctx, &outpoint).is_none() {
            return Err(VaultError::RefundNotRecorded);
        }
        if REFUND_DELIVERIES.may_load(ctx, &outpoint).is_some() {
            return Err(VaultError::RefundDeliveryExists);
        }
        if REFUND_CLAIM_MOMENTUMS
            .may_load(ctx, &outpoint)
            .is_some_and(|claimed| ctx.momentum().height < claimed.saturating_add(CLAIM_LIFE))
        {
            return Err(VaultError::RefundAlreadyClaimed);
        }
        let active = REFUND_ANCHORS
            .may_load(ctx, &outpoint)
            .ok_or(VaultError::RefundNotRecorded)?;
        if active == Hash32::default() {
            return Err(VaultError::RefundOnHold);
        }
        if active != bitcoin_refund_block
            || REFUND_ANCHOR_REVISIONS.may_load(ctx, &outpoint) != Some(expected_revision)
        {
            return Err(VaultError::RefundAnchorMismatch);
        }
        REFUND_CLAIMS.save(ctx, &outpoint, &ctx.input_index());
        REFUND_CLAIM_MOMENTUMS.save(ctx, &outpoint, &ctx.momentum().height);
        Ok(())
    }

    /// Emits the depositor's withdrawal once the recorded refund is still
    /// buried in the best presented chain, `MOVE_DELAY` Momentums or more
    /// after the checkpoint last moved. Replaces the registrar's
    /// `approve_refund_delivery` attestation.
    #[method]
    pub fn approve_refund_delivery(
        ctx: &mut Ctx,
        funding_txid: Hash32,
        funding_vout: u32,
        claim_input: u64,
        evidence: &[u8],
    ) -> Result<(), VaultError> {
        let outpoint = (funding_txid, funding_vout);
        let refund = deliverable_refund(ctx, &outpoint, claim_input)?;
        let base = checkpoint(ctx);
        if base
            .moved
            .is_some_and(|moved| ctx.momentum().height < moved.saturating_add(MOVE_DELAY))
        {
            return Err(VaultError::CheckpointJustMoved);
        }
        let (chain, proof) = verified(ctx, &base, evidence)?;
        if chain.tip().height >= chain.base().height.saturating_add(MAX_HEADERS) {
            return Err(VaultError::DeliveryAtEdge);
        }
        let best = best_tip(ctx, chain.base());
        chain.check_fork_choice(&best)?;
        // A chain that a relayer overtook delivers only once it has stayed
        // the best tip for a whole delay, as it must after the claim.
        if !chain.holds(&best.hash)
            || REORGANIZED
                .may_load(ctx)
                .is_some_and(|moved| ctx.momentum().height < moved.saturating_add(DELIVERY_DELAY))
        {
            return Err(VaultError::ChainJustReorganized);
        }
        let inclusion = chain.verify_transaction(
            &chain.depth_at_checkpoint(REFUND_CONFIRMATIONS)?,
            &TxProof::decode(proof)?,
        )?;
        if inclusion.txid != refund.to_bytes() {
            return Err(VaultError::InvalidBitcoinRefund);
        }
        // The same refund in a block that a branch mined later on the best
        // tip would deliver without racing the public chain, so a recent
        // delivery proves the claim's anchor. A refund that a reorganization
        // moved is held, re-anchored and claimed again first.
        if REFUND_ANCHORS.may_load(ctx, &outpoint) != Some(Hash32::new(inclusion.block_hash)) {
            return Err(VaultError::RefundAnchorMismatch);
        }
        let tip = chain.tip();
        let mut hash = Sha3_256::new_with_prefix(b"zenon-btc-vault/spv-refund-delivery/v1\0");
        hash.update(ctx.chain_id().to_bytes());
        hash.update(ctx.contract_id().to_bytes());
        hash.update(funding_txid.to_bytes());
        hash.update(funding_vout.to_be_bytes());
        hash.update(claim_input.to_be_bytes());
        hash.update(refund.to_bytes());
        hash.update(inclusion.block_hash);
        hash.update(tip.hash);
        hash.update(tip.chain_work.to_be_bytes());
        let commitment = Hash32::new(hash.finalize().into());
        accept(ctx, &chain);
        deliver(ctx, outpoint, inclusion.block_hash, commitment)
    }

    /// Emits the depositor's withdrawal for a refund whose block the
    /// checkpoint has passed, proven through header links to a stored
    /// checkpoint.
    #[method]
    pub fn approve_final_refund_delivery(
        ctx: &mut Ctx,
        funding_txid: Hash32,
        funding_vout: u32,
        claim_input: u64,
        evidence: &[u8],
    ) -> Result<(), VaultError> {
        let outpoint = (funding_txid, funding_vout);
        let refund = deliverable_refund(ctx, &outpoint, claim_input)?;
        let (chain, proof) = finalized(ctx, evidence)?;
        let inclusion = chain.verify_transaction(&TxProof::decode(proof)?)?;
        if inclusion.txid != refund.to_bytes() {
            return Err(VaultError::InvalidBitcoinRefund);
        }
        let mut hash = Sha3_256::new_with_prefix(b"zenon-btc-vault/spv-final-refund-delivery/v1\0");
        hash.update(ctx.chain_id().to_bytes());
        hash.update(ctx.contract_id().to_bytes());
        hash.update(funding_txid.to_bytes());
        hash.update(funding_vout.to_be_bytes());
        hash.update(claim_input.to_be_bytes());
        hash.update(refund.to_bytes());
        hash.update(inclusion.block_hash);
        hash.update(chain.top().to_be_bytes());
        hash.update(chain.hash_at(chain.top()).expect("stored checkpoint"));
        let commitment = Hash32::new(hash.finalize().into());
        deliver(ctx, outpoint, inclusion.block_hash, commitment)
    }
}

#[cfg(test)]
mod tests;
