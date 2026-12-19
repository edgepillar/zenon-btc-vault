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
//! A higher block on a chain that holds the proposal queues behind it and
//! waits out its own delay, so a short proposal never holds back a longer
//! one.
//! Every evidence-carrying call except the advance and its finalization also
//! accepts a block that the checkpoint has passed, through header links from
//! that block to a stored checkpoint, so an advance cannot strand an
//! admission or a refund. Headers above the checkpoint may not run more than
//! two hours ahead of the Momentum's time, the limit that Bitcoin Core sets
//! against its own clock.
//!
//! The fixture runs on regtest and starts at its genesis block. A mainnet
//! deployment changes `NETWORK`, pins a recent `CHECKPOINT` and sets its
//! own depths. See `../registrar-spv.md` for the design and what stays trusted.
#![no_std]

use sha3::{Digest, Sha3_256};
use vault_spv::{
    BestTip, ChainHashes, ChainPoint, FinalChain, FundingTerms, HeaderChain, Inclusion, Network,
    RefundTerms, TxProof, U256 as Work, WitnessProof, check_csv_refund, check_funding,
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
const CSV_DELAY: u16 = 6;
/// The Phase A funding check: the block and one descendant. Together they
/// must also carry the work of two blocks at the checkpoint's difficulty.
const FUNDING_CONFIRMATIONS: u32 = 2;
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
/// between stored checkpoints bounds it. 48 headers take 3,840 bytes, which
/// leaves room for a witness proof with a coinbase of about 3.1 KB in a
/// 14-level block, above the largest that a mainnet sample found. Without
/// the bound, one permissionless advance over a full payload would move the
/// checkpoint 95 blocks, past what a final witness proof can link, and
/// strand refunds in the blocks it skipped.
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
/// Momentums that must pass between a refund's claim and its delivery. A
/// forged refund on a private branch can be delivered only while no relayer
/// presents the heavier public chain, and the depositor chooses when to
/// claim and approve. The delay gives relayers that time: once the public
/// chain is the best tip, the forged chain is stale for the approval. The
/// regtest fixture uses about ten minutes of Momentums.
pub const DELIVERY_DELAY: u64 = 60;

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

    /// Height, bits, time and period start time, big-endian.
    #[storage(0x12)]
    const CHECKPOINT_FIELDS: Item<[u8; 16]> = Item::new();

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

    // The proposed checkpoint, laid out as the current one, and the
    // Momentum of its proposal.
    #[storage(0x1c)]
    const PENDING_HASH: Item<Hash32> = Item::new();

    #[storage(0x1d)]
    const PENDING_WORK: Item<U256> = Item::new();

    #[storage(0x1e)]
    const PENDING_FIELDS: Item<[u8; 16]> = Item::new();

    #[storage(0x1f)]
    const PENDING_MOMENTUM: Item<u64> = Item::new();

    // A higher proposal on a chain that holds the pending one, laid out as
    // that one, and the Momentum of its own proposal.
    #[storage(0x20)]
    const QUEUED_HASH: Item<Hash32> = Item::new();

    #[storage(0x21)]
    const QUEUED_WORK: Item<U256> = Item::new();

    #[storage(0x22)]
    const QUEUED_FIELDS: Item<[u8; 16]> = Item::new();

    #[storage(0x23)]
    const QUEUED_MOMENTUM: Item<u64> = Item::new();

    #[contract_error]
    pub enum VaultError {
        /// The Bitcoin evidence failed a check; `reason` is the vault-spv error index.
        Bitcoin { reason: u8 } = 1,
        /// The presented chain would not move the checkpoint forward.
        Checkpoint = 2,
        /// The outpoint, recipient program or payout amount is invalid.
        InvalidTarget = 3,
        /// Registration requires a nonzero source asset deposit.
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
        /// The presented chain holds the proposed checkpoint and has no higher
        /// block to propose than it or the queued proposal.
        CheckpointPending = 27,
        /// `CHECKPOINT_DELAY` Momentums have not passed since the proposal.
        CheckpointTooEarly = 28,
        /// No checkpoint is proposed.
        NoPendingCheckpoint = 29,
        /// The presented chain does not hold the proposed checkpoint.
        PendingCheckpointDropped = 30,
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

    fn checkpoint(ctx: &Ctx) -> ChainPoint {
        load_point(
            CHECKPOINT_HASH.may_load(ctx),
            CHECKPOINT_WORK.may_load(ctx),
            CHECKPOINT_FIELDS.may_load(ctx),
        )
        .unwrap_or_else(|| ChainPoint::from_bytes(&CHECKPOINT))
    }

    fn pending_checkpoint(ctx: &Ctx) -> Option<ChainPoint> {
        load_point(
            PENDING_HASH.may_load(ctx),
            PENDING_WORK.may_load(ctx),
            PENDING_FIELDS.may_load(ctx),
        )
    }

    /// The queued proposal, read only once its hash shows that one is
    /// queued.
    fn queued_checkpoint(ctx: &Ctx) -> Option<ChainPoint> {
        let hash = QUEUED_HASH.may_load(ctx)?;
        load_point(
            Some(hash),
            QUEUED_WORK.may_load(ctx),
            QUEUED_FIELDS.may_load(ctx),
        )
    }

    fn load_point(
        hash: Option<Hash32>,
        chain_work: Option<U256>,
        fields: Option<[u8; 16]>,
    ) -> Option<ChainPoint> {
        let (hash, chain_work, fields) = (hash?, chain_work?, fields?);
        let word = |offset: usize| {
            u32::from_be_bytes([
                fields[offset],
                fields[offset + 1],
                fields[offset + 2],
                fields[offset + 3],
            ])
        };
        Some(ChainPoint {
            hash: hash.to_bytes(),
            height: word(0),
            bits: word(4),
            time: word(8),
            period_start_time: word(12),
            chain_work: Work::from_be_bytes(chain_work.to_be_bytes()),
        })
    }

    /// Height, bits, time and period start time, big-endian.
    fn point_fields(point: &ChainPoint) -> [u8; 16] {
        let mut fields = [0; 16];
        fields[..4].copy_from_slice(&point.height.to_be_bytes());
        fields[4..8].copy_from_slice(&point.bits.to_be_bytes());
        fields[8..12].copy_from_slice(&point.time.to_be_bytes());
        fields[12..].copy_from_slice(&point.period_start_time.to_be_bytes());
        fields
    }

    fn save_checkpoint(ctx: &mut Ctx, point: &ChainPoint) {
        CHECKPOINT_HASH.save(ctx, &Hash32::new(point.hash));
        CHECKPOINT_WORK.save(ctx, &work(point.chain_work));
        CHECKPOINT_FIELDS.save(ctx, &point_fields(point));
        CHECKPOINT_HASHES.save(ctx, &point.height, &Hash32::new(point.hash));
    }

    /// Proposes `point`, whose delay runs from `momentum`.
    fn save_pending(ctx: &mut Ctx, point: &ChainPoint, momentum: u64) {
        PENDING_HASH.save(ctx, &Hash32::new(point.hash));
        PENDING_WORK.save(ctx, &work(point.chain_work));
        PENDING_FIELDS.save(ctx, &point_fields(point));
        PENDING_MOMENTUM.save(ctx, &momentum);
    }

    fn clear_pending(ctx: &mut Ctx) {
        PENDING_HASH.remove(ctx);
        PENDING_WORK.remove(ctx);
        PENDING_FIELDS.remove(ctx);
        PENDING_MOMENTUM.remove(ctx);
    }

    fn save_queued(ctx: &mut Ctx, point: &ChainPoint) {
        QUEUED_HASH.save(ctx, &Hash32::new(point.hash));
        QUEUED_WORK.save(ctx, &work(point.chain_work));
        QUEUED_FIELDS.save(ctx, &point_fields(point));
        QUEUED_MOMENTUM.save(ctx, &ctx.momentum().height);
    }

    fn clear_queued(ctx: &mut Ctx) {
        QUEUED_HASH.remove(ctx);
        QUEUED_WORK.remove(ctx);
        QUEUED_FIELDS.remove(ctx);
        QUEUED_MOMENTUM.remove(ctx);
    }

    /// Whether `chain` holds the block that `hash` and the height in the
    /// first of `fields` name.
    fn holds(chain: &HeaderChain<'_>, hash: Hash32, fields: Option<[u8; 16]>) -> bool {
        let height =
            fields.map(|fields| u32::from_be_bytes([fields[0], fields[1], fields[2], fields[3]]));
        height.and_then(|height| chain.hash_at(height)) == Some(hash.to_bytes())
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
        hashes: &'a mut ChainHashes,
    ) -> Result<(HeaderChain<'a>, &'a [u8]), VaultError> {
        let (headers, proof) = split_evidence(evidence)?;
        let base = checkpoint(ctx);
        let best = match (BEST_HASH.may_load(ctx), BEST_WORK.may_load(ctx)) {
            (Some(hash), Some(chain_work)) => BestTip {
                hash: hash.to_bytes(),
                chain_work: Work::from_be_bytes(chain_work.to_be_bytes()),
            },
            _ => BestTip {
                hash: base.hash,
                chain_work: base.chain_work,
            },
        };
        let chain = HeaderChain::verify(NETWORK, base, headers, hashes)?;
        chain.check_time(ctx.momentum().time)?;
        chain.check_fork_choice(&best)?;
        Ok((chain, proof))
    }

    /// Records a heavier presented tip as the best tip. A pending or queued
    /// proposal that the heavier chain does not hold is dropped, whichever
    /// call presents that chain, so the proposal's branch can only move the
    /// checkpoint after a new proposal's full delay. A queued proposal sits
    /// on a chain that holds the pending one, so it goes with it.
    fn accept(ctx: &mut Ctx, chain: &HeaderChain<'_>) {
        let tip = chain.tip();
        if BEST_HASH.may_load(ctx) != Some(Hash32::new(tip.hash)) {
            BEST_HASH.save(ctx, &Hash32::new(tip.hash));
            BEST_WORK.save(ctx, &work(tip.chain_work));
            // Read each proposal's hash first, and its height, the first of
            // its fields, only when one is there.
            if let Some(pending) = PENDING_HASH.may_load(ctx) {
                let kept = holds(chain, pending, PENDING_FIELDS.may_load(ctx));
                if !kept {
                    clear_pending(ctx);
                }
                if let Some(queued) = QUEUED_HASH.may_load(ctx) {
                    if !kept || !holds(chain, queued, QUEUED_FIELDS.may_load(ctx)) {
                        clear_queued(ctx);
                    }
                }
            }
        }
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
    /// A chain that does not hold a pending proposal, which fork choice
    /// makes at least as heavy, replaces it and any queued one. A chain that
    /// holds it leaves it, and a higher block on that chain queues behind
    /// it, in place of a queued block that is lower or that the chain does
    /// not hold. Each waits a full delay from its own proposal, so a caller
    /// who cuts the chain just above the checkpoint holds back no longer
    /// move.
    #[method]
    pub fn advance_checkpoint(ctx: &mut Ctx, evidence: &[u8]) -> Result<(), VaultError> {
        let mut hashes = ChainHashes::new();
        let (chain, _) = presented(ctx, evidence, &mut hashes)?;
        let base = chain.base().height;
        let height = chain
            .tip()
            .height
            .saturating_sub(CHECKPOINT_DEPTH)
            .min(base.saturating_add(MAX_ADVANCE));
        if let Some(pending) = pending_checkpoint(ctx) {
            if chain.hash_at(pending.height) == Some(pending.hash) {
                let top = queued_checkpoint(ctx)
                    .filter(|queued| chain.hash_at(queued.height) == Some(queued.hash))
                    .map_or(pending.height, |queued| queued.height);
                if height <= top {
                    return Err(VaultError::CheckpointPending);
                }
                let point = chain.point_at(height).ok_or(VaultError::Checkpoint)?;
                save_queued(ctx, &point);
                accept(ctx, &chain);
                return Ok(());
            }
        }
        if height <= base {
            return Err(VaultError::Checkpoint);
        }
        let point = chain.point_at(height).ok_or(VaultError::Checkpoint)?;
        let now = ctx.momentum().height;
        save_pending(ctx, &point, now);
        if QUEUED_HASH.may_load(ctx).is_some() {
            clear_queued(ctx);
        }
        accept(ctx, &chain);
        Ok(())
    }

    /// Moves the checkpoint to the proposed one, `CHECKPOINT_DELAY`
    /// Momentums after its proposal, if the presented chain holds it and
    /// passes fork choice. A queued proposal on that chain whose own delay
    /// has passed is stored instead; one whose delay has not takes the
    /// pending one's place, with its own Momentum. Reorganizations below the
    /// new checkpoint can no longer be followed. The finalization keeps the
    /// hash of a multiple of `MAX_ADVANCE` that the checkpoint passes and
    /// drops the previous checkpoint's hash unless it is at one.
    #[method]
    pub fn finalize_checkpoint(ctx: &mut Ctx, evidence: &[u8]) -> Result<(), VaultError> {
        let pending = pending_checkpoint(ctx).ok_or(VaultError::NoPendingCheckpoint)?;
        let proposed = PENDING_MOMENTUM
            .may_load(ctx)
            .ok_or(VaultError::NoPendingCheckpoint)?;
        let now = ctx.momentum().height;
        if now < proposed.saturating_add(CHECKPOINT_DELAY) {
            return Err(VaultError::CheckpointTooEarly);
        }
        let mut hashes = ChainHashes::new();
        let (chain, _) = presented(ctx, evidence, &mut hashes)?;
        if chain.hash_at(pending.height) != Some(pending.hash) {
            return Err(VaultError::PendingCheckpointDropped);
        }
        let queued = queued_checkpoint(ctx);
        let mut point = pending;
        let mut next = None;
        if let Some(queued) = queued {
            if chain.hash_at(queued.height) == Some(queued.hash) {
                let momentum = QUEUED_MOMENTUM.may_load(ctx).unwrap_or(now);
                if now >= momentum.saturating_add(CHECKPOINT_DELAY) {
                    point = queued;
                } else {
                    next = Some((queued, momentum));
                }
            }
        }
        let base = chain.base().height;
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
        save_checkpoint(ctx, &point);
        match next {
            Some((queued, momentum)) => save_pending(ctx, &queued, momentum),
            None => clear_pending(ctx),
        }
        if queued.is_some() {
            clear_queued(ctx);
        }
        accept(ctx, &chain);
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

    /// Admits a funding output proven in a buried block. Replaces the
    /// registrar's `admit_funding` attestation.
    #[allow(clippy::too_many_arguments)]
    #[method]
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
        let mut hashes = ChainHashes::new();
        let (chain, proof) = presented(ctx, evidence, &mut hashes)?;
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
    /// through header links from that block to a stored checkpoint.
    #[allow(clippy::too_many_arguments)]
    #[method]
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
        if ctx.momentum().height < claimed.saturating_add(DELIVERY_DELAY) {
            return Err(VaultError::DeliveryTooEarly);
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
    /// registrar's `record_bitcoin_refund` attestation.
    #[method]
    pub fn record_bitcoin_refund(
        ctx: &mut Ctx,
        funding_txid: Hash32,
        funding_vout: u32,
        evidence: &[u8],
    ) -> Result<(), VaultError> {
        let outpoint = (funding_txid, funding_vout);
        let terms = unrecorded_refund_terms(ctx, &outpoint)?;
        let mut hashes = ChainHashes::new();
        let (chain, proof) = presented(ctx, evidence, &mut hashes)?;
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
    /// final as well, because the refund spends it.
    #[method]
    pub fn record_final_bitcoin_refund(
        ctx: &mut Ctx,
        funding_txid: Hash32,
        funding_vout: u32,
        evidence: &[u8],
    ) -> Result<(), VaultError> {
        let outpoint = (funding_txid, funding_vout);
        let terms = unrecorded_refund_terms(ctx, &outpoint)?;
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
        let mut hashes = ChainHashes::new();
        let (chain, _) = presented(ctx, evidence, &mut hashes)?;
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
        let mut hashes = ChainHashes::new();
        let (chain, proof) = presented(ctx, evidence, &mut hashes)?;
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
        let mut hashes = ChainHashes::new();
        let (chain, proof) = presented(ctx, evidence, &mut hashes)?;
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
    /// the delivery delay. A hold cancels the claim.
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
        if REFUND_CLAIMS.may_load(ctx, &outpoint).is_some() {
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
    /// buried in the best presented chain. Replaces the registrar's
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
        let mut hashes = ChainHashes::new();
        let (chain, proof) = presented(ctx, evidence, &mut hashes)?;
        let inclusion = chain.verify_transaction(
            &chain.depth_at_checkpoint(REFUND_CONFIRMATIONS)?,
            &TxProof::decode(proof)?,
        )?;
        if inclusion.txid != refund.to_bytes() {
            return Err(VaultError::InvalidBitcoinRefund);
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
