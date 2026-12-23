//! Gas probe: Bitcoin SPV evidence in place of the multi-asset vault's
//! registrar attestations.
//!
//! Each Bitcoin-facing method takes the evidence that replaces one
//! registrar call, checks it with `vault-spv` and makes the storage writes
//! of the call it replaces. It measures cost on the pinned Zeno executor.
//! It is not a vault release: it has no deposits, registration or
//! authorization, and its checkpoint is set by the first caller.
#![no_std]

use sha3::{Digest, Sha3_256};
use vault_spv::{
    BestTip, ChainPoint, Depth, FundingTerms, HeaderChain, Network, RefundTerms, TxProof,
    U256 as Work, WitnessProof, check_csv_refund, check_funding, split_evidence,
};
use zeno_contract::prelude::*;

const ZNN: AssetId =
    AssetId::from_zts([0x14, 0xe6, 0x63, 0x18, 0xc6, 0x31, 0x8c, 0x63, 0x18, 0xc6]);
const QSR: AssetId =
    AssetId::from_zts([0x04, 0x06, 0x63, 0x18, 0xc6, 0x31, 0x8c, 0x63, 0x18, 0xc6]);

/// The fixtures run on regtest. A mainnet contract changes only this
/// constant, its checkpoint and its depths.
const NETWORK: Network = Network::Regtest;
/// The most headers that one call carries above the checkpoint.
const MAX_HEADERS: usize = 186;
const CSV_DELAY: u16 = 6;
/// The Phase A funding check: the block and one descendant.
const FUNDING_DEPTH: Depth = Depth {
    confirmations: 2,
    minimum_work: Work::ZERO,
};
/// The Phase A refund check: the block and six descendants.
const REFUND_DEPTH: Depth = Depth {
    confirmations: 7,
    minimum_work: Work::ZERO,
};
/// An advanced checkpoint trails the presented tip by this many blocks.
const CHECKPOINT_DEPTH: u32 = 6;

#[contract]
mod probe {
    use super::*;

    const P2TR_DUST_SATS: u64 = 330;
    const MAX_BITCOIN_SATS: u64 = 21_000_000 * 100_000_000;

    // The leaves the registrar-backed contract writes, at its namespaces.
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

    #[storage(0x07, key(funding_txid, funding_vout))]
    const DEPOSITORS: Map<(Hash32, u32), L1Address> = Map::new();

    #[storage(0x08, key(funding_txid, funding_vout))]
    const BITCOIN_REFUNDS: Map<(Hash32, u32), Hash32> = Map::new();

    #[storage(0x09, key(funding_txid, funding_vout))]
    const REFUND_CLAIMS: Map<(Hash32, u32), u64> = Map::new();

    #[storage(0x0a, key(funding_txid, funding_vout))]
    const REFUND_ANCHORS: Map<(Hash32, u32), Hash32> = Map::new();

    #[storage(0x0b, key(funding_txid, funding_vout))]
    const REFUND_ANCHOR_REVISIONS: Map<(Hash32, u32), u64> = Map::new();

    #[storage(0x0c, key(funding_txid, funding_vout))]
    const REFUND_DELIVERIES: Map<(Hash32, u32), u64> = Map::new();

    #[storage(0x0d, key(funding_txid, funding_vout))]
    const REFUND_DELIVERY_BLOCKS: Map<(Hash32, u32), Hash32> = Map::new();

    #[storage(0x0e, key(funding_txid, funding_vout))]
    const REFUND_DELIVERY_COMMITMENTS: Map<(Hash32, u32), Hash32> = Map::new();

    // The SPV state that replaces the registrar.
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

    #[storage(0x19, key(funding_txid, funding_vout))]
    const REFUND_ANCHOR_WORK: Map<(Hash32, u32), U256> = Map::new();

    #[contract_error]
    pub enum ProbeError {
        /// The Bitcoin evidence failed a check; `reason` is the vault-spv error index.
        Bitcoin { reason: u8 } = 1,
        /// The checkpoint is missing, already set or would not advance.
        Checkpoint = 2,
        /// The outpoint, recipient program or payout amount is invalid.
        InvalidTarget = 3,
        /// The probe admits L1 ZNN and QSR only.
        UnsupportedAsset = 4,
        /// The outpoint already has an assignment.
        FundingAlreadyAdmitted = 5,
        /// The outpoint has no admitted funding.
        UnknownVault = 6,
        /// The admitted outpoint already has a Bitcoin refund record.
        RefundAlreadyRecorded = 7,
        /// No Bitcoin refund is recorded for the outpoint.
        RefundNotRecorded = 8,
        /// The owner has already recorded a refund claim.
        RefundAlreadyClaimed = 9,
        /// The refund anchor is on hold until the refund reconfirms.
        RefundOnHold = 10,
        /// The expected anchor or revision differs from the active one.
        RefundAnchorMismatch = 11,
        /// A new anchor needs the current one on hold first.
        RefundAnchorMustBeHeld = 12,
        /// The anchor is already on hold.
        RefundAnchorUnchanged = 13,
        /// Delivery must refer to the recorded refund claim.
        RefundClaimMismatch = 14,
        /// The refund has already emitted its withdrawal message.
        RefundDeliveryExists = 15,
        /// The presented chain no longer holds the admitted funding block.
        FundingReorganized = 16,
        /// The proven transaction is not the recorded refund.
        InvalidBitcoinRefund = 17,
    }

    impl From<vault_spv::Error> for ProbeError {
        fn from(error: vault_spv::Error) -> Self {
            ProbeError::Bitcoin {
                reason: error as u8,
            }
        }
    }

    fn work(value: Work) -> U256 {
        U256::from_be_bytes(value.to_be_bytes())
    }

    fn checkpoint(ctx: &Ctx) -> Result<ChainPoint, ProbeError> {
        let (Some(hash), Some(chain_work), Some(fields)) = (
            CHECKPOINT_HASH.may_load(ctx),
            CHECKPOINT_WORK.may_load(ctx),
            CHECKPOINT_FIELDS.may_load(ctx),
        ) else {
            return Err(ProbeError::Checkpoint);
        };
        let word = |offset: usize| {
            u32::from_be_bytes([
                fields[offset],
                fields[offset + 1],
                fields[offset + 2],
                fields[offset + 3],
            ])
        };
        Ok(ChainPoint {
            hash: hash.to_bytes(),
            height: word(0),
            bits: word(4),
            time: word(8),
            period_start_time: word(12),
            chain_work: Work::from_be_bytes(chain_work.to_be_bytes()),
        })
    }

    fn save_checkpoint(ctx: &mut Ctx, point: &ChainPoint) {
        let mut fields = [0; 16];
        fields[..4].copy_from_slice(&point.height.to_be_bytes());
        fields[4..8].copy_from_slice(&point.bits.to_be_bytes());
        fields[8..12].copy_from_slice(&point.time.to_be_bytes());
        fields[12..].copy_from_slice(&point.period_start_time.to_be_bytes());
        CHECKPOINT_HASH.save(ctx, &Hash32::new(point.hash));
        CHECKPOINT_WORK.save(ctx, &work(point.chain_work));
        CHECKPOINT_FIELDS.save(ctx, &fields);
    }

    /// Checks the evidence's headers from the checkpoint and applies fork
    /// choice against the best tip any earlier call presented. Returns the
    /// chain and the rest of the evidence.
    fn presented<'a>(
        ctx: &Ctx,
        evidence: &'a [u8],
        hashes: &'a mut [[u8; 32]],
    ) -> Result<(HeaderChain<'a>, &'a [u8]), ProbeError> {
        let (headers, proof) = split_evidence(evidence)?;
        let chain = HeaderChain::verify(NETWORK, checkpoint(ctx)?, headers, hashes)?;
        let best = BestTip {
            hash: BEST_HASH
                .may_load(ctx)
                .ok_or(ProbeError::Checkpoint)?
                .to_bytes(),
            chain_work: Work::from_be_bytes(
                BEST_WORK
                    .may_load(ctx)
                    .ok_or(ProbeError::Checkpoint)?
                    .to_be_bytes(),
            ),
        };
        chain.check_fork_choice(&best)?;
        Ok((chain, proof))
    }

    /// Records a heavier presented tip as the best tip.
    fn accept(ctx: &mut Ctx, chain: &HeaderChain<'_>) {
        let tip = chain.tip();
        if BEST_HASH.may_load(ctx) != Some(Hash32::new(tip.hash)) {
            BEST_HASH.save(ctx, &Hash32::new(tip.hash));
            BEST_WORK.save(ctx, &work(tip.chain_work));
        }
    }

    fn l1_caller(address: L1Address) -> Caller {
        let mut hash = Sha3_256::new_with_prefix(b"L1_CALLER:");
        hash.update(address.to_bytes());
        Caller::new(hash.finalize().into())
    }

    /// The commitment that a zero-value OP_RETURN output of the funding
    /// transaction carries. It binds the outpoint's Zeno assignment,
    /// including the chain and this contract, so anyone may relay the
    /// admission. The tests deploy every contract at the same input, so
    /// the probe and the vault share one contract ID and one fixture.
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

    /// Sets the trusted checkpoint once. A release pins it as a constant.
    #[method]
    pub fn set_checkpoint(ctx: &mut Ctx, record: &[u8]) -> Result<(), ProbeError> {
        let record: &[u8; 80] = record.try_into().map_err(|_| ProbeError::Checkpoint)?;
        if CHECKPOINT_HASH.may_load(ctx).is_some() {
            return Err(ProbeError::Checkpoint);
        }
        let point = ChainPoint::from_bytes(record);
        save_checkpoint(ctx, &point);
        BEST_HASH.save(ctx, &Hash32::new(point.hash));
        BEST_WORK.save(ctx, &work(point.chain_work));
        Ok(())
    }

    /// Moves the checkpoint to a block `CHECKPOINT_DEPTH` below the
    /// presented tip. Reorganizations below it can no longer be followed.
    #[method]
    pub fn advance_checkpoint(ctx: &mut Ctx, evidence: &[u8]) -> Result<(), ProbeError> {
        let mut hashes = [[0; 32]; MAX_HEADERS];
        let (chain, _) = presented(ctx, evidence, &mut hashes)?;
        let height = chain.tip().height.saturating_sub(CHECKPOINT_DEPTH);
        if height <= chain.base().height {
            return Err(ProbeError::Checkpoint);
        }
        let point = chain.point_at(height).ok_or(ProbeError::Checkpoint)?;
        save_checkpoint(ctx, &point);
        accept(ctx, &chain);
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
    ) -> Result<(), ProbeError> {
        if recipient_program == Hash32::default()
            || !(P2TR_DUST_SATS..=MAX_BITCOIN_SATS).contains(&payout_sats)
            || !depositor.is_user()
        {
            return Err(ProbeError::InvalidTarget);
        }
        if asset != ZNN && asset != QSR {
            return Err(ProbeError::UnsupportedAsset);
        }
        let mut hashes = [[0; 32]; MAX_HEADERS];
        let (chain, proof) = presented(ctx, evidence, &mut hashes)?;
        let inclusion = chain.verify_transaction(&FUNDING_DEPTH, &TxProof::decode(proof)?)?;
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
            return Err(ProbeError::FundingAlreadyAdmitted);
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
        accept(ctx, &chain);
        Ok(())
    }

    /// Records the depositor's CSV refund proven through the block's
    /// witness commitment. Replaces `record_bitcoin_refund`.
    #[method]
    pub fn record_bitcoin_refund(
        ctx: &mut Ctx,
        funding_txid: Hash32,
        funding_vout: u32,
        evidence: &[u8],
    ) -> Result<(), ProbeError> {
        let outpoint = (funding_txid, funding_vout);
        let owner = FUNDING_OWNERS
            .may_load(ctx, &outpoint)
            .ok_or(ProbeError::UnknownVault)?;
        if BITCOIN_REFUNDS.may_load(ctx, &outpoint).is_some() {
            return Err(ProbeError::RefundAlreadyRecorded);
        }
        let key = (owner, funding_txid, funding_vout);
        let funded_value = PAYOUTS
            .may_load(ctx, &key)
            .ok_or(ProbeError::UnknownVault)?;
        let refund_key = REFUND_KEYS
            .may_load(ctx, &outpoint)
            .ok_or(ProbeError::UnknownVault)?;
        let funding_block = FUNDING_BLOCKS
            .may_load(ctx, &outpoint)
            .ok_or(ProbeError::UnknownVault)?;
        let funding_height = FUNDING_HEIGHTS
            .may_load(ctx, &outpoint)
            .ok_or(ProbeError::UnknownVault)?;

        let mut hashes = [[0; 32]; MAX_HEADERS];

        let (chain, proof) = presented(ctx, evidence, &mut hashes)?;
        let inclusion = chain.verify_witness(&REFUND_DEPTH, &WitnessProof::decode(proof)?)?;
        check_csv_refund(
            &inclusion.tx,
            &RefundTerms {
                funding_txid: funding_txid.to_bytes(),
                funding_vout,
                funded_value,
                refund_key: refund_key.to_bytes(),
                csv_delay: CSV_DELAY,
            },
        )?;
        // Funding at or below the checkpoint is final. Above it, the
        // presented chain must still hold the admitted block.
        if funding_height > chain.base().height
            && chain.hash_at(funding_height) != Some(funding_block.to_bytes())
        {
            return Err(ProbeError::FundingReorganized);
        }
        if inclusion.height < funding_height + u32::from(CSV_DELAY) {
            return Err(ProbeError::InvalidBitcoinRefund);
        }
        BITCOIN_REFUNDS.save(ctx, &outpoint, &Hash32::new(inclusion.txid));
        REFUND_ANCHORS.save(ctx, &outpoint, &Hash32::new(inclusion.block_hash));
        REFUND_ANCHOR_REVISIONS.save(ctx, &outpoint, &ctx.input_index());
        REFUND_ANCHOR_HEIGHTS.save(ctx, &outpoint, &inclusion.height);
        REFUND_ANCHOR_WORK.save(ctx, &outpoint, &work(chain.tip().chain_work));
        AUTHORIZATIONS.remove(ctx, &key);
        accept(ctx, &chain);
        Ok(())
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
    ) -> Result<(), ProbeError> {
        let outpoint = (funding_txid, funding_vout);
        if REFUND_CLAIMS.may_load(ctx, &outpoint).is_some() {
            return Err(ProbeError::RefundAlreadyClaimed);
        }
        let anchor = REFUND_ANCHORS
            .may_load(ctx, &outpoint)
            .ok_or(ProbeError::RefundNotRecorded)?;
        if REFUND_ANCHOR_REVISIONS.may_load(ctx, &outpoint) != Some(expected_revision) {
            return Err(ProbeError::RefundAnchorMismatch);
        }
        if anchor == Hash32::default() {
            return Err(ProbeError::RefundAnchorUnchanged);
        }
        let height = REFUND_ANCHOR_HEIGHTS
            .may_load(ctx, &outpoint)
            .ok_or(ProbeError::RefundNotRecorded)?;
        let recorded = REFUND_ANCHOR_WORK
            .may_load(ctx, &outpoint)
            .ok_or(ProbeError::RefundNotRecorded)?;
        let mut hashes = [[0; 32]; MAX_HEADERS];
        let (chain, _) = presented(ctx, evidence, &mut hashes)?;
        chain.check_reorganized(
            Work::from_be_bytes(recorded.to_be_bytes()),
            &anchor.to_bytes(),
            height,
        )?;
        REFUND_ANCHORS.save(ctx, &outpoint, &Hash32::default());
        REFUND_ANCHOR_REVISIONS.save(ctx, &outpoint, &ctx.input_index());
        accept(ctx, &chain);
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
    ) -> Result<(), ProbeError> {
        let outpoint = (funding_txid, funding_vout);
        if REFUND_CLAIMS.may_load(ctx, &outpoint).is_some() {
            return Err(ProbeError::RefundAlreadyClaimed);
        }
        let anchor = REFUND_ANCHORS
            .may_load(ctx, &outpoint)
            .ok_or(ProbeError::RefundNotRecorded)?;
        if REFUND_ANCHOR_REVISIONS.may_load(ctx, &outpoint) != Some(expected_revision) {
            return Err(ProbeError::RefundAnchorMismatch);
        }
        if anchor != Hash32::default() {
            return Err(ProbeError::RefundAnchorMustBeHeld);
        }
        let refund = BITCOIN_REFUNDS
            .may_load(ctx, &outpoint)
            .ok_or(ProbeError::RefundNotRecorded)?;
        let mut hashes = [[0; 32]; MAX_HEADERS];
        let (chain, proof) = presented(ctx, evidence, &mut hashes)?;
        let inclusion = chain.verify_transaction(&REFUND_DEPTH, &TxProof::decode(proof)?)?;
        if inclusion.txid != refund.to_bytes() {
            return Err(ProbeError::InvalidBitcoinRefund);
        }
        REFUND_ANCHORS.save(ctx, &outpoint, &Hash32::new(inclusion.block_hash));
        REFUND_ANCHOR_REVISIONS.save(ctx, &outpoint, &ctx.input_index());
        REFUND_ANCHOR_HEIGHTS.save(ctx, &outpoint, &inclusion.height);
        REFUND_ANCHOR_WORK.save(ctx, &outpoint, &work(chain.tip().chain_work));
        accept(ctx, &chain);
        Ok(())
    }

    /// The owner's claim against the active anchor, as in the
    /// registrar-backed contract.
    #[method]
    pub fn claim_refund(
        ctx: &mut Ctx,
        funding_txid: Hash32,
        funding_vout: u32,
        bitcoin_refund_block: Hash32,
        expected_revision: u64,
    ) -> Result<(), ProbeError> {
        let outpoint = (funding_txid, funding_vout);
        if FUNDING_OWNERS.may_load(ctx, &outpoint) != Some(ctx.caller()) {
            return Err(ProbeError::UnknownVault);
        }
        if REFUND_CLAIMS.may_load(ctx, &outpoint).is_some() {
            return Err(ProbeError::RefundAlreadyClaimed);
        }
        let active = REFUND_ANCHORS
            .may_load(ctx, &outpoint)
            .ok_or(ProbeError::RefundNotRecorded)?;
        if active == Hash32::default() {
            return Err(ProbeError::RefundOnHold);
        }
        if active != bitcoin_refund_block
            || REFUND_ANCHOR_REVISIONS.may_load(ctx, &outpoint) != Some(expected_revision)
        {
            return Err(ProbeError::RefundAnchorMismatch);
        }
        REFUND_CLAIMS.save(ctx, &outpoint, &ctx.input_index());
        Ok(())
    }

    /// Emits the depositor's withdrawal once the recorded refund is still
    /// buried in the best presented chain. Replaces
    /// `approve_refund_delivery`.
    #[method]
    pub fn approve_refund_delivery(
        ctx: &mut Ctx,
        funding_txid: Hash32,
        funding_vout: u32,
        claim_input: u64,
        evidence: &[u8],
    ) -> Result<(), ProbeError> {
        let outpoint = (funding_txid, funding_vout);
        if REFUND_DELIVERIES.may_load(ctx, &outpoint).is_some() {
            return Err(ProbeError::RefundDeliveryExists);
        }
        if REFUND_CLAIMS.may_load(ctx, &outpoint) != Some(claim_input) {
            return Err(ProbeError::RefundClaimMismatch);
        }
        let refund = BITCOIN_REFUNDS
            .may_load(ctx, &outpoint)
            .ok_or(ProbeError::RefundNotRecorded)?;
        let mut hashes = [[0; 32]; MAX_HEADERS];
        let (chain, proof) = presented(ctx, evidence, &mut hashes)?;
        let inclusion = chain.verify_transaction(&REFUND_DEPTH, &TxProof::decode(proof)?)?;
        if inclusion.txid != refund.to_bytes() {
            return Err(ProbeError::InvalidBitcoinRefund);
        }
        let owner = FUNDING_OWNERS
            .may_load(ctx, &outpoint)
            .ok_or(ProbeError::UnknownVault)?;
        let depositor = DEPOSITORS
            .may_load(ctx, &outpoint)
            .ok_or(ProbeError::UnknownVault)?;
        let key = (owner, funding_txid, funding_vout);
        let asset = ASSETS.may_load(ctx, &key).ok_or(ProbeError::UnknownVault)?;
        let amount = PAYOUTS
            .may_load(ctx, &key)
            .ok_or(ProbeError::UnknownVault)?;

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
        REFUND_DELIVERIES.save(ctx, &outpoint, &ctx.input_index());
        REFUND_DELIVERY_BLOCKS.save(ctx, &outpoint, &Hash32::new(inclusion.block_hash));
        REFUND_DELIVERY_COMMITMENTS.save(ctx, &outpoint, &commitment);
        accept(ctx, &chain);
        ctx.withdraw(depositor, asset, U256::from(amount));
        Ok(())
    }
}

#[cfg(test)]
mod tests;
