//! Asset-aware authorization fixture for two or more independent regtest vaults.
#![no_std]

use sha3::{Digest, Sha3_256};
use zeno_contract::prelude::*;

// The L1 ZNN and QSR token standard bytes, wrapped using the SDK's AssetId layout.
const ZNN: AssetId = AssetId::from_zts([0x14, 0xe6, 0x63, 0x18, 0xc6, 0x31, 0x8c, 0x63, 0x18, 0xc6]);
const QSR: AssetId = AssetId::from_zts([0x04, 0x06, 0x63, 0x18, 0xc6, 0x31, 0x8c, 0x63, 0x18, 0xc6]);

// Executor-derived chain ID for the pinned isolated devnet.
const DEVNET: Hash32 = Hash32::new([
    0xfd, 0xe2, 0xe7, 0x37, 0x86, 0x73, 0x98, 0x4e, 0xe5, 0x2a, 0x4a, 0x1d, 0x79, 0xde, 0xa6, 0xd6,
    0xdf, 0x40, 0x61, 0xa8, 0xf3, 0xcf, 0xe3, 0xec, 0xd3, 0x33, 0x29, 0xb3, 0x59, 0x2c, 0x82, 0xcf,
]);
// Caller hash of the pinned devnet admin's public fixture account.
const REGISTRAR: Caller = Caller::new([
    0x85, 0x96, 0xe4, 0x91, 0x9e, 0x01, 0x95, 0xff, 0x22, 0x47, 0xa7, 0xe6, 0x6a, 0x2c, 0x1e, 0x91,
    0x76, 0xd1, 0x23, 0x7b, 0x68, 0x64, 0xb1, 0x47, 0xc8, 0xa7, 0x3e, 0x28, 0xee, 0x9b, 0xc7, 0x30,
]);

#[contract]
mod vault {
    use super::*;

    const P2TR_DUST_SATS: u64 = 330;
    const MAX_BITCOIN_SATS: u64 = 21_000_000 * 100_000_000;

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

    #[contract_error]
    pub enum VaultError {
        /// The outpoint, recipient program or payout amount is invalid.
        InvalidTarget = 1,
        /// Registration requires a nonzero source asset deposit.
        MissingDeposit = 2,
        /// The source deposit does not match the fixed satoshi payout.
        DepositAmountMismatch = 3,
        /// This caller has already registered the outpoint.
        AlreadyRegistered = 4,
        /// The outpoint has no vault record for this caller.
        UnknownVault = 5,
        /// The asset, amount or recipient differs from the registration.
        TargetMismatch = 6,
        /// The registered vault has already issued its authorization.
        AlreadyAuthorized = 7,
        /// The fixture admits deposits of L1 ZNN and QSR only.
        UnsupportedAsset = 8,
        /// Funding admission is limited to the registrar on the isolated devnet.
        UnauthorizedRegistrar = 9,
        /// The outpoint already has an immutable assignment.
        FundingAlreadyAdmitted = 10,
        /// The registrar has not admitted this outpoint.
        FundingNotAdmitted = 11,
        /// The caller or terms differ from the admitted funding record.
        FundingTermsMismatch = 12,
        /// A Bitcoin refund transaction and block id are required.
        InvalidBitcoinRefund = 13,
        /// The admitted outpoint already has a Bitcoin refund record.
        RefundAlreadyRecorded = 14,
        /// The registrar has not recorded a confirmed Bitcoin refund.
        RefundNotRecorded = 15,
        /// The owner has already recorded a refund claim.
        RefundAlreadyClaimed = 16,
        /// The registrar is waiting for the same Bitcoin refund to reconfirm.
        RefundOnHold = 17,
        /// The expected Bitcoin refund anchor differs from the active revision.
        RefundAnchorMismatch = 18,
        /// The registrar must hold an active anchor before replacing it.
        RefundAnchorMustBeHeld = 19,
        /// The anchor update does not change the recorded block.
        RefundAnchorUnchanged = 20,
        /// Delivery must refer to the recorded refund claim.
        RefundClaimMismatch = 21,
        /// The refund has already emitted its withdrawal message.
        RefundDeliveryExists = 22,
    }

    fn require_registrar(ctx: &Ctx) -> Result<(), VaultError> {
        if ctx.caller() != REGISTRAR || ctx.chain_id() != DEVNET {
            return Err(VaultError::UnauthorizedRegistrar);
        }
        Ok(())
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

    /// Record the registrar's one-time assignment after its Bitcoin checks.
    #[method]
    pub fn admit_funding(
        ctx: &mut Ctx,
        funding_txid: Hash32,
        funding_vout: u32,
        depositor: L1Address,
        asset: AssetId,
        payout_sats: u64,
        recipient_program: Hash32,
    ) -> Result<(), VaultError> {
        require_registrar(ctx)?;
        check_target(funding_txid, payout_sats, recipient_program)?;
        check_asset(asset)?;
        if !depositor.is_user() {
            return Err(VaultError::InvalidTarget);
        }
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
        Ok(())
    }

    /// Claim the attached asset under this caller's immutable vault record.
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
        let owner = FUNDING_OWNERS.may_load(ctx, &outpoint).ok_or(VaultError::FundingNotAdmitted)?;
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
        let owner = ctx.caller();
        if FUNDING_OWNERS.may_load(ctx, &outpoint) != Some(owner)
            || REGISTRATIONS.may_load(ctx, &outpoint).is_none()
        {
            return Err(VaultError::UnknownVault);
        }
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

    /// Close the payout path after the registrar confirms a CSV refund.
    #[method]
    pub fn record_bitcoin_refund(
        ctx: &mut Ctx,
        funding_txid: Hash32,
        funding_vout: u32,
        bitcoin_refund_txid: Hash32,
        bitcoin_refund_block: Hash32,
    ) -> Result<(), VaultError> {
        require_registrar(ctx)?;
        if bitcoin_refund_txid == Hash32::default() || bitcoin_refund_block == Hash32::default() {
            return Err(VaultError::InvalidBitcoinRefund);
        }
        let outpoint = (funding_txid, funding_vout);
        let owner = FUNDING_OWNERS.may_load(ctx, &outpoint).ok_or(VaultError::UnknownVault)?;
        if REGISTRATIONS.may_load(ctx, &outpoint).is_none() {
            return Err(VaultError::UnknownVault);
        }
        if BITCOIN_REFUNDS.may_load(ctx, &outpoint).is_some() {
            return Err(VaultError::RefundAlreadyRecorded);
        }
        BITCOIN_REFUNDS.save(ctx, &outpoint, &bitcoin_refund_txid);
        let revision = ctx.input_index();
        REFUND_ANCHORS.save(ctx, &outpoint, &bitcoin_refund_block);
        REFUND_ANCHOR_REVISIONS.save(ctx, &outpoint, &revision);
        AUTHORIZATIONS.remove(ctx, &(owner, funding_txid, funding_vout));
        Ok(())
    }

    /// Hold a recorded refund with a zero block, or anchor the same transaction after reconfirmation.
    #[method]
    pub fn update_bitcoin_refund_anchor(
        ctx: &mut Ctx,
        funding_txid: Hash32,
        funding_vout: u32,
        expected_revision: u64,
        bitcoin_refund_block: Hash32,
    ) -> Result<(), VaultError> {
        require_registrar(ctx)?;
        let outpoint = (funding_txid, funding_vout);
        if REFUND_CLAIMS.may_load(ctx, &outpoint).is_some() {
            return Err(VaultError::RefundAlreadyClaimed);
        }
        let previous = REFUND_ANCHORS.may_load(ctx, &outpoint).ok_or(VaultError::RefundNotRecorded)?;
        if REFUND_ANCHOR_REVISIONS.may_load(ctx, &outpoint) != Some(expected_revision) {
            return Err(VaultError::RefundAnchorMismatch);
        }
        if previous == bitcoin_refund_block {
            return Err(VaultError::RefundAnchorUnchanged);
        }
        if previous != Hash32::default() && bitcoin_refund_block != Hash32::default() {
            return Err(VaultError::RefundAnchorMustBeHeld);
        }
        let revision = ctx.input_index();
        REFUND_ANCHORS.save(ctx, &outpoint, &bitcoin_refund_block);
        REFUND_ANCHOR_REVISIONS.save(ctx, &outpoint, &revision);
        Ok(())
    }

    /// Record the original owner's claim while the source deposit remains in custody.
    #[method]
    pub fn claim_refund(
        ctx: &mut Ctx,
        funding_txid: Hash32,
        funding_vout: u32,
        bitcoin_refund_block: Hash32,
        expected_revision: u64,
    ) -> Result<(), VaultError> {
        let outpoint = (funding_txid, funding_vout);
        let owner = ctx.caller();
        if FUNDING_OWNERS.may_load(ctx, &outpoint) != Some(owner)
            || REGISTRATIONS.may_load(ctx, &outpoint).is_none()
        {
            return Err(VaultError::UnknownVault);
        }
        if BITCOIN_REFUNDS.may_load(ctx, &outpoint).is_none() {
            return Err(VaultError::RefundNotRecorded);
        }
        if REFUND_CLAIMS.may_load(ctx, &outpoint).is_some() {
            return Err(VaultError::RefundAlreadyClaimed);
        }
        let active = REFUND_ANCHORS.may_load(ctx, &outpoint).ok_or(VaultError::RefundNotRecorded)?;
        if active == Hash32::default() {
            return Err(VaultError::RefundOnHold);
        }
        if active != bitcoin_refund_block
            || REFUND_ANCHOR_REVISIONS.may_load(ctx, &outpoint) != Some(expected_revision)
        {
            return Err(VaultError::RefundAnchorMismatch);
        }
        let input = ctx.input_index();
        REFUND_CLAIMS.save(ctx, &outpoint, &input);
        Ok(())
    }

    /// Emit the original depositor's withdrawal after the registrar verifies current Bitcoin evidence.
    #[method]
    pub fn approve_refund_delivery(
        ctx: &mut Ctx,
        funding_txid: Hash32,
        funding_vout: u32,
        claim_input: u64,
        bitcoin_refund_txid: Hash32,
        bitcoin_refund_block: Hash32,
        primary_headers: Hash32,
        observer_headers: Hash32,
    ) -> Result<(), VaultError> {
        require_registrar(ctx)?;
        let outpoint = (funding_txid, funding_vout);
        if REFUND_DELIVERIES.may_load(ctx, &outpoint).is_some() {
            return Err(VaultError::RefundDeliveryExists);
        }
        if REFUND_CLAIMS.may_load(ctx, &outpoint) != Some(claim_input) {
            return Err(VaultError::RefundClaimMismatch);
        }
        if BITCOIN_REFUNDS.may_load(ctx, &outpoint) != Some(bitcoin_refund_txid)
            || [bitcoin_refund_block, primary_headers, observer_headers].contains(&Hash32::default())
        {
            return Err(VaultError::InvalidBitcoinRefund);
        }
        let owner = FUNDING_OWNERS.may_load(ctx, &outpoint).ok_or(VaultError::UnknownVault)?;
        let depositor = DEPOSITORS.may_load(ctx, &outpoint).ok_or(VaultError::UnknownVault)?;
        let key = (owner, funding_txid, funding_vout);
        let asset = ASSETS.may_load(ctx, &key).ok_or(VaultError::UnknownVault)?;
        let amount = PAYOUTS.may_load(ctx, &key).ok_or(VaultError::UnknownVault)?;

        let mut hash = Sha3_256::new_with_prefix(b"zenon-btc-vault/refund-delivery/v1\0");
        hash.update(ctx.chain_id().to_bytes());
        hash.update(ctx.contract_id().to_bytes());
        hash.update(funding_txid.to_bytes());
        hash.update(funding_vout.to_be_bytes());
        hash.update(claim_input.to_be_bytes());
        hash.update(bitcoin_refund_txid.to_bytes());
        hash.update(bitcoin_refund_block.to_bytes());
        hash.update(primary_headers.to_bytes());
        hash.update(observer_headers.to_bytes());
        let commitment = Hash32::new(hash.finalize().into());
        let input = ctx.input_index();
        REFUND_DELIVERIES.save(ctx, &outpoint, &input);
        REFUND_DELIVERY_BLOCKS.save(ctx, &outpoint, &bitcoin_refund_block);
        REFUND_DELIVERY_COMMITMENTS.save(ctx, &outpoint, &commitment);
        ctx.withdraw(depositor, asset, U256::from(amount));
        Ok(())
    }
}

#[cfg(test)]
mod tests;
