//! Asset-aware authorization fixture for two or more independent regtest vaults.
#![no_std]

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
        owner: Caller,
        asset: AssetId,
        payout_sats: u64,
        recipient_program: Hash32,
    ) -> Result<(), VaultError> {
        if ctx.caller() != REGISTRAR || ctx.chain_id() != DEVNET {
            return Err(VaultError::UnauthorizedRegistrar);
        }
        check_target(funding_txid, payout_sats, recipient_program)?;
        check_asset(asset)?;
        if owner == Caller::default() {
            return Err(VaultError::InvalidTarget);
        }
        let outpoint = (funding_txid, funding_vout);
        if FUNDING_OWNERS.may_load(ctx, &outpoint).is_some() {
            return Err(VaultError::FundingAlreadyAdmitted);
        }
        let key = (owner, funding_txid, funding_vout);
        FUNDING_OWNERS.save(ctx, &outpoint, &owner);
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
}

#[cfg(test)]
mod tests;
