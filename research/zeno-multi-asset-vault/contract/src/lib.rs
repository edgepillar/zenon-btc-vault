//! Asset-aware authorization fixture for two or more independent regtest vaults.
#![no_std]

use zeno_contract::prelude::*;

// The L1 ZNN and QSR token standard bytes, wrapped using the SDK's AssetId layout.
const ZNN: AssetId = AssetId::from_zts([0x14, 0xe6, 0x63, 0x18, 0xc6, 0x31, 0x8c, 0x63, 0x18, 0xc6]);
const QSR: AssetId = AssetId::from_zts([0x04, 0x06, 0x63, 0x18, 0xc6, 0x31, 0x8c, 0x63, 0x18, 0xc6]);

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
        if funding_txid == Hash32::default()
            || recipient_program == Hash32::default()
            || !(P2TR_DUST_SATS..=MAX_BITCOIN_SATS).contains(&payout_sats)
        {
            return Err(VaultError::InvalidTarget);
        }
        let key = (ctx.caller(), funding_txid, funding_vout);
        if ASSETS.may_load(ctx, &key).is_some() {
            return Err(VaultError::AlreadyRegistered);
        }
        let deposit = ctx.deposit().ok_or(VaultError::MissingDeposit)?;
        if deposit.asset != ZNN && deposit.asset != QSR {
            return Err(VaultError::UnsupportedAsset);
        }
        if deposit.amount != U256::from(payout_sats) {
            return Err(VaultError::DepositAmountMismatch);
        }
        ASSETS.save(ctx, &key, &deposit.asset);
        PAYOUTS.save(ctx, &key, &payout_sats);
        RECIPIENTS.save(ctx, &key, &recipient_program);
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
        let key = (ctx.caller(), funding_txid, funding_vout);
        let registered_asset = ASSETS.may_load(ctx, &key).ok_or(VaultError::UnknownVault)?;
        if registered_asset != asset
            || PAYOUTS.may_load(ctx, &key) != Some(payout_sats)
            || RECIPIENTS.may_load(ctx, &key) != Some(recipient_program)
        {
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
