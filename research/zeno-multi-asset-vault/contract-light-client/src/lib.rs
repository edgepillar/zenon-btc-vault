//! The vault on a light client of its own.
//!
//! `../contract-spv` checks up to hundreds of headers in every call. That fits an
//! input of 100 million gas, and not one of 2 million, which is what Zeno's
//! specification gives a contract on mainnet. This contract holds the
//! [light client](../light-client/README.md) instead. It checks each header once,
//! in inputs of a few blocks, so every call fits the smaller input.
//!
//! Anyone relays headers. The client waits out the time in which somebody could
//! show a heavier chain, so the vault needs no checkpoint, proposals, holds or
//! claims of its own. One call takes a deposit for a funding output that Bitcoin
//! has confirmed, and one gives it back for a refund that Bitcoin has confirmed.
//! A coinbase too long for the refund's proof comes before it, in pieces.
//!
//! A contract's storage quota can run out, and anyone can use it up. The contract
//! keeps room for the blocks to come, so the client follows the public chain all
//! the same. It takes a deposit only while it has that room, and a deposit pays
//! for the storage that it takes and takes all of it at once. So whoever has a
//! deposit in the vault gets it back even when the quota is used up.
//!
//! The fixture runs on regtest and starts at its genesis block. The feature
//! `mainnet` has mainnet's rules, a real block as its root and the depths and
//! delays of a deployment, and `signet` has short ones for the public Signet.
//! `../light-vault-design.md` has the design and the costs. This is a prototype that
//! nobody has audited.
#![cfg_attr(not(test), no_std)]
#![cfg_attr(target_arch = "wasm32", no_builtins)]

extern crate alloc;

#[cfg(target_arch = "wasm32")]
mod heap;
mod leaves;
#[cfg(any(test, target_arch = "wasm32"))]
mod memory;

use alloc::vec::Vec;

use btc_light_client::{Depth, LightClient, Momentum as Now, Refusal};
use leaves::{Leaves, load};
use sha3::{Digest, Sha3_256};
use vault_spv::{
    ChainPoint, Coinbase, FundingTerms, Progress, Reading, RefundTerms, TxProof, WitnessProof,
    check_csv_refund, check_funding, split_final_evidence,
};
use zeno_contract::prelude::*;
use zeno_contract::write_bytes;

/// The network's constants.
#[cfg_attr(feature = "mainnet", path = "mainnet.rs")]
#[cfg_attr(feature = "signet", path = "signet.rs")]
#[cfg_attr(not(any(feature = "mainnet", feature = "signet")), path = "regtest.rs")]
mod network;

use network::{CSV_DELAY, FEE_QSR, FEE_ZNN, FUNDING, REFUND, ROOM, ROOT, ROOT_TIMES, RULES};

/// The least room for the client's values with which the vault takes a deposit,
/// and the most that it keeps. A block takes 208 bytes, and more than one at a
/// height less. A quarter more lets deposits go on while blocks come and go.
const LEAST_ROOM: u32 = 208 * ROOM;
const MOST_ROOM: u32 = LEAST_ROOM + LEAST_ROOM / 4;
/// What one `fill` adds to the room.
const FILL: u32 = 4_096;

/// How deep a block must be, and for how many Momentums.
#[derive(Clone, Copy)]
pub struct Settled {
    depth: u32,
    delay: u64,
}

// The depositor alone can take the bitcoin back `CSV_DELAY` blocks after its
// funding. The payout needs at least as long as the deposit takes, at 60 of
// Zenon's Momentums for each of Bitcoin's blocks.
const _: () = assert!(CSV_DELAY as u64 > 2 * (FUNDING.depth as u64 + FUNDING.delay / 60));
// The client refuses to run with other rules. What its root has passed counts as
// settled, so no call may ask for more than the root does.
const _: () = assert!(
    RULES.patience < RULES.delay
        && FUNDING.depth <= RULES.depth
        && FUNDING.delay <= RULES.delay
        && REFUND.depth <= RULES.depth
        && REFUND.delay <= RULES.delay
);

// The L1 ZNN and QSR token standard bytes in the SDK's layout.
const ZNN: AssetId =
    AssetId::from_zts([0x14, 0xe6, 0x63, 0x18, 0xc6, 0x31, 0x8c, 0x63, 0x18, 0xc6]);
const QSR: AssetId =
    AssetId::from_zts([0x04, 0x06, 0x63, 0x18, 0xc6, 0x31, 0x8c, 0x63, 0x18, 0xc6]);

#[contract]
mod vault {
    use super::*;

    const P2TR_DUST_SATS: u64 = 330;
    const MAX_BITCOIN_SATS: u64 = 21_000_000 * 100_000_000;

    #[contract_error]
    pub enum VaultError {
        /// The Bitcoin evidence failed a check; `reason` is the vault-spv error index.
        Bitcoin { reason: u8 } = 1,
        /// The headers follow no block that the client knows, or one below its root.
        UnknownParent = 2,
        /// A header's time is not after the median time past of its parent.
        TimeTooOld = 3,
        /// A header's time is more than two hours after the Momentum's.
        TimeTooNew = 4,
        /// A header's version is below 4.
        VersionTooOld = 5,
        /// The attached amount leaves no deposit after the vault's fee.
        MissingFee = 6,
        /// The block is not deep enough, or not for long enough.
        TooEarly = 7,
        /// The deposit, recipient program or caller cannot make a vault.
        InvalidTarget = 8,
        /// The vault takes deposits of L1 ZNN and QSR only.
        UnsupportedAsset = 9,
        /// The outpoint already has a vault.
        AlreadyRegistered = 10,
        /// The caller has no vault at the outpoint.
        UnknownVault = 11,
        /// The asset, amount or recipient differs from the vault's.
        TargetMismatch = 12,
        /// The vault has issued its authorization or paid its deposit back.
        Closed = 13,
        /// The piece of a coinbase does not go on where the last one ended, or the
        /// vault has none that is whole.
        MissingPiece = 14,
        /// The vault has too little room for the blocks to come. Anyone may `fill`
        /// it, and buy it the storage quota for that.
        NoRoom = 15,
    }

    impl From<vault_spv::Error> for VaultError {
        fn from(error: vault_spv::Error) -> Self {
            VaultError::Bitcoin {
                reason: error as u8,
            }
        }
    }

    impl From<Refusal> for VaultError {
        fn from(refusal: Refusal) -> Self {
            match refusal {
                Refusal::Headers(error) => error.into(),
                Refusal::UnknownParent => VaultError::UnknownParent,
                Refusal::TimeTooOld => VaultError::TimeTooOld,
                Refusal::TimeTooNew => VaultError::TimeTooNew,
                Refusal::VersionTooOld => VaultError::VersionTooOld,
            }
        }
    }

    /// The states that a vault goes through, each with the index of the input
    /// that brought it there.
    const REGISTERED: u8 = 1;
    const AUTHORIZED: u8 = 2;
    const REFUNDED: u8 = 3;

    /// A vault, which one value holds under the hash of its outpoint.
    struct Vault {
        depositor: L1Address,
        asset: AssetId,
        /// The deposit, in the asset's smallest unit.
        amount: u64,
        /// The bitcoin in the output, which the payout and the refund spend.
        payout_sats: u64,
        recipient_program: Hash32,
        refund_key: Hash32,
        state: u8,
        input: u64,
        /// What the vault has read of the coinbase of its refund's block, in
        /// `Reading::SIZE` bytes, or of a whole one in `Coinbase::SIZE`. Most
        /// refunds carry theirs, which leaves this empty.
        coinbase: Vec<u8>,
    }

    const VAULT_SIZE: usize = 20 + 10 + 8 + 8 + 32 + 32 + 1 + 8;
    /// The record of a vault that holds a deposit has a byte for the length of what
    /// it has read of a coinbase, and always the room for that. So no later call
    /// needs more storage. One that has paid back ends before.
    const OPEN_SIZE: usize = VAULT_SIZE + 1 + Reading::SIZE;

    impl Vault {
        fn key(funding_txid: Hash32, funding_vout: u32) -> [u8; 32] {
            let mut hash = Sha3_256::new_with_prefix(b"vault");
            hash.update(funding_txid.to_bytes());
            hash.update(funding_vout.to_be_bytes());
            hash.finalize().into()
        }

        /// The caller's vault at an outpoint.
        fn load(ctx: &Ctx, key: &[u8; 32]) -> Result<Self, VaultError> {
            let record = load(ctx, key).ok_or(VaultError::UnknownVault)?;
            let mut rest = &record[..];
            let vault = Self {
                depositor: L1Address::new(take(&mut rest)),
                asset: AssetId::from_zts(take(&mut rest)),
                amount: u64::from_be_bytes(take(&mut rest)),
                payout_sats: u64::from_be_bytes(take(&mut rest)),
                recipient_program: Hash32::new(take(&mut rest)),
                refund_key: Hash32::new(take(&mut rest)),
                state: take::<1>(&mut rest)[0],
                input: u64::from_be_bytes(take(&mut rest)),
                coinbase: match rest.split_first() {
                    Some((length, read)) => read[..usize::from(*length)].to_vec(),
                    None => Vec::new(),
                },
            };
            if l1_caller(vault.depositor) != ctx.caller() {
                return Err(VaultError::UnknownVault);
            }
            Ok(vault)
        }

        fn save(&self, ctx: &mut Ctx, key: &[u8; 32]) {
            let mut record = Vec::with_capacity(OPEN_SIZE);
            record.extend_from_slice(&self.depositor.to_bytes());
            record.extend_from_slice(&self.asset.to_zts());
            record.extend_from_slice(&self.amount.to_be_bytes());
            record.extend_from_slice(&self.payout_sats.to_be_bytes());
            record.extend_from_slice(&self.recipient_program.to_bytes());
            record.extend_from_slice(&self.refund_key.to_bytes());
            record.push(self.state);
            record.extend_from_slice(&self.input.to_be_bytes());
            if self.state != REFUNDED {
                record.push(self.coinbase.len() as u8);
                record.extend_from_slice(&self.coinbase);
                record.resize(OPEN_SIZE, 0);
            }
            write_bytes(ctx, key, &record);
        }
    }

    fn take<const N: usize>(rest: &mut &[u8]) -> [u8; N] {
        let (field, later) = rest.split_first_chunk().expect("a whole record");
        *rest = later;
        *field
    }

    fn l1_caller(address: L1Address) -> Caller {
        let mut hash = Sha3_256::new_with_prefix(b"L1_CALLER:");
        hash.update(address.to_bytes());
        Caller::new(hash.finalize().into())
    }

    /// The client that the storage holds, or a new one at `ROOT`.
    fn client(ctx: &Ctx) -> LightClient<Leaves<'_>> {
        LightClient::open(RULES, Leaves::new(ctx)).unwrap_or_else(|| {
            let root = ChainPoint::from_bytes(&ROOT);
            LightClient::new(RULES, root, ROOT_TIMES, now(ctx).height, Leaves::new(ctx))
        })
    }

    fn now(ctx: &Ctx) -> Now {
        let momentum = ctx.momentum();
        Now {
            height: momentum.height,
            time: momentum.time,
        }
    }

    fn settled(
        client: &LightClient<Leaves<'_>>,
        height: u32,
        Settled { depth, delay }: Settled,
    ) -> Result<(), VaultError> {
        match client.deep_for(height, depth) {
            Some(Depth::Final) => Ok(()),
            Some(Depth::For(time)) if time >= delay => Ok(()),
            _ => Err(VaultError::TooEarly),
        }
    }

    /// Takes the compact records of headers that follow the block `parent` at
    /// `height`, on whichever branch. If the client knows all of them, this is a
    /// `tick`. Anyone may call it.
    #[method]
    pub fn relay(
        ctx: &mut Ctx,
        height: u32,
        parent: Hash32,
        records: &[u8],
    ) -> Result<(), VaultError> {
        let mut client = client(ctx);
        client.relay(height, &parent.to_bytes(), records, now(ctx))?;
        client.store().take().save(ctx, 0, MOST_ROOM);
        Ok(())
    }

    /// Keeps the client's clock running between two blocks and lets its root
    /// catch up. Anyone may call it.
    #[method]
    pub fn tick(ctx: &mut Ctx) {
        let mut client = client(ctx);
        client.tick(now(ctx));
        client.store().take().save(ctx, 0, MOST_ROOM);
    }

    /// Adds `FILL` bytes to the room for the blocks to come, out of the storage
    /// quota that is left, until there is enough. Anyone may call it.
    #[method]
    pub fn fill(ctx: &mut Ctx) {
        let client = client(ctx);
        client.store().keep_head();
        client.store().take().save(ctx, FILL, MOST_ROOM);
    }

    /// Takes the attached deposit for the funding output that `evidence` proves.
    /// That is the height of a block whose hash the client has, the number of whole
    /// headers up to it from the output's block on, those headers and the
    /// transaction's proof. The output has to commit to these terms and to the
    /// caller, who is `depositor`. The deposit is what is attached less the fee,
    /// which the vault keeps for the storage that it takes. How much of the asset
    /// stands for how much bitcoin is for the parties to agree on.
    #[method(payable)]
    #[allow(clippy::too_many_arguments)]
    pub fn register(
        ctx: &mut Ctx,
        funding_vout: u32,
        payout_sats: u64,
        depositor: L1Address,
        recipient_program: Hash32,
        output_key: Hash32,
        refund_key: Hash32,
        evidence: &[u8],
    ) -> Result<(), VaultError> {
        let deposit = ctx.deposit().ok_or(VaultError::InvalidTarget)?;
        let fee = match deposit.asset {
            ZNN => FEE_ZNN,
            QSR => FEE_QSR,
            _ => return Err(VaultError::UnsupportedAsset),
        };
        let attached = deposit.amount.to_be_bytes();
        let (high, low) = attached.split_last_chunk().expect("32 bytes");
        let amount = u64::from_be_bytes(*low).saturating_sub(fee);
        if amount == 0 {
            return Err(VaultError::MissingFee);
        }
        if high != [0; 24]
            || recipient_program == Hash32::default()
            || !(P2TR_DUST_SATS..=MAX_BITCOIN_SATS).contains(&payout_sats)
            || !depositor.is_user()
            || l1_caller(depositor) != ctx.caller()
        {
            return Err(VaultError::InvalidTarget);
        }
        let mut commitment = Sha3_256::new_with_prefix(b"zenon-btc-vault/light-admission/v1\0");
        commitment.update(ctx.chain_id().to_bytes());
        commitment.update(ctx.contract_id().to_bytes());
        commitment.update(funding_vout.to_be_bytes());
        commitment.update(depositor.to_bytes());
        commitment.update(deposit.asset.to_bytes());
        commitment.update(amount.to_be_bytes());
        commitment.update(payout_sats.to_be_bytes());
        commitment.update(recipient_program.to_bytes());
        commitment.update(refund_key.to_bytes());
        commitment.update(CSV_DELAY.to_be_bytes());
        let terms = FundingTerms {
            vout: funding_vout,
            value: payout_sats,
            output_key: output_key.to_bytes(),
            commitment: Some(commitment.finalize().into()),
        };
        let client = client(ctx);
        if client.store().room() < LEAST_ROOM {
            return Err(VaultError::NoRoom);
        }
        let (top, headers, proof) = split_final_evidence(evidence)?;
        let proof = TxProof::decode(proof)?;
        let coinbase = Coinbase::read(proof.coinbase)?;
        let funding = client.transaction_under(top, headers, &coinbase, &proof)?;
        check_funding(&funding.tx, &terms)?;
        settled(&client, funding.height, FUNDING)?;
        let key = Vault::key(Hash32::new(funding.txid), funding_vout);
        if load(ctx, &key).is_some() {
            return Err(VaultError::AlreadyRegistered);
        }
        let vault = Vault {
            depositor,
            asset: deposit.asset,
            amount,
            payout_sats,
            recipient_program,
            refund_key,
            state: REGISTERED,
            input: ctx.input_index(),
            coinbase: Vec::new(),
        };
        vault.save(ctx, &key);
        ctx.claim_deposit(deposit.amount);
        Ok(())
    }

    /// Issues the vault's one authorization under the terms of its deposit.
    #[method]
    pub fn authorize(
        ctx: &mut Ctx,
        funding_txid: Hash32,
        funding_vout: u32,
        asset: AssetId,
        payout_sats: u64,
        recipient_program: Hash32,
    ) -> Result<(), VaultError> {
        let key = Vault::key(funding_txid, funding_vout);
        let mut vault = Vault::load(ctx, &key)?;
        if vault.asset != asset
            || vault.payout_sats != payout_sats
            || vault.recipient_program != recipient_program
        {
            return Err(VaultError::TargetMismatch);
        }
        if vault.state != REGISTERED {
            return Err(VaultError::Closed);
        }
        vault.state = AUTHORIZED;
        vault.input = ctx.input_index();
        vault.save(ctx, &key);
        Ok(())
    }

    /// Takes a piece of the coinbase of the refund's block, without its witness,
    /// from byte `at` on. The proof of a refund carries the coinbase, and beside a
    /// long one it does not fit a call. So the depositor may send the coinbase
    /// before and leave it out of the proof. It returns the byte at which the next
    /// piece has to start, or 0 once the vault has the whole. A piece at byte 0
    /// starts again.
    #[method(returns(next))]
    pub fn coinbase(
        ctx: &mut Ctx,
        funding_txid: Hash32,
        funding_vout: u32,
        at: u32,
        piece: &[u8],
    ) -> Result<u32, VaultError> {
        let key = Vault::key(funding_txid, funding_vout);
        let mut vault = Vault::load(ctx, &key)?;
        if vault.state == REFUNDED {
            return Err(VaultError::Closed);
        }
        let progress = if at == 0 {
            Reading::start(piece)?
        } else {
            let read = vault.coinbase.as_slice().try_into();
            let reading = Reading::from_bytes(read.map_err(|_| VaultError::MissingPiece)?);
            if reading.at() != at {
                return Err(VaultError::MissingPiece);
            }
            reading.read(piece)?
        };
        let next = match progress {
            Progress::Reading(reading) => {
                vault.coinbase = reading.to_bytes().to_vec();
                reading.at()
            }
            Progress::Whole(coinbase) => {
                vault.coinbase = coinbase.to_bytes().to_vec();
                0
            }
        };
        vault.save(ctx, &key);
        Ok(next)
    }

    /// Pays the deposit back once Bitcoin has confirmed the depositor's refund of
    /// the funding output, which `evidence` proves with its witness. That ends an
    /// authorization as well, since the refund has spent the output. Only the
    /// depositor may call it.
    #[method]
    pub fn refund(
        ctx: &mut Ctx,
        funding_txid: Hash32,
        funding_vout: u32,
        evidence: &[u8],
    ) -> Result<(), VaultError> {
        let key = Vault::key(funding_txid, funding_vout);
        let mut vault = Vault::load(ctx, &key)?;
        if vault.state == REFUNDED {
            return Err(VaultError::Closed);
        }
        let client = client(ctx);
        let (top, headers, proof) = split_final_evidence(evidence)?;
        let proof = WitnessProof::decode(proof)?;
        let coinbase = if proof.coinbase.is_empty() {
            let whole = vault.coinbase.as_slice().try_into();
            Coinbase::from_bytes(whole.map_err(|_| VaultError::MissingPiece)?)
        } else {
            Coinbase::read(proof.coinbase)?
        };
        let refund = client.witness_under(top, headers, &coinbase, &proof)?;
        let terms = RefundTerms {
            funding_txid: funding_txid.to_bytes(),
            funding_vout,
            funded_value: vault.payout_sats,
            refund_key: vault.refund_key.to_bytes(),
            csv_delay: CSV_DELAY,
        };
        check_csv_refund(&refund.tx, &terms)?;
        settled(&client, refund.height, REFUND)?;
        vault.state = REFUNDED;
        vault.coinbase = Vec::new();
        vault.input = ctx.input_index();
        vault.save(ctx, &key);
        ctx.withdraw(vault.depositor, vault.asset, U256::from(vault.amount));
        Ok(())
    }
}

#[cfg(test)]
mod tests;
