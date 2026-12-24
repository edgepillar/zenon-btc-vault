//! Proofs for blocks at or below the checkpoint.
//!
//! A presented chain starts at the checkpoint, so it cannot reach a block
//! that the checkpoint has passed. A contract that keeps the hashes of
//! checkpoints it advanced to can still prove such a block: the headers from
//! the block up to a stored checkpoint link to each other, and the stored
//! hash fixes the top header. Each link fixes the header below it, so the
//! links alone show that every header belongs to the chain below that
//! checkpoint. Its proof of work was checked when the checkpoint advanced.

use crate::chain::{Header, HEADER_SIZE};
#[cfg(feature = "pieces")]
use crate::coinbase::Coinbase;
use crate::evidence::{prove_txid, prove_wtxid, Inclusion, TxProof, WitnessProof};
#[cfg(feature = "pieces")]
use crate::evidence::{prove_txid_under, prove_wtxid_under};
use crate::Error;

/// Headers that link blocks at or below the checkpoint to a stored one.
#[derive(Clone, Copy, Debug)]
pub struct FinalChain<'a> {
    headers: &'a [u8],
    bottom: u32,
    top: u32,
    top_hash: [u8; 32],
}

impl<'a> FinalChain<'a> {
    /// Checks headers that run from the lowest block a call needs up to the
    /// stored checkpoint at `checkpoint_height` with `checkpoint_hash`.
    pub fn verify(
        headers: &'a [u8],
        checkpoint_height: u32,
        checkpoint_hash: &[u8; 32],
    ) -> Result<Self, Error> {
        if headers.is_empty() || !headers.len().is_multiple_of(HEADER_SIZE) {
            return Err(Error::Malformed);
        }
        let count = u32::try_from(headers.len() / HEADER_SIZE).map_err(|_| Error::Malformed)?;
        let bottom = checkpoint_height
            .checked_sub(count - 1)
            .ok_or(Error::Malformed)?;
        let mut hash: Option<[u8; 32]> = None;
        for bytes in headers.as_chunks::<HEADER_SIZE>().0 {
            let header = Header(bytes);
            if hash.is_some_and(|parent| header.prev_hash() != &parent) {
                return Err(Error::Disconnected);
            }
            hash = Some(header.hash());
        }
        if hash != Some(*checkpoint_hash) {
            return Err(Error::UnknownCheckpoint);
        }
        Ok(Self {
            headers,
            bottom,
            top: checkpoint_height,
            top_hash: *checkpoint_hash,
        })
    }

    /// Height of the lowest linked block.
    pub fn bottom(&self) -> u32 {
        self.bottom
    }

    /// Height of the stored checkpoint the headers end at.
    pub fn top(&self) -> u32 {
        self.top
    }

    /// The linked header at `height`.
    pub fn header_at(&self, height: u32) -> Option<Header<'a>> {
        if height > self.top {
            return None;
        }
        let offset = height.checked_sub(self.bottom)? as usize;
        let start = offset.checked_mul(HEADER_SIZE)?;
        self.headers.get(start..start + HEADER_SIZE).map(Header)
    }

    /// The hash of the final block at `height`, from the parent of the
    /// lowest linked header up to the stored checkpoint.
    pub fn hash_at(&self, height: u32) -> Option<[u8; 32]> {
        if height == self.top {
            return Some(self.top_hash);
        }
        // A successor's link field is the hash its check already compared.
        self.header_at(height.checked_add(1)?)
            .map(|header| *header.prev_hash())
    }

    /// Proves a transaction's txid against a linked block's Merkle root.
    /// Confirmations count up to the stored checkpoint only.
    pub fn verify_transaction(&self, proof: &TxProof<'a>) -> Result<Inclusion<'a>, Error> {
        let header = self.header_at(proof.height).ok_or(Error::BlockNotInChain)?;
        let (tx, txid) = prove_txid(header.merkle_root(), proof)?;
        Ok(self.inclusion(tx, txid, proof.height))
    }

    /// Proves a transaction with its witnesses through the BIP141
    /// commitment of a linked block.
    pub fn verify_witness(&self, proof: &WitnessProof<'a>) -> Result<Inclusion<'a>, Error> {
        let header = self.header_at(proof.height).ok_or(Error::BlockNotInChain)?;
        let (tx, txid) = prove_wtxid(header.merkle_root(), proof)?;
        Ok(self.inclusion(tx, txid, proof.height))
    }

    /// `verify_transaction` with a coinbase that the caller has read, whose own
    /// field in the proof does not count.
    #[cfg(feature = "pieces")]
    pub fn verify_transaction_under(
        &self,
        coinbase: &Coinbase,
        proof: &TxProof<'a>,
    ) -> Result<Inclusion<'a>, Error> {
        let header = self.header_at(proof.height).ok_or(Error::BlockNotInChain)?;
        let (tx, txid) = prove_txid_under(header.merkle_root(), coinbase, proof)?;
        Ok(self.inclusion(tx, txid, proof.height))
    }

    /// `verify_witness` with a coinbase that the caller has read.
    #[cfg(feature = "pieces")]
    pub fn verify_witness_under(
        &self,
        coinbase: &Coinbase,
        proof: &WitnessProof<'a>,
    ) -> Result<Inclusion<'a>, Error> {
        let header = self.header_at(proof.height).ok_or(Error::BlockNotInChain)?;
        let (tx, txid) = prove_wtxid_under(header.merkle_root(), coinbase, proof)?;
        Ok(self.inclusion(tx, txid, proof.height))
    }

    fn inclusion(&self, tx: crate::Transaction<'a>, txid: [u8; 32], height: u32) -> Inclusion<'a> {
        Inclusion {
            tx,
            txid,
            block_hash: self.hash_at(height).expect("linked block"),
            height,
            confirmations: self.top - height + 1,
        }
    }
}
