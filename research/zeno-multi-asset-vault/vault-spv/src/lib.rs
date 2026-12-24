//! Allocation-free Bitcoin SPV checks for a Zeno vault contract.
//!
//! A Zeno module is `no_std` without `alloc`, and its only imports are the
//! storage reads and `abort`. This crate therefore parses every header,
//! branch and transaction in place and hashes with SHA-256 compiled into the
//! module. `research/phase-a-bitcoin-spv` remains the reference: its rules
//! decide what this crate accepts, and the tests run both on the same
//! evidence.
//!
//! With the feature `lean` it hashes and divides with code of its own, which
//! takes a contract less gas. The feature `pieces` adds to that a coinbase that
//! comes in pieces, and proofs under one that came so. The vault's recorded
//! module is built without either.
//!
//! See `../registrar-spv.md` for the design and the measured gas.

#![no_std]
#![forbid(unsafe_code)]

mod chain;
#[cfg(feature = "pieces")]
mod coinbase;
mod evidence;
mod final_chain;
#[cfg(not(feature = "lean"))]
mod hash;
#[cfg(feature = "lean")]
#[path = "lean_hash.rs"]
mod hash;
mod merkle;
mod transaction;
mod u256;
mod vault;

pub use chain::{
    compact_header, median_time, BestTip, ChainHeader, ChainPoint, CheckpointPin, Depth, Header,
    HeaderChain, Network, ANCESTOR_TIMES, COMPACT_HEADER_SIZE, HEADER_SIZE, MAX_FUTURE_BLOCK_TIME,
};
#[cfg(feature = "pieces")]
pub use coinbase::{Coinbase, Progress, Reading};
pub use evidence::{split_evidence, split_final_evidence, Inclusion, TxProof, WitnessProof};
pub use final_chain::FinalChain;
pub use merkle::MAX_BRANCH_DEPTH;
pub use transaction::{Input, Output, Transaction, Witness};
pub use u256::U256;
pub use vault::{check_csv_refund, check_funding, csv_leaf, FundingTerms, RefundTerms};

/// Why the verifier refused the evidence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Evidence bytes are truncated, trailing or non-canonical.
    Malformed,
    /// A linked header does not commit to the hash of its predecessor. A
    /// chain above the checkpoint takes each hash from the header before.
    Disconnected,
    /// The difficulty rule gives no target within the network's limit.
    UnexpectedDifficulty,
    /// A header's hash is above its target.
    InsufficientProofOfWork,
    /// The chain carries less work than the best tip already accepted.
    StaleChain,
    /// A different tip carries exactly the work of the accepted best tip.
    EqualWorkFork,
    /// The block is not among the presented headers.
    BlockNotInChain,
    /// The block has fewer confirmations than the call requires.
    InsufficientConfirmations,
    /// The block and its descendants carry less work than the call requires.
    InsufficientWork,
    /// The branch does not lead to the header's Merkle root.
    MerkleMismatch,
    /// A 64-byte transaction cannot be told apart from an inner node.
    SixtyFourByteTransaction,
    /// The witness commitment is missing or does not match.
    WitnessCommitment,
    /// The output differs from the admitted amount, program or commitment.
    FundingMismatch,
    /// The transaction does not spend the vault through its CSV leaf.
    NotCsvRefund,
    /// The block is at or below the checkpoint, which is final.
    BelowCheckpoint,
    /// The presented chain still holds the recorded block.
    BlockStillInChain,
    /// The headers do not end at the stored checkpoint they name.
    UnknownCheckpoint,
    /// A header's time is more than two hours after the caller's clock.
    TimeTooNew,
    /// The transaction at position 0 does not spend the null outpoint.
    NotCoinbase,
    /// A header's time is not after the floor that the caller keeps, the
    /// checkpoint's median time past or a bound below it.
    TimeTooOld,
}
