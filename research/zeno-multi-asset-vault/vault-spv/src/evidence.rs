use crate::chain::{Depth, HeaderChain, COMPACT_HEADER_SIZE, HEADER_SIZE};
#[cfg(feature = "pieces")]
use crate::coinbase::Coinbase;
use crate::hash::sha256d_parts;
use crate::merkle::branch_root;
use crate::transaction::Transaction;
use crate::Error;

/// BIP141 witness commitment prefix: OP_RETURN, a 36-byte push and the
/// commitment header.
pub(crate) const WITNESS_COMMITMENT: [u8; 6] = [0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];

/// A transaction and its txid branch in a block of the presented chain,
/// with the block's coinbase and its txid branch, which fix the tree's
/// depth.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxProof<'a> {
    /// Height of the block, which must lie in the presented headers.
    pub height: u32,
    /// Position of the transaction in the block.
    pub index: u32,
    /// The coinbase transaction, with or without its witness.
    pub coinbase: &'a [u8],
    /// The coinbase's txid branch, as deep as the transaction's.
    pub coinbase_branch: &'a [u8],
    /// Sibling hashes from the leaf level upwards.
    pub branch: &'a [u8],
    /// The transaction, with or without its witnesses.
    pub tx: &'a [u8],
}

/// A transaction with its witnesses, proven through the block's BIP141
/// commitment: the coinbase's txid branch, the reserved value and the
/// transaction's wtxid branch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WitnessProof<'a> {
    pub height: u32,
    pub index: u32,
    /// The coinbase transaction, with or without its witness.
    pub coinbase: &'a [u8],
    /// The coinbase's txid branch, as deep as the wtxid branch.
    pub coinbase_branch: &'a [u8],
    /// The coinbase witness reserved value.
    pub reserved_value: &'a [u8; 32],
    /// The transaction's wtxid branch.
    pub branch: &'a [u8],
    /// The transaction with its witnesses.
    pub tx: &'a [u8],
}

/// A transaction that a buried block of the presented chain includes.
#[derive(Clone, Copy, Debug)]
pub struct Inclusion<'a> {
    pub tx: Transaction<'a>,
    pub txid: [u8; 32],
    pub block_hash: [u8; 32],
    pub height: u32,
    pub confirmations: u32,
}

struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, length: usize) -> Result<&'a [u8], Error> {
        if self.0.len() < length {
            return Err(Error::Malformed);
        }
        let (head, tail) = self.0.split_at(length);
        self.0 = tail;
        Ok(head)
    }

    fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_be_bytes(
            self.take(4)?.try_into().expect("4 bytes"),
        ))
    }

    fn sized(&mut self) -> Result<&'a [u8], Error> {
        let length = u16::from_be_bytes(self.take(2)?.try_into().expect("2 bytes"));
        self.take(usize::from(length))
    }

    fn finish(self) -> Result<(), Error> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }
}

impl<'a> TxProof<'a> {
    /// Reads `height u32 | index u32 | depth u8 | coinbase_branch | branch |
    /// coinbase_len u16 | coinbase | tx_len u16 | tx`, integers big-endian
    /// as in Zeno call arguments.
    pub fn decode(bytes: &'a [u8]) -> Result<Self, Error> {
        let mut cursor = Cursor(bytes);
        let height = cursor.u32()?;
        let index = cursor.u32()?;
        let depth = usize::from(cursor.take(1)?[0]);
        let coinbase_branch = cursor.take(32 * depth)?;
        let branch = cursor.take(32 * depth)?;
        let coinbase = cursor.sized()?;
        let tx = cursor.sized()?;
        cursor.finish()?;
        Ok(Self {
            height,
            index,
            coinbase,
            coinbase_branch,
            branch,
            tx,
        })
    }
}

impl<'a> WitnessProof<'a> {
    /// Reads `height u32 | index u32 | depth u8 | coinbase_branch | branch |
    /// reserved_value | coinbase_len u16 | coinbase | tx_len u16 | tx`.
    pub fn decode(bytes: &'a [u8]) -> Result<Self, Error> {
        let mut cursor = Cursor(bytes);
        let height = cursor.u32()?;
        let index = cursor.u32()?;
        let depth = usize::from(cursor.take(1)?[0]);
        let coinbase_branch = cursor.take(32 * depth)?;
        let branch = cursor.take(32 * depth)?;
        let reserved_value = cursor.take(32)?.try_into().expect("32 bytes");
        let coinbase = cursor.sized()?;
        let tx = cursor.sized()?;
        cursor.finish()?;
        Ok(Self {
            height,
            index,
            coinbase,
            coinbase_branch,
            reserved_value,
            branch,
            tx,
        })
    }
}

/// Takes `header_count u16 | header_count * size bytes` and returns the
/// headers and the rest.
fn split_headers(bytes: &[u8], size: usize) -> Result<(&[u8], &[u8]), Error> {
    let mut cursor = Cursor(bytes);
    let count = u16::from_be_bytes(cursor.take(2)?.try_into().expect("2 bytes"));
    let headers = cursor.take(usize::from(count) * size)?;
    Ok((headers, cursor.0))
}

/// Splits one call argument into compact headers above the checkpoint and
/// a proof: `header_count u16 | header_count * 44 bytes | proof`.
pub fn split_evidence(bytes: &[u8]) -> Result<(&[u8], &[u8]), Error> {
    split_headers(bytes, COMPACT_HEADER_SIZE)
}

/// Splits a final proof's argument into the stored checkpoint's height, the
/// full headers that link up to it and a proof:
/// `checkpoint_height u32 | header_count u16 | header_count * 80 bytes | proof`.
/// A link's lowest header carries the hash below it, which no stored
/// checkpoint fixes, so final links keep whole headers.
pub fn split_final_evidence(bytes: &[u8]) -> Result<(u32, &[u8], &[u8]), Error> {
    let mut cursor = Cursor(bytes);
    let height = cursor.u32()?;
    let (headers, proof) = split_headers(cursor.0, HEADER_SIZE)?;
    Ok((height, headers, proof))
}

/// Parses a proven transaction and refuses the 64-byte encodings that can
/// pose as an inner Merkle node (CVE-2017-12842).
fn parse_leaf(bytes: &[u8]) -> Result<Transaction<'_>, Error> {
    let tx = Transaction::parse(bytes)?;
    if tx.base_size() == 64 || tx.len() == 64 {
        return Err(Error::SixtyFourByteTransaction);
    }
    Ok(tx)
}

impl<'a> HeaderChain<'a> {
    /// Proves a transaction's txid against a buried block's Merkle root.
    pub fn verify_transaction(
        &self,
        depth: &Depth,
        proof: &TxProof<'a>,
    ) -> Result<Inclusion<'a>, Error> {
        let header = self.buried(proof.height, depth)?;
        let (tx, txid) = prove_txid(header.merkle_root(), proof)?;
        Ok(self.inclusion(tx, txid, proof.height))
    }

    /// Proves a transaction with its witnesses through the BIP141 commitment
    /// of a buried block.
    pub fn verify_witness(
        &self,
        depth: &Depth,
        proof: &WitnessProof<'a>,
    ) -> Result<Inclusion<'a>, Error> {
        let header = self.buried(proof.height, depth)?;
        let (tx, txid) = prove_wtxid(header.merkle_root(), proof)?;
        Ok(self.inclusion(tx, txid, proof.height))
    }

    fn inclusion(&self, tx: Transaction<'a>, txid: [u8; 32], height: u32) -> Inclusion<'a> {
        Inclusion {
            tx,
            txid,
            block_hash: self.hash_at(height).expect("buried block"),
            height,
            confirmations: self.tip().height - height + 1,
        }
    }
}

/// Proves the block's coinbase at position 0 through a branch of
/// `branch_len` bytes, as long as the other branch that the proof carries.
///
/// A branch alone does not show how deep the tree is. Below a real 64-byte
/// transaction, a branch one level deeper reaches a leaf that no block
/// holds (CVE-2017-12842). A coinbase's first 32 bytes are fixed, its
/// version followed by one input and 27 zero bytes of the null outpoint, so
/// no transaction can sit below it, and the 64-byte check keeps an inner
/// node from posing as one. Its branch therefore has the tree's depth, and
/// so must the other.
fn prove_coinbase<'a>(
    merkle_root: &[u8; 32],
    coinbase: &'a [u8],
    coinbase_branch: &[u8],
    branch_len: usize,
) -> Result<Transaction<'a>, Error> {
    if coinbase_branch.len() != branch_len {
        return Err(Error::MerkleMismatch);
    }
    let coinbase = parse_leaf(coinbase)?;
    let input = coinbase.input(0).ok_or(Error::Malformed)?;
    if coinbase.input_count() != 1 || input.prev_txid != &[0; 32] || input.prev_vout != u32::MAX {
        return Err(Error::NotCoinbase);
    }
    if branch_root(coinbase.txid(), 0, coinbase_branch)? != *merkle_root {
        return Err(Error::MerkleMismatch);
    }
    Ok(coinbase)
}

/// Proves a transaction's txid against a block header's Merkle root.
pub(crate) fn prove_txid<'a>(
    merkle_root: &[u8; 32],
    proof: &TxProof<'a>,
) -> Result<(Transaction<'a>, [u8; 32]), Error> {
    let tx = parse_leaf(proof.tx)?;
    // Position 0 is the coinbase, which no call proves.
    if proof.index == 0 {
        return Err(Error::MerkleMismatch);
    }
    prove_coinbase(
        merkle_root,
        proof.coinbase,
        proof.coinbase_branch,
        proof.branch.len(),
    )?;
    let txid = tx.txid();
    if branch_root(txid, proof.index, proof.branch)? != *merkle_root {
        return Err(Error::MerkleMismatch);
    }
    Ok((tx, txid))
}

/// Proves a transaction with its witnesses through the BIP141 commitment
/// of a block, and returns it with its txid.
pub(crate) fn prove_wtxid<'a>(
    merkle_root: &[u8; 32],
    proof: &WitnessProof<'a>,
) -> Result<(Transaction<'a>, [u8; 32]), Error> {
    // Equal depths bind both branches to one tree, and position 0 is
    // the coinbase, whose wtxid is defined as zero.
    if proof.index == 0 {
        return Err(Error::MerkleMismatch);
    }
    let coinbase = prove_coinbase(
        merkle_root,
        proof.coinbase,
        proof.coinbase_branch,
        proof.branch.len(),
    )?;
    // BIP141: the commitment is the last output that carries the prefix.
    let commitment = coinbase
        .outputs()
        .filter(|output| {
            output.script_pubkey.len() >= 38 && output.script_pubkey[..6] == WITNESS_COMMITMENT
        })
        .last()
        .ok_or(Error::WitnessCommitment)?;
    let tx = parse_leaf(proof.tx)?;
    if !tx.has_witness() {
        return Err(Error::WitnessCommitment);
    }
    let root = branch_root(tx.wtxid(), proof.index, proof.branch)?;
    if sha256d_parts(&[&root, proof.reserved_value]) != commitment.script_pubkey[6..38] {
        return Err(Error::WitnessCommitment);
    }
    Ok((tx, tx.txid()))
}

/// `prove_txid` with a coinbase that the caller has read, whose own field in the
/// proof does not count. This and the next function repeat the last checks of the
/// two above, since sharing them changes the recorded vault's module.
#[cfg(feature = "pieces")]
pub(crate) fn prove_txid_under<'a>(
    merkle_root: &[u8; 32],
    coinbase: &Coinbase,
    proof: &TxProof<'a>,
) -> Result<(Transaction<'a>, [u8; 32]), Error> {
    let (tx, index, branch) = (parse_leaf(proof.tx)?, proof.index, proof.branch);
    same_tree(merkle_root, coinbase, proof.coinbase_branch, index, branch)?;
    let txid = tx.txid();
    if branch_root(txid, index, branch)? != *merkle_root {
        return Err(Error::MerkleMismatch);
    }
    Ok((tx, txid))
}

/// Requires a branch at another position than the coinbase's, as deep as that one,
/// whose depth is the tree's.
#[cfg(feature = "pieces")]
fn same_tree(
    merkle_root: &[u8; 32],
    coinbase: &Coinbase,
    coinbase_branch: &[u8],
    index: u32,
    branch: &[u8],
) -> Result<(), Error> {
    if index == 0
        || coinbase_branch.len() != branch.len()
        || branch_root(coinbase.txid, 0, coinbase_branch)? != *merkle_root
    {
        return Err(Error::MerkleMismatch);
    }
    Ok(())
}

/// `prove_wtxid` with a coinbase that the caller has read.
#[cfg(feature = "pieces")]
pub(crate) fn prove_wtxid_under<'a>(
    merkle_root: &[u8; 32],
    coinbase: &Coinbase,
    proof: &WitnessProof<'a>,
) -> Result<(Transaction<'a>, [u8; 32]), Error> {
    let (tx, index, branch) = (parse_leaf(proof.tx)?, proof.index, proof.branch);
    same_tree(merkle_root, coinbase, proof.coinbase_branch, index, branch)?;
    if !tx.has_witness() {
        return Err(Error::WitnessCommitment);
    }
    let root = branch_root(tx.wtxid(), index, branch)?;
    if sha256d_parts(&[&root, proof.reserved_value]) != coinbase.commitment {
        return Err(Error::WitnessCommitment);
    }
    Ok((tx, tx.txid()))
}
