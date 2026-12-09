//! The vault's transaction rules, mirroring the Phase A registrar host
//! checks in `vault_funding.rs` and `csv_refund.rs`.

use crate::transaction::Transaction;
use crate::Error;

const OP_RETURN: u8 = 0x6a;
const OP_CHECKSIGVERIFY: u8 = 0xad;
const OP_CHECKSEQUENCEVERIFY: u8 = 0xb2;
const TAPSCRIPT_LEAF: u8 = 0xc0;

/// The funding output a vault admission names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FundingTerms {
    pub vout: u32,
    /// Exact output value in satoshis.
    pub value: u64,
    /// The Taproot output key of the vault descriptor.
    pub output_key: [u8; 32],
    /// The 32-byte admission commitment that a zero-value OP_RETURN output
    /// of the same transaction must carry, if the contract requires one.
    pub commitment: Option<[u8; 32]>,
}

/// The CSV refund branch of an admitted vault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RefundTerms {
    pub funding_txid: [u8; 32],
    pub funding_vout: u32,
    pub funded_value: u64,
    /// The x-only key of the depositor's CSV leaf.
    pub refund_key: [u8; 32],
    /// The leaf's relative block delay.
    pub csv_delay: u16,
}

/// Checks the funding output's exact amount and Taproot program, and the
/// optional admission commitment.
pub fn check_funding(tx: &Transaction<'_>, terms: &FundingTerms) -> Result<(), Error> {
    let mut program = [0; 34];
    program[..2].copy_from_slice(&[0x51, 0x20]);
    program[2..].copy_from_slice(&terms.output_key);
    let output = usize::try_from(terms.vout)
        .ok()
        .and_then(|vout| tx.output(vout))
        .ok_or(Error::FundingMismatch)?;
    if output.value != terms.value || output.script_pubkey != program {
        return Err(Error::FundingMismatch);
    }
    if let Some(commitment) = terms.commitment {
        let committed = tx.outputs().any(|output| {
            output.value == 0
                && output.script_pubkey.len() == 34
                && output.script_pubkey[..2] == [OP_RETURN, 0x20]
                && output.script_pubkey[2..] == commitment
        });
        if !committed {
            return Err(Error::FundingMismatch);
        }
    }
    Ok(())
}

/// The CSV leaf `<refund_key> OP_CHECKSIGVERIFY <delay> OP_CHECKSEQUENCEVERIFY`.
pub fn csv_leaf(refund_key: &[u8; 32], csv_delay: u16) -> ([u8; 39], usize) {
    let mut script = [0; 39];
    script[0] = 0x20;
    script[1..33].copy_from_slice(refund_key);
    script[33] = OP_CHECKSIGVERIFY;
    // Minimal script number push, as rust-bitcoin's `push_int` writes it.
    let mut length = 34;
    match csv_delay {
        0 => {
            script[length] = 0x00;
            length += 1;
        }
        1..=16 => {
            script[length] = 0x50 + csv_delay as u8;
            length += 1;
        }
        _ => {
            // Little-endian, with a zero byte when the top bit would read
            // as a sign.
            let [low, high] = csv_delay.to_le_bytes();
            let (number, size) = match csv_delay {
                17..=0x7f => ([low, 0, 0], 1),
                0x80..=0xff => ([low, 0, 0], 2),
                0x100..=0x7fff => ([low, high, 0], 2),
                _ => ([low, high, 0], 3),
            };
            script[length] = size as u8;
            script[length + 1..length + 1 + size].copy_from_slice(&number[..size]);
            length += 1 + size;
        }
    }
    script[length] = OP_CHECKSEQUENCEVERIFY;
    (script, length + 1)
}

/// Checks that the transaction spends the admitted outpoint through the
/// depositor's CSV leaf, with the shape the Phase A verifier requires.
///
/// It does not verify the Schnorr signature or the leaf's Taproot
/// commitment. Bitcoin consensus enforces both for a transaction in a valid
/// block, so the SPV assumption covers them.
pub fn check_csv_refund(tx: &Transaction<'_>, terms: &RefundTerms) -> Result<(), Error> {
    let (Some(input), Some(output)) = (tx.input(0), tx.output(0)) else {
        return Err(Error::NotCsvRefund);
    };
    if tx.input_count() != 1
        || tx.output_count() != 1
        || input.prev_txid != &terms.funding_txid
        || input.prev_vout != terms.funding_vout
        || !input.script_sig.is_empty()
        || input.sequence != u32::from(terms.csv_delay)
        || tx.version() < 2
        || output.value == 0
        || output.value >= terms.funded_value
    {
        return Err(Error::NotCsvRefund);
    }
    let witness = tx.witness(0).ok_or(Error::NotCsvRefund)?;
    let mut items = witness.iter();
    let (Some(signature), Some(leaf), Some(control), None) =
        (items.next(), items.next(), items.next(), items.next())
    else {
        return Err(Error::NotCsvRefund);
    };
    let (expected, length) = csv_leaf(&terms.refund_key, terms.csv_delay);
    let path = control.len().wrapping_sub(33);
    if signature.len() != 64
        || leaf != &expected[..length]
        || control.len() < 33
        || path % 32 != 0
        || path / 32 > 128
        || control[0] & 0xfe != TAPSCRIPT_LEAF
    {
        return Err(Error::NotCsvRefund);
    }
    Ok(())
}
