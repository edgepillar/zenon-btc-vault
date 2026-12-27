//! The refund's delay in the output's script. Up to 16 blocks it is an opcode,
//! as on the devnet, and beyond a number, as on mainnet.

mod common;

use bitcoin::consensus::encode::deserialize;
use bitcoin::hashes::Hash;
use bitcoin::opcodes::all::{OP_CHECKSIGVERIFY, OP_CSV};
use bitcoin::script::Builder;
use bitcoin::{Transaction as Reference, XOnlyPublicKey};
use common::unhex;
use vault_spv::{check_csv_refund, csv_leaf, Error, RefundTerms, Transaction};

/// Mainnet's delay in `../../contract-light-client/src/mainnet.rs`, a week.
const WEEK: u16 = 1_008;

/// A refund that Bitcoin Core 32.1 has signed and mined with this delay, its
/// funding and the key. `tests/regtest_light_wallet.py --record` writes one.
const RECORDED: &str = include_str!("csv-refund.txt");

fn recorded(name: &str) -> Vec<u8> {
    let line = RECORDED
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(' '));
    unhex(line.expect(name))
}

#[test]
fn every_delay_is_written_as_rust_bitcoin_does() {
    let key: [u8; 32] = recorded("refund_key").try_into().unwrap();
    let public = XOnlyPublicKey::from_slice(&key).unwrap();
    for delay in 0..=u16::MAX {
        let expected = Builder::new()
            .push_x_only_key(&public)
            .push_opcode(OP_CHECKSIGVERIFY)
            .push_int(i64::from(delay))
            .push_opcode(OP_CSV)
            .into_script();
        let (script, length) = csv_leaf(&key, delay);
        assert_eq!(&script[..length], expected.as_bytes(), "{delay} blocks");
    }
}

#[test]
fn a_refund_from_bitcoin_core_after_a_week_counts() {
    let (refund, funding) = (recorded("refund"), recorded("funding"));
    let paid: Reference = deserialize(&funding).unwrap();
    let terms = RefundTerms {
        funding_txid: paid.compute_txid().to_byte_array(),
        funding_vout: 0,
        funded_value: paid.output[0].value.to_sat(),
        refund_key: recorded("refund_key").try_into().unwrap(),
        csv_delay: WEEK,
    };
    let refund = Transaction::parse(&refund).unwrap();
    assert_eq!(check_csv_refund(&refund, &terms), Ok(()));
    for csv_delay in [6, WEEK - 1, WEEK + 1, WEEK.swap_bytes()] {
        let other = RefundTerms { csv_delay, ..terms };
        assert_eq!(check_csv_refund(&refund, &other), Err(Error::NotCsvRefund));
    }
}
