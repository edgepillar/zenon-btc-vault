//! Reads random transactions, whole and with changed bytes, as `rust-bitcoin`
//! does. `TRANSACTIONS` says how many, and always the same ones come first.

mod common;

use bitcoin::consensus::encode::{deserialize, serialize};
use bitcoin::hashes::Hash;
use bitcoin::{
    Amount, OutPoint, ScriptBuf, Sequence, Transaction as Reference, TxIn, TxOut, Txid, Witness,
};
use common::*;
use vault_spv::{check_csv_refund, RefundTerms, Transaction};

/// SplitMix64, so every run reads the same transactions.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, limit: usize) -> usize {
        (self.next() % limit as u64) as usize
    }

    fn bytes(&mut self, length: usize) -> Vec<u8> {
        (0..length).map(|_| self.next() as u8).collect()
    }

    /// A length on either side of where its encoding grows, or a short one.
    fn length(&mut self) -> usize {
        match self.below(40) {
            0 => 0xfb + self.below(4),
            1 => 0x1_0000 - 2 + self.below(4),
            2..=9 => 0,
            _ => self.below(80),
        }
    }

    fn transaction(&mut self) -> Reference {
        let segwit = self.below(4) != 0;
        let count = match self.below(60) {
            0 => 0xfb + self.below(4),
            _ => 1 + self.below(4),
        };
        let input = (0..count).map(|_| {
            let mut input = TxIn {
                previous_output: OutPoint {
                    txid: Txid::from_slice(&self.bytes(32)).unwrap(),
                    vout: self.next() as u32,
                },
                ..TxIn::default()
            };
            let length = self.length();
            input.script_sig = ScriptBuf::from_bytes(self.bytes(length));
            input.sequence = Sequence(self.next() as u32);
            if segwit {
                for _ in 0..self.below(4) {
                    let length = self.length();
                    input.witness.push(self.bytes(length));
                }
            }
            input
        });
        let input = input.collect();
        let outputs = (0..1 + self.below(4)).map(|_| {
            let length = self.length();
            TxOut {
                value: Amount::from_sat(self.next()),
                script_pubkey: ScriptBuf::from_bytes(self.bytes(length)),
            }
        });
        let output = outputs.collect();
        Reference {
            version: bitcoin::transaction::Version(self.next() as i32),
            lock_time: bitcoin::absolute::LockTime::from_consensus(self.next() as u32),
            input,
            output,
        }
    }

    /// The same bytes but for one change: another byte or bit, a missing or an
    /// additional piece, or an end that comes too early.
    fn change(&mut self, bytes: &mut Vec<u8>) {
        // Counts and lengths are mostly at the start and at the end.
        let near = 60.min(bytes.len());
        let at = match self.below(3) {
            0 => self.below(near),
            1 => bytes.len() - 1 - self.below(near),
            _ => self.below(bytes.len()),
        };
        match self.below(7) {
            0 => bytes[at] = self.next() as u8,
            1 => bytes[at] ^= 1 << self.below(8),
            2 => bytes[at] = [0, 1, 0xfc, 0xfd, 0xfe, 0xff][self.below(6)],
            3 => drop(bytes.remove(at)),
            4 => bytes.insert(at, self.next() as u8),
            5 => bytes.truncate(at),
            _ => {
                let length = 1 + self.below(4);
                let piece = self.bytes(length);
                bytes.splice(at..at, piece);
            }
        }
    }
}

fn count() -> usize {
    std::env::var("TRANSACTIONS").map_or(1_000, |count| count.parse().unwrap())
}

/// Writes a transaction, with `segwit` in the form that has witnesses. The size
/// at the place `wide` among all counts and lengths takes a longer form than it
/// needs. Returns the bytes and the number of sizes.
fn written(tx: &Reference, segwit: bool, wide: Option<(usize, u8)>) -> (Vec<u8>, usize) {
    let mut bytes = tx.version.0.to_le_bytes().to_vec();
    let mut sizes = 0;
    let mut size = |bytes: &mut Vec<u8>, value: usize| {
        let value = value as u64;
        let least = match value {
            0..=0xfc => 0,
            0xfd..=0xffff => 0xfd,
            _ => 0xfe,
        };
        let form = match wide {
            Some((at, form)) if at == sizes => form.max(least),
            _ => least,
        };
        sizes += 1;
        match form {
            0 => bytes.push(value as u8),
            0xfd => bytes.extend([&[0xfd], &(value as u16).to_le_bytes()[..]].concat()),
            0xfe => bytes.extend([&[0xfe], &(value as u32).to_le_bytes()[..]].concat()),
            _ => bytes.extend([&[0xff], &value.to_le_bytes()[..]].concat()),
        }
    };
    if segwit {
        bytes.extend([0, 1]);
    }
    size(&mut bytes, tx.input.len());
    for input in &tx.input {
        bytes.extend(input.previous_output.txid.to_byte_array());
        bytes.extend(input.previous_output.vout.to_le_bytes());
        size(&mut bytes, input.script_sig.len());
        bytes.extend(input.script_sig.as_bytes());
        bytes.extend(input.sequence.0.to_le_bytes());
    }
    size(&mut bytes, tx.output.len());
    for output in &tx.output {
        bytes.extend(output.value.to_sat().to_le_bytes());
        size(&mut bytes, output.script_pubkey.len());
        bytes.extend(output.script_pubkey.as_bytes());
    }
    for input in tx.input.iter().filter(|_| segwit) {
        size(&mut bytes, input.witness.len());
        for item in input.witness.iter() {
            size(&mut bytes, item.len());
            bytes.extend(item);
        }
    }
    bytes.extend(tx.lock_time.to_consensus_u32().to_le_bytes());
    (bytes, sizes)
}

/// What `rust-bitcoin` reads. It also takes a transaction without inputs or
/// outputs, which no block holds.
fn reference(bytes: &[u8]) -> Option<Reference> {
    let whole = |tx: &Reference| !tx.input.is_empty() && !tx.output.is_empty();
    deserialize(bytes).ok().filter(whole)
}

fn assert_same(parsed: &Transaction<'_>, tx: &Reference) {
    assert_eq!(parsed.txid(), tx.compute_txid().to_byte_array());
    assert_eq!(parsed.wtxid(), tx.compute_wtxid().to_byte_array());
    assert_eq!(parsed.version(), tx.version.0);
    assert_eq!(parsed.lock_time(), tx.lock_time.to_consensus_u32());
    assert_eq!(parsed.len(), tx.total_size());
    assert_eq!(parsed.base_size(), tx.base_size());
    assert_eq!(parsed.input_count(), tx.input.len());
    assert_eq!(parsed.output_count(), tx.output.len());
    // Reading an input or an output starts at the first one, so of many only
    // some are read.
    let step = 1 + tx.input.len() / 8;
    for (at, input) in tx.input.iter().enumerate().step_by(step) {
        let read = parsed.input(at).unwrap();
        assert_eq!(*read.prev_txid, input.previous_output.txid.to_byte_array());
        assert_eq!(read.prev_vout, input.previous_output.vout);
        assert_eq!(read.script_sig, input.script_sig.as_bytes());
        assert_eq!(read.sequence, input.sequence.0);
        let witness = parsed.witness(at).unwrap();
        assert_eq!(witness.len(), input.witness.len());
        assert!(witness.iter().eq(input.witness.iter()));
    }
    assert!(parsed.input(tx.input.len()).is_none());
    assert!(parsed.witness(tx.input.len()).is_none());
    let outputs = tx.output.iter();
    let outputs = outputs.map(|output| (output.value.to_sat(), output.script_pubkey.as_bytes()));
    let read = parsed.outputs();
    assert!(read
        .map(|read| (read.value, read.script_pubkey))
        .eq(outputs));
    assert!(parsed.output(tx.output.len()).is_none());
}

#[test]
fn random_transactions_read_the_same() {
    let mut random = Random(1);
    let mut segwit = 0;
    for _ in 0..count() {
        let tx = random.transaction();
        let bytes = serialize(&tx);
        let parsed = Transaction::parse(&bytes).unwrap();
        assert_same(&parsed, &tx);
        segwit += usize::from(parsed.has_witness());
    }
    let some = count() / 2..count();
    assert!(some.contains(&segwit), "{segwit} with a witness");
}

/// Whether a reader takes these bytes, as `rust-bitcoin` does or does not.
fn taken(bytes: &[u8]) -> bool {
    match (Transaction::parse(bytes), reference(bytes)) {
        (Ok(parsed), Some(tx)) => {
            assert_same(&parsed, &tx);
            true
        }
        (Err(_), None) => false,
        (parsed, tx) => panic!("{parsed:?}, not {tx:?}, for {}", hex(bytes)),
    }
}

#[test]
fn changed_transactions_are_taken_or_refused_the_same() {
    let mut random = Random(2);
    let (mut good, mut bad) = (0, 0);
    for _ in 0..count() {
        let whole = serialize(&random.transaction());
        // Long scripts make a case slow and add nothing after a few.
        let cases = if whole.len() > 2_000 { 2 } else { 40 };
        for _ in 0..cases {
            let mut bytes = whole.clone();
            for _ in 0..1 + random.below(2) {
                if !bytes.is_empty() {
                    random.change(&mut bytes);
                }
            }
            match taken(&bytes) {
                true => good += 1,
                false => bad += 1,
            }
        }
    }
    let least = 5 * count();
    assert!(good > least && bad > least, "{good} taken, {bad} refused");
}

#[test]
fn only_the_shortest_form_of_a_whole_transaction_counts() {
    let mut random = Random(4);
    for _ in 0..count() {
        let mut tx = random.transaction();
        let segwit = tx.input.iter().any(|input| !input.witness.is_empty());
        let (bytes, sizes) = written(&tx, segwit, None);
        assert_eq!(bytes, serialize(&tx));
        for form in [0xfd, 0xfe, 0xff] {
            // A long script needs its own form, so that this one changes nothing.
            let (wide, _) = written(&tx, segwit, Some((random.below(sizes), form)));
            assert_eq!(taken(&wide), wide == bytes);
        }
        // Without a witness the other form is the wrong one.
        if !segwit {
            assert!(!taken(&written(&tx, true, None).0));
        }
        let output = std::mem::take(&mut tx.output);
        for segwit in [false, true] {
            assert!(!taken(&written(&tx, segwit, None).0), "no output");
        }
        (tx.input, tx.output) = (Vec::new(), output);
        assert!(!taken(&written(&tx, true, None).0), "no input");
    }
}

/// The vault's rule for a refund, on what `rust-bitcoin` reads.
fn is_refund(tx: &Reference, terms: &RefundTerms, leaf: &[u8]) -> bool {
    let ([input], [output]) = (&tx.input[..], &tx.output[..]) else {
        return false;
    };
    let witness: Vec<&[u8]> = input.witness.iter().collect();
    let [signature, script, control] = witness[..] else {
        return false;
    };
    let value = output.value.to_sat();
    tx.version.0 >= 2
        && input.previous_output.txid.to_byte_array() == terms.funding_txid
        && input.previous_output.vout == terms.funding_vout
        && input.script_sig.is_empty()
        && input.sequence.0 == u32::from(terms.csv_delay)
        && (1..terms.funded_value).contains(&value)
        && (signature.len(), script) == (64, leaf)
        && (33..=33 + 128 * 32).contains(&control.len())
        && control.len() % 32 == 1
        && control[0] | 1 == 0xc1
}

impl Random {
    /// Changes one part of a refund, to one that the vault takes or not.
    fn change_part(&mut self, refund: &mut Reference, funded: u64) {
        let add = self.below(3);
        let mut items = refund.input[0].witness.to_vec();
        match self.below(12) {
            0 => refund.version.0 = [i32::MIN, -1, 0, 1, 2, 3, i32::MAX][self.below(7)],
            1 => refund.input.push(refund.input[0].clone()),
            2 => refund.output.push(refund.output[0].clone()),
            3 => refund.input[0].previous_output.vout = self.below(3) as u32,
            4 => refund.input[0].script_sig = ScriptBuf::from_bytes(self.bytes(add)),
            5 => refund.input[0].sequence.0 = u32::from(CSV_DELAY) - 1 + add as u32,
            6 => {
                let value = [0, 1, funded - 1, funded, funded + 1, u64::MAX][self.below(6)];
                refund.output[0].value = Amount::from_sat(value);
            }
            7 if !items.is_empty() => drop(items.pop()),
            8 => items.push(self.bytes(add)),
            9 if !items.is_empty() => items[0] = self.bytes(63 + add),
            10 if items.len() > 1 => {
                let at = self.below(items[1].len());
                items[1][at] ^= 1 << self.below(8);
            }
            11 if items.len() > 2 => {
                let length =
                    [1, 32, 33, 34, 64, 65, 97, 4_128, 4_129, 4_160, 4_161][self.below(11)];
                items[2].resize(length, 7);
                items[2][0] = [0xbf, 0xc0, 0xc1, 0xc2][self.below(4)];
            }
            _ => {}
        }
        refund.input[0].witness = Witness::from_slice(&items);
    }
}

#[test]
fn a_changed_refund_is_one_only_by_the_rule() {
    let vault = Vault::new();
    let funding = vault.funding([5; 32]);
    let refund = vault.refund(&funding);
    let leaf = refund.input[0].witness.iter().nth(1).unwrap().to_vec();
    let terms = RefundTerms {
        funding_txid: funding.compute_txid().to_byte_array(),
        funding_vout: 0,
        funded_value: VAULT_SATS,
        refund_key: vault.refund_key(),
        csv_delay: CSV_DELAY,
    };
    let whole = serialize(&refund);
    let check = |bytes: &[u8]| {
        let taken = Transaction::parse(bytes).is_ok_and(|tx| check_csv_refund(&tx, &terms).is_ok());
        let expected = reference(bytes).is_some_and(|tx| is_refund(&tx, &terms, &leaf));
        assert_eq!(taken, expected, "{}", hex(bytes));
        taken
    };
    assert!(check(&whole));
    // Every other value of every byte. Of the changes that leave a refund, most
    // are in the signature, the recipient and the control block, which Bitcoin
    // itself has checked.
    let mut bytes = whole.clone();
    let mut taken = 0;
    for at in 0..whole.len() {
        for change in 1..=0xff {
            bytes[at] = whole[at] ^ change;
            taken += usize::from(check(&bytes));
        }
        bytes[at] = whole[at];
    }
    assert!(taken > 30_000, "{taken} changes leave a refund");
    let mut random = Random(3);
    for _ in 0..20 * count() {
        let mut bytes = whole.clone();
        for _ in 0..1 + random.below(3) {
            if !bytes.is_empty() {
                random.change(&mut bytes);
            }
        }
        check(&bytes);
    }
    let mut taken = 0;
    for _ in 0..20 * count() {
        let mut changed = refund.clone();
        for _ in 0..1 + random.below(3) {
            random.change_part(&mut changed, terms.funded_value);
        }
        taken += usize::from(check(&serialize(&changed)));
    }
    assert!(taken > count(), "{taken} changed refunds are refunds");
}
