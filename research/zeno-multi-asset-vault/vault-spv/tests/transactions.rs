//! Reads random transactions, whole and with changed bytes, as `rust-bitcoin`
//! does. `TRANSACTIONS` says how many, and always the same ones come first.

mod common;

use bitcoin::consensus::encode::{deserialize, serialize};
use bitcoin::hashes::Hash;
use bitcoin::{
    Amount, OutPoint, ScriptBuf, Sequence, Transaction as Reference, TxIn, TxOut, Txid, Witness,
};
use common::*;
use vault_spv::{
    check_csv_refund, Error, FinalChain, RefundTerms, Transaction, TxProof, WitnessProof,
};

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

/// A proof that this block, the only one linked, holds a transaction, with its
/// witness or without. Returns its txid and its bytes. With the coinbase read
/// apart the proof's own one does not count, and the answer has to be the same as
/// with the right one in the proof.
fn proven(block: &bitcoin::Block, witness: bool, proof: &[u8]) -> Result<([u8; 32], usize), Error> {
    let header = serialize(&block.header);
    let chain = FinalChain::verify(&header, 1, &block.block_hash().to_byte_array())?;
    let answer = if witness {
        chain.verify_witness(&WitnessProof::decode(proof)?)
    } else {
        chain.verify_transaction(&TxProof::decode(proof)?)
    };
    let answer = answer.map(|found| (found.txid, found.tx.len()));
    #[cfg(feature = "pieces")]
    {
        let read = serialize(&strip(&block.txdata[0]));
        let Ok(vault_spv::Progress::Whole(coinbase)) = vault_spv::Reading::start(&read) else {
            panic!("a short coinbase is whole");
        };
        let (apart, whole) = if witness {
            let shown = WitnessProof::decode(proof)?;
            let right = WitnessProof {
                coinbase: &read,
                ..shown
            };
            (
                chain.verify_witness_under(&coinbase, &shown),
                chain.verify_witness(&right),
            )
        } else {
            let shown = TxProof::decode(proof)?;
            let right = TxProof {
                coinbase: &read,
                ..shown
            };
            (
                chain.verify_transaction_under(&coinbase, &shown),
                chain.verify_transaction(&right),
            )
        };
        let [apart, whole] =
            [apart, whole].map(|found| found.ok().map(|found| (found.txid, found.tx.len())));
        assert_eq!(apart, whole, "{}", hex(proof));
        assert!(answer.is_err() || answer.ok() == apart, "{}", hex(proof));
    }
    answer
}

#[test]
fn every_transaction_of_a_block_is_proven_and_no_other() {
    let (mut random, mut repeated) = (Random(5), 0);
    for size in 2..=40 {
        let mut txs = fillers(1_000 * size, size - 1);
        // Some have no witness, and at least one has.
        for tx in txs.iter_mut().skip(1).step_by(3) {
            *tx = strip(tx);
        }
        let mut chain = Chain::new();
        chain.mine(txs.clone(), 0);
        let block = chain.tip();
        for (at, tx) in txs.iter().enumerate() {
            let (id, index) = (tx.compute_txid(), at as u32 + 1);
            let txid = id.to_byte_array();
            let segwit = !tx.input[0].witness.is_empty();
            let plain = tx_proof(&chain, id);
            let whole = encode_witness_proof(&chain, id);
            assert_eq!(proven(block, false, &plain), Ok((txid, tx.base_size())));
            let expected = match segwit {
                true => Ok((txid, tx.total_size())),
                false => Err(Error::WitnessCommitment),
            };
            assert_eq!(proven(block, true, &whole), expected);
            // Any other byte refuses the proof. So does any other place, but for
            // one behind the last transaction, where an odd tree repeats it.
            for (witness, proof) in [(false, &plain), (true, &whole)] {
                // It ends with the transaction.
                for length in [proof.len() - 1, proof.len() + 1] {
                    let mut changed = proof.clone();
                    changed.resize(length, 0);
                    let refused = proven(block, witness, &changed);
                    assert_eq!(refused, Err(Error::Malformed));
                }
                let step = if size < 8 { 1 } else { proof.len() / 8 };
                for position in (random.below(step)..proof.len()).step_by(step) {
                    let mut changed = proof.clone();
                    changed[position] ^= 1 + random.below(255) as u8;
                    if !(4..8).contains(&position) {
                        assert!(proven(block, witness, &changed).is_err(), "byte {position}");
                    }
                }
                let places = if size < 20 { 1 << proof[8] } else { 0 };
                for place in (0..places).filter(|place| *place != index) {
                    let mut changed = proof.clone();
                    changed[4..8].copy_from_slice(&place.to_be_bytes());
                    if let Ok((found, _)) = proven(block, witness, &changed) {
                        assert!(place >= size && found == txid, "{place} for {index}");
                        repeated += 1;
                    }
                }
            }
        }
    }
    assert!(repeated > 20, "{repeated} places repeat a transaction");
}

/// Such a transaction reads as two hashes, and so as a node of the tree. In the tree
/// of the txids it is the one without its witness that counts, and in the other
/// tree the one with it.
#[test]
fn a_transaction_of_sixty_four_bytes_is_refused_in_either_form() {
    // With one empty item for a witness it is four bytes longer than without.
    for (script, base, plain, whole) in [
        (0, 60, true, false),
        (3, 63, true, true),
        (4, 64, false, false),
        (5, 65, true, true),
    ] {
        let mut tx = filler(5);
        tx.input[0].witness = Witness::from_slice(&[[0u8; 0]]);
        tx.output = vec![TxOut {
            value: Amount::from_sat(1_000),
            script_pubkey: ScriptBuf::from_bytes(vec![0x51; script]),
        }];
        assert_eq!((tx.base_size(), tx.total_size()), (base, base + 4));
        let id = tx.compute_txid();
        let mut chain = Chain::new();
        chain.mine(vec![filler(6), tx], 0);
        let answer = |taken: bool, size: usize| match taken {
            true => Ok((id.to_byte_array(), size)),
            false => Err(Error::SixtyFourByteTransaction),
        };
        let proof = tx_proof(&chain, id);
        assert_eq!(proven(chain.tip(), false, &proof), answer(plain, base));
        let proof = encode_witness_proof(&chain, id);
        assert_eq!(proven(chain.tip(), true, &proof), answer(whole, base + 4));
    }
}

/// A chain with one block that holds these transactions, whatever they are.
fn holding(txdata: Vec<Reference>) -> Chain {
    let mut chain = Chain::new();
    let mut block = chain.tip().clone();
    block.txdata = txdata;
    let root = block.compute_merkle_root().unwrap().to_byte_array();
    chain.mine_with_root(block.txdata, root);
    chain
}

#[test]
fn a_proof_needs_the_coinbase_as_the_block_has_it() {
    let txs = fillers(1, 3);
    let id = txs[1].compute_txid();
    let mut chain = Chain::new();
    let commitment = |byte: u8| TxOut {
        value: Amount::ZERO,
        script_pubkey: ScriptBuf::from_bytes(
            [&[0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed][..], &[byte; 32]].concat(),
        ),
    };
    // The last commitment among its outputs counts, and no other.
    chain.mine_with_payouts(txs.clone(), 0, &[commitment(7)]);
    let proof = encode_witness_proof(&chain, id);
    let expected = Ok((id.to_byte_array(), txs[1].total_size()));
    assert_eq!(proven(chain.tip(), true, &proof), expected);
    let mut txdata = chain.tip().txdata.clone();
    txdata[0].output.push(commitment(8));
    let later = holding(txdata.clone());
    let proof = encode_witness_proof(&later, id);
    let expected = Err(Error::WitnessCommitment);
    assert_eq!(proven(later.tip(), true, &proof), expected);
    let proof = tx_proof(&later, id);
    assert!(proven(later.tip(), false, &proof).is_ok());
    // Half of a null outpoint makes no coinbase, nor does one beside another input.
    let changes: [fn(&mut Reference); 3] = [
        |coinbase| coinbase.input[0].previous_output.vout = 0,
        |coinbase| coinbase.input[0].previous_output.txid = Txid::from_byte_array([7; 32]),
        |coinbase| coinbase.input.push(coinbase.input[0].clone()),
    ];
    for change in changes {
        let mut txdata = txdata.clone();
        change(&mut txdata[0]);
        let spending = holding(txdata);
        let proof = tx_proof(&spending, id);
        let header = serialize(&spending.tip().header);
        let hash = spending.tip().block_hash().to_byte_array();
        let linked = FinalChain::verify(&header, 1, &hash).unwrap();
        let refused = linked.verify_transaction(&TxProof::decode(&proof).unwrap());
        assert_eq!(refused.unwrap_err(), Error::NotCoinbase);
    }
}

#[test]
fn a_branch_deeper_than_the_coinbases_is_refused() {
    // The second leaf's 64 bytes read as a node above a transaction that the
    // block does not hold. Only the coinbase's branch shows the tree's depth.
    let hidden = strip(&filler(1));
    let beside = [9; 32];
    let node = |left: &[u8; 32], right: &[u8; 32]| {
        bitcoin::hashes::sha256d::Hash::hash(&[*left, *right].concat()).to_byte_array()
    };
    let first = strip(&coinbase(1, None, &[]));
    let first_id = first.compute_txid().to_byte_array();
    let leaf = node(&hidden.compute_txid().to_byte_array(), &beside);
    let mut chain = Chain::new();
    chain.mine_with_root(vec![first.clone()], node(&first_id, &leaf));
    let header = serialize(&chain.tip().header);
    let hash = chain.tip().block_hash().to_byte_array();
    let linked = FinalChain::verify(&header, 1, &hash).unwrap();
    let proof = TxProof {
        height: 1,
        index: 2,
        coinbase: &serialize(&first),
        coinbase_branch: &leaf,
        branch: &[beside, first_id].concat(),
        tx: &serialize(&hidden),
    };
    let refused = linked.verify_transaction(&proof);
    assert_eq!(refused.unwrap_err(), Error::MerkleMismatch);
    #[cfg(feature = "pieces")]
    {
        let read = serialize(&first);
        let Ok(vault_spv::Progress::Whole(coinbase)) = vault_spv::Reading::start(&read) else {
            panic!("a short coinbase is whole");
        };
        let refused = linked.verify_transaction_under(&coinbase, &proof);
        assert_eq!(refused.unwrap_err(), Error::MerkleMismatch);
    }
}
