//! Reads a coinbase in pieces, against `rust-bitcoin` and the whole proof.
#![cfg(feature = "pieces")]

mod common;

use bitcoin::consensus::encode::serialize;
use bitcoin::hashes::Hash;
use bitcoin::{ScriptBuf, Transaction, TxOut, Witness};
use common::*;
use vault_spv::{Coinbase, Error, FinalChain, Progress, Reading, WitnessProof};

const PREFIX: [u8; 6] = [0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];

/// Reads a coinbase in pieces of `size` bytes, through the record that a contract
/// keeps between them. Returns it with the number of pieces.
fn read(bytes: &[u8], size: usize) -> Result<(Coinbase, usize), Error> {
    let piece = |at: usize| &bytes[at..bytes.len().min(at + size)];
    let mut progress = Reading::start(piece(0))?;
    for pieces in 1.. {
        let reading = match progress {
            Progress::Whole(coinbase) => {
                assert_eq!(Coinbase::from_bytes(&coinbase.to_bytes()), coinbase);
                return Ok((coinbase, pieces));
            }
            Progress::Reading(reading) => Reading::from_bytes(&reading.to_bytes()),
        };
        assert_eq!(progress, Progress::Reading(reading));
        let at = reading.at() as usize;
        assert!(at > 0 && at % 64 == 0 && at < bytes.len());
        progress = reading.read(piece(at))?;
    }
    unreachable!("a coinbase ends")
}

/// A coinbase without its witness, whose outputs have these scripts.
fn with_scripts(scripts: &[Vec<u8>]) -> Transaction {
    let mut coinbase = coinbase(1, None, &[]);
    coinbase.input[0].witness = Witness::new();
    coinbase.output = scripts
        .iter()
        .enumerate()
        .map(|(at, script)| TxOut {
            value: bitcoin::Amount::from_sat(at as u64),
            script_pubkey: ScriptBuf::from_bytes(script.clone()),
        })
        .collect();
    coinbase
}

fn commitment(tag: u8, tail: usize) -> Vec<u8> {
    [&PREFIX[..], &[tag; 32], &vec![0xee; tail]].concat()
}

#[test]
fn every_cut_reads_the_same_coinbase() {
    // The last commitment counts, whatever comes before, between and after: one
    // that is a byte short, one inside a longer script, and scripts whose length
    // takes one, three and five bytes.
    let short = commitment(9, 0)[..37].to_vec();
    let inside = [&[0x6a, 0x4c, 0x50][..], &commitment(8, 0)].concat();
    let scripts = [
        vec![0x51; 22],
        commitment(1, 0),
        vec![0x52; 252],
        vec![0x53; 253],
        commitment(2, 300),
        Vec::new(),
        inside,
        short,
        vec![0x54; 70_000],
        vec![0x55; 34],
    ];
    let coinbase = with_scripts(&scripts);
    let bytes = serialize(&coinbase);
    let expected = Coinbase {
        txid: coinbase.compute_txid().to_byte_array(),
        commitment: [2; 32],
    };
    let sizes = (256..700).chain([4_096, 8_000, 65_536, bytes.len() - 1, bytes.len()]);
    for size in sizes {
        let (coinbase, pieces) = read(&bytes, size).unwrap();
        assert_eq!(coinbase, expected, "pieces of {size} bytes");
        assert!(pieces <= bytes.len() / (size - 128) + 1, "{pieces} pieces");
    }
}

#[test]
fn a_piece_that_gets_no_further_is_refused() {
    let bytes = serialize(&with_scripts(&[vec![0x51; 500], commitment(1, 0)]));
    // It has to hold more than a block, and the whole start of an output.
    for size in [0, 4, 41, 49, 63] {
        assert_eq!(read(&bytes, size), Err(Error::Malformed), "{size} bytes");
    }
    let Progress::Reading(reading) = Reading::start(&bytes[..300]).unwrap() else {
        panic!("There is more to come");
    };
    assert_eq!(reading.at(), 256);
    assert_eq!(reading.read(&[]), Err(Error::Malformed));
    assert_eq!(reading.read(&bytes[256..319]), Err(Error::Malformed));
}

#[test]
fn only_a_whole_coinbase_counts() {
    let plain = with_scripts(&[vec![0x51; 200]]);
    let (plain, _) = read(&serialize(&plain), 128).unwrap();
    assert_eq!(plain.commitment, [0; 32]);
    let good = with_scripts(&[vec![0x51; 200], commitment(1, 0)]);
    let bytes = serialize(&good);
    // Its lock time ends it.
    let longer = [&bytes[..], &[0]].concat();
    assert_eq!(read(&longer, 128), Err(Error::Malformed));
    assert_eq!(read(&longer, longer.len()), Err(Error::Malformed));
    // With its witness its fifth byte is the marker.
    let mut segwit = good.clone();
    segwit.input[0].witness = Witness::from_slice(&[[0u8; 32]]);
    assert_eq!(read(&serialize(&segwit), 128), Err(Error::NotCoinbase));
    let mut spending = good.clone();
    spending.input[0].previous_output.vout = 0;
    assert_eq!(read(&serialize(&spending), 128), Err(Error::NotCoinbase));
    let mut two = good.clone();
    two.input.push(two.input[0].clone());
    assert_eq!(read(&serialize(&two), 128), Err(Error::NotCoinbase));
    let mut none = good;
    none.output.clear();
    assert_eq!(read(&serialize(&none), 128), Err(Error::Malformed));
    // An inner node of the tree has 64 bytes.
    let mut node = with_scripts(&[vec![0x51; 2]]);
    node.input[0].script_sig = ScriptBuf::from_bytes(vec![0x51; 2]);
    let node = serialize(&node);
    assert_eq!(node.len(), 64);
    assert_eq!(read(&node, 64), Err(Error::SixtyFourByteTransaction));
    // An output's length takes no more bytes than it needs. The first output's
    // stands behind the header and the value.
    let at = 4 + 1 + 36 + 1 + usize::from(bytes[41]) + 4 + 1 + 8;
    assert_eq!(bytes[at], 200);
    let wide = [&bytes[..at], &[0xfd, 200, 0], &bytes[at + 1..]].concat();
    assert_eq!(read(&wide, wide.len()), Err(Error::Malformed));
}

#[test]
fn a_coinbase_is_no_longer_than_a_block_can_be() {
    let size = |script: usize| with_scripts(&[commitment(1, 0), vec![0x51; script]]);
    let empty = serialize(&size(70_000)).len() - 70_000;
    let most = serialize(&size(1_000_000 - empty));
    assert_eq!(most.len(), 1_000_000);
    let (_, pieces) = read(&most, 8_000).unwrap();
    assert_eq!(pieces, 125);
    let more = serialize(&size(1_000_001 - empty));
    assert_eq!(read(&more, 8_000), Err(Error::Malformed));
}

#[test]
fn a_witness_is_proven_under_the_coinbase_of_its_block() {
    let scenario = Scenario::new(COMMITMENT);
    let chain = &scenario.chain;
    let block = &chain.blocks[10];
    let hash = block.block_hash().to_byte_array();
    let header = serialize(&block.header);
    let linked = FinalChain::verify(&header, 10, &hash).unwrap();
    let bytes = encode_witness_proof(chain, scenario.refund.compute_txid());
    let proof = WitnessProof::decode(&bytes).unwrap();
    let whole = linked.verify_witness(&proof).unwrap();
    let coinbase = |height: usize| {
        let mut coinbase = chain.blocks[height].txdata[0].clone();
        coinbase.input[0].witness = Witness::new();
        read(&serialize(&coinbase), 128).map(|(coinbase, _)| coinbase)
    };
    let own = coinbase(10).unwrap();
    // The proof's own coinbase does not count here.
    let apart = WitnessProof {
        coinbase: &[],
        ..proof
    };
    let under = linked.verify_witness_under(&own, &apart).unwrap();
    assert_eq!((under.txid, under.height), (whole.txid, whole.height));
    assert_eq!(under.block_hash, whole.block_hash);

    let refused = |coinbase: Coinbase, proof: WitnessProof<'_>, error: Error| {
        let result = linked.verify_witness_under(&coinbase, &proof);
        assert_eq!(result.map(|_| ()), Err(error));
    };
    let other = Coinbase {
        txid: [7; 32],
        ..own
    };
    refused(other, apart, Error::MerkleMismatch);
    let other = Coinbase {
        commitment: [7; 32],
        ..own
    };
    refused(other, apart, Error::WitnessCommitment);
    let first = WitnessProof { index: 0, ..apart };
    refused(own, first, Error::MerkleMismatch);
    let shallow = &apart.coinbase_branch[32..];
    let shallow = WitnessProof {
        coinbase_branch: shallow,
        ..apart
    };
    refused(own, shallow, Error::MerkleMismatch);
    let elsewhere = WitnessProof { height: 9, ..apart };
    refused(own, elsewhere, Error::BlockNotInChain);
}
