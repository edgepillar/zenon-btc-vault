//! Checks evidence that the owner's programs have made, as the vault on a light
//! client does with a block that its client holds. `tests/mainnet_blocks.py`
//! gives it one proof on each line of standard input:
//!
//!     <txid|witness|apart> <hash of the top header> <txid> <evidence> [<coinbase>]
//!
//! all but the first in hex, and in the order in which Bitcoin hashes them. An
//! `apart` proof leaves out the coinbase, which comes with it and which the
//! vault takes in pieces.
//!
//!     cargo run --example check_proofs --features pieces < <proofs>

use vault_spv::{split_final_evidence, FinalChain, Progress, Reading, TxProof, WitnessProof};

/// The most bytes of a coinbase in one call to the vault.
const PIECE: usize = 7_936;

fn unhex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "a whole number of bytes");
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex digits"))
        .collect()
}

fn hash(text: &str) -> [u8; 32] {
    unhex(text).try_into().expect("32 bytes")
}

fn main() {
    let mut proven = 0;
    for line in std::io::stdin().lines() {
        let line = line.expect("a line of text");
        let fields: Vec<&str> = line.split(' ').collect();
        let (evidence, txid) = (unhex(fields[3]), hash(fields[2]));
        let (top, headers, proof) = split_final_evidence(&evidence).expect("evidence");
        let chain = FinalChain::verify(headers, top, &hash(fields[1])).expect("linked headers");
        let found = match fields[0] {
            "txid" => chain.verify_transaction(&TxProof::decode(proof).expect("a proof")),
            "witness" => chain.verify_witness(&WitnessProof::decode(proof).expect("a proof")),
            "apart" => {
                let coinbase = unhex(fields[4]);
                let mut pieces = coinbase.chunks(PIECE);
                let first = pieces.next().expect("a coinbase");
                let mut progress = Reading::start(first).expect("the start of a coinbase");
                while let Progress::Reading(reading) = progress {
                    let piece = &coinbase[reading.at() as usize..];
                    let piece = &piece[..piece.len().min(PIECE)];
                    progress = reading.read(piece).expect("a piece of a coinbase");
                }
                let Progress::Whole(coinbase) = progress else {
                    unreachable!()
                };
                let proof = WitnessProof::decode(proof).expect("a proof");
                chain.verify_witness_under(&coinbase, &proof)
            }
            way => panic!("no proof is {way}"),
        };
        assert_eq!(found.expect("a transaction in the block").txid, txid);
        proven += 1;
    }
    println!("{proven} proofs hold");
}
