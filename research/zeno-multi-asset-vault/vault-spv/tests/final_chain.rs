//! Proves funding and refunds in blocks that the checkpoint has passed,
//! through header links to a stored checkpoint.

mod common;

use bitcoin::consensus::encode::serialize;
use bitcoin::hashes::Hash;
use common::*;
use vault_spv::{
    check_csv_refund, split_final_evidence, Error, FinalChain, RefundTerms, TxProof, WitnessProof,
};

/// Headers of blocks `from..=to`, as a final proof carries them.
fn headers(chain: &Chain, from: u32, to: u32) -> Vec<u8> {
    chain.blocks[from as usize..=to as usize]
        .iter()
        .flat_map(|block| serialize(&block.header))
        .collect()
}

fn hash(chain: &Chain, height: u32) -> [u8; 32] {
    chain.blocks[height as usize].block_hash().to_byte_array()
}

#[test]
fn proves_transactions_in_blocks_below_a_stored_checkpoint() {
    let scenario = Scenario::new(COMMITMENT);
    let chain = &scenario.chain;
    // The contract advanced to height 12, past the funding and the refund.
    let linked = headers(chain, 4, 12);
    let final_chain = FinalChain::verify(&linked, 12, &hash(chain, 12)).unwrap();
    assert_eq!((final_chain.bottom(), final_chain.top()), (4, 12));
    // The lowest header's link also fixes its parent's hash.
    for height in 3..=12 {
        assert_eq!(final_chain.hash_at(height), Some(hash(chain, height)));
    }
    assert_eq!(final_chain.hash_at(2), None);
    assert_eq!(final_chain.hash_at(13), None);

    let funding = tx_proof(chain, scenario.funding.compute_txid());
    let inclusion = final_chain
        .verify_transaction(&TxProof::decode(&funding).unwrap())
        .unwrap();
    assert_eq!(
        inclusion.txid,
        scenario.funding.compute_txid().to_byte_array()
    );
    assert_eq!(inclusion.block_hash, hash(chain, 4));
    assert_eq!((inclusion.height, inclusion.confirmations), (4, 9));

    let refund = encode_witness_proof(chain, scenario.refund.compute_txid());
    let inclusion = final_chain
        .verify_witness(&WitnessProof::decode(&refund).unwrap())
        .unwrap();
    assert_eq!(inclusion.block_hash, hash(chain, 10));
    check_csv_refund(
        &inclusion.tx,
        &RefundTerms {
            funding_txid: scenario.funding.compute_txid().to_byte_array(),
            funding_vout: 0,
            funded_value: VAULT_SATS,
            refund_key: scenario.vault.refund_key(),
            csv_delay: CSV_DELAY,
        },
    )
    .unwrap();

    // The stored checkpoint itself is a final block.
    let top = headers(chain, 10, 10);
    let final_chain = FinalChain::verify(&top, 10, &hash(chain, 10)).unwrap();
    final_chain
        .verify_witness(&WitnessProof::decode(&refund).unwrap())
        .unwrap();
}

#[test]
fn refuses_headers_that_do_not_reach_the_stored_checkpoint() {
    let scenario = Scenario::new(COMMITMENT);
    let chain = &scenario.chain;
    let checkpoint = hash(chain, 12);
    let short = headers(chain, 4, 11);
    assert_eq!(
        FinalChain::verify(&short, 12, &checkpoint).unwrap_err(),
        Error::UnknownCheckpoint
    );
    // The same headers placed one block too high claim the wrong heights,
    // and the top hash shows it.
    assert_eq!(
        FinalChain::verify(&short, 11, &checkpoint).unwrap_err(),
        Error::UnknownCheckpoint
    );
    let mut broken = headers(chain, 4, 12);
    broken[80 * 3 + 36] ^= 1;
    assert_eq!(
        FinalChain::verify(&broken, 12, &checkpoint).unwrap_err(),
        Error::Disconnected
    );
    assert_eq!(
        FinalChain::verify(&[], 12, &checkpoint).unwrap_err(),
        Error::Malformed
    );
    assert_eq!(
        FinalChain::verify(&headers(chain, 4, 12)[..79], 12, &checkpoint).unwrap_err(),
        Error::Malformed
    );
    // Nine headers cannot end at height 7.
    assert_eq!(
        FinalChain::verify(&headers(chain, 4, 12), 7, &checkpoint).unwrap_err(),
        Error::Malformed
    );
}

#[test]
fn refuses_proofs_outside_the_linked_headers() {
    let scenario = Scenario::new(COMMITMENT);
    let chain = &scenario.chain;
    let linked = headers(chain, 5, 12);
    let final_chain = FinalChain::verify(&linked, 12, &hash(chain, 12)).unwrap();
    let funding = tx_proof(chain, scenario.funding.compute_txid());
    assert_eq!(
        final_chain
            .verify_transaction(&TxProof::decode(&funding).unwrap())
            .unwrap_err(),
        Error::BlockNotInChain
    );
    // A proof that names the wrong linked block fails its Merkle check.
    let mut moved = funding.clone();
    moved[..4].copy_from_slice(&5u32.to_be_bytes());
    assert_eq!(
        final_chain
            .verify_transaction(&TxProof::decode(&moved).unwrap())
            .unwrap_err(),
        Error::MerkleMismatch
    );
}

#[test]
fn a_reorganized_block_does_not_link_to_the_final_chain() {
    let scenario = Scenario::new(COMMITMENT);
    let branch = scenario.reorganized();
    // The checkpoint advanced along the heavier branch, to its height 11.
    let checkpoint = hash(&branch, 11);
    let mut mixed = headers(&scenario.chain, 10, 10);
    mixed.extend(headers(&branch, 11, 11));
    assert_eq!(
        FinalChain::verify(&mixed, 11, &checkpoint).unwrap_err(),
        Error::Disconnected
    );
    let linked = headers(&branch, 10, 11);
    let final_chain = FinalChain::verify(&linked, 11, &checkpoint).unwrap();
    // The final chain holds another block at the old refund height, which
    // is what a hold of the old anchor shows.
    assert_ne!(final_chain.hash_at(10), Some(hash(&scenario.chain, 10)));
    let refund = scenario.refund.compute_txid();
    let old = encode_witness_proof(&scenario.chain, refund);
    assert_eq!(
        final_chain
            .verify_witness(&WitnessProof::decode(&old).unwrap())
            .unwrap_err(),
        Error::MerkleMismatch
    );
    let reconfirmed = tx_proof(&branch, refund);
    let inclusion = final_chain
        .verify_transaction(&TxProof::decode(&reconfirmed).unwrap())
        .unwrap();
    assert_eq!((inclusion.height, inclusion.block_hash), (11, checkpoint));
}

#[test]
fn final_proofs_keep_the_sixty_four_byte_guard() {
    let scenario = Scenario::new(COMMITMENT);
    let chain = &scenario.chain;
    let linked = headers(chain, 4, 12);
    let final_chain = FinalChain::verify(&linked, 12, &hash(chain, 12)).unwrap();
    let encoded = encode_tx_proof(
        &chain.blocks[4],
        4,
        1,
        &txid_branch(&chain.blocks[4], 1),
        &serialize(&sixty_four_byte_transaction()),
    );
    assert_eq!(
        final_chain
            .verify_transaction(&TxProof::decode(&encoded).unwrap())
            .unwrap_err(),
        Error::SixtyFourByteTransaction
    );
}

#[test]
fn final_evidence_names_its_stored_checkpoint_first() {
    let scenario = Scenario::new(COMMITMENT);
    let chain = &scenario.chain;
    let linked = headers(chain, 4, 12);
    let proof = tx_proof(chain, scenario.funding.compute_txid());
    let mut evidence = 12u32.to_be_bytes().to_vec();
    evidence.extend(9u16.to_be_bytes());
    evidence.extend(&linked);
    evidence.extend(&proof);
    let (height, headers, rest) = split_final_evidence(&evidence).unwrap();
    assert_eq!(
        (height, headers, rest),
        (12, linked.as_slice(), proof.as_slice())
    );
    let final_chain = FinalChain::verify(headers, height, &hash(chain, height)).unwrap();
    final_chain
        .verify_transaction(&TxProof::decode(rest).unwrap())
        .unwrap();
    assert_eq!(
        split_final_evidence(&evidence[..5]).unwrap_err(),
        Error::Malformed
    );
    assert_eq!(
        split_final_evidence(&evidence[..6 + 80 * 9 - 1]).unwrap_err(),
        Error::Malformed
    );
}

/// What Settlement takes in one send. It takes a longer payload in chunks.
const ONE_SEND: usize = 8_192;
/// The longest payload that the SPV-checked vault's build reads.
const MAX_PAYLOAD: usize = 98_304;
/// `record_final_bitcoin_refund`'s payload besides its evidence: the
/// selector, the funding txid and vout, and the evidence's length.
const RECORD_OVERHEAD: usize = 4 + 32 + 4 + 4;
/// `replace_final_bitcoin_refund` also carries the expected revision.
const REPLACE_OVERHEAD: usize = RECORD_OVERHEAD + 8;
/// The SPV-checked vault's `MAX_ADVANCE`: a final link reaches a stored
/// checkpoint within this many headers of its block.
const MAX_ADVANCE: u32 = 48;

/// Coinbase payouts to `count` P2WPKH outputs and one output whose script
/// has `padding` bytes, which sets the coinbase's size.
fn payouts(count: u8, padding: usize) -> Vec<bitcoin::TxOut> {
    let mut outputs: Vec<_> = (0..count)
        .map(|miner| bitcoin::TxOut {
            value: bitcoin::Amount::from_sat(1_000_000),
            script_pubkey: bitcoin::ScriptBuf::from_bytes(
                [&[0x00, 0x14][..], &[miner; 20]].concat(),
            ),
        })
        .collect();
    outputs.push(bitcoin::TxOut {
        value: bitcoin::Amount::ZERO,
        script_pubkey: bitcoin::ScriptBuf::from_bytes(vec![0x6a; padding]),
    });
    outputs
}

#[test]
fn a_full_final_link_carries_a_refund_from_a_fourteen_level_block() {
    // The deepest blocks in the mainnet coinbase sample have 14 levels. With
    // the vault's 233-byte refund and a 48-header link, one send has room
    // for a stripped coinbase of 3,128 bytes; the largest sampled one had
    // 1,878. A longer proof goes in chunks, with up to the 65,535 bytes that
    // its length field can name.
    const COINBASE: usize = 3_128;
    let vault = Vault::new();
    let funding = vault.funding(COMMITMENT);
    let refund = vault.refund(&funding);
    assert_eq!(serialize(&refund).len(), 233);
    let mut base = Chain::new();
    base.mine_empty(3, 0);
    base.mine(vec![funding.clone()], 0);
    base.mine_empty(5, 0);
    // 8,191 fillers, the refund and the coinbase: 8,193 leaves, 14 levels.
    let mut transactions = fillers(100, 8_191);
    transactions.push(refund.clone());
    for coinbase in [COINBASE, usize::from(u16::MAX)] {
        let mut padding = 0;
        let mut chain = loop {
            let mut chain = base.clone();
            chain.mine_with_payouts(transactions.clone(), 0, &payouts(90, padding));
            let size = serialize(&strip(&chain.tip().txdata[0])).len();
            if size == coinbase {
                break chain;
            }
            // A longer script can also need a longer length field.
            padding = padding + coinbase - size;
        };
        assert_eq!(chain.tip().txdata.len(), 8_193);
        // The checkpoint stored next above the refund block, as far as a
        // finalization can leave it.
        chain.mine_empty(MAX_ADVANCE - 1, 0);
        let top = 10 + MAX_ADVANCE - 1;

        let proof = encode_witness_proof(&chain, refund.compute_txid());
        assert_eq!(proof[8], 14);
        let linked = headers(&chain, 10, top);
        let mut final_evidence = top.to_be_bytes().to_vec();
        final_evidence.extend(linked_evidence(&linked, &proof));
        // The smaller one fills one send exactly. A replacement carries
        // eight bytes more, so its limit is 3,120 bytes there, and a
        // 64-header link would need 1,280 bytes more.
        let room = ONE_SEND + coinbase - COINBASE;
        assert_eq!(final_evidence.len() + RECORD_OVERHEAD, room);
        assert!(final_evidence.len() + REPLACE_OVERHEAD < MAX_PAYLOAD);

        let (height, headers, rest) = split_final_evidence(&final_evidence).unwrap();
        assert_eq!((height, headers.len()), (top, 80 * MAX_ADVANCE as usize));
        let final_chain = FinalChain::verify(headers, height, &hash(&chain, top)).unwrap();
        let inclusion = final_chain
            .verify_witness(&WitnessProof::decode(rest).unwrap())
            .unwrap();
        assert_eq!(inclusion.block_hash, hash(&chain, 10));
        check_csv_refund(
            &inclusion.tx,
            &RefundTerms {
                funding_txid: funding.compute_txid().to_byte_array(),
                funding_vout: 0,
                funded_value: VAULT_SATS,
                refund_key: vault.refund_key(),
                csv_delay: CSV_DELAY,
            },
        )
        .unwrap();

        // A final re-anchor or delivery proves the refund by its txid and
        // also carries an eight-byte argument. Its proof has no reserved
        // value and carries the refund without its witness.
        let txid_proof = tx_proof(&chain, refund.compute_txid());
        let witness = serialize(&refund).len() - serialize(&strip(&refund)).len();
        assert_eq!(proof.len() - txid_proof.len(), 32 + witness);
        let mut txid_evidence = top.to_be_bytes().to_vec();
        txid_evidence.extend(linked_evidence(&linked, &txid_proof));
        let left = room - (txid_evidence.len() + REPLACE_OVERHEAD);
        assert_eq!((witness, left), (139, 163));
        let (_, _, rest) = split_final_evidence(&txid_evidence).unwrap();
        let inclusion = final_chain
            .verify_transaction(&TxProof::decode(rest).unwrap())
            .unwrap();
        assert_eq!(inclusion.txid, refund.compute_txid().to_byte_array());
    }
}
