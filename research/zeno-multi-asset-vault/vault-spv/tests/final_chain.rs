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
    let encoded = encode_tx_proof(4, 1, &[0; 32], &serialize(&sixty_four_byte_transaction()));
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
