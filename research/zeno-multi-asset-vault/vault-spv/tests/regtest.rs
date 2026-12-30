//! Accepts and refuses vault evidence on mined regtest chains.

mod common;

use bitcoin::blockdata::constants::genesis_block;
use bitcoin::consensus::encode::serialize;
use bitcoin::hashes::Hash;
use common::*;
use vault_spv::{
    check_csv_refund, check_funding, median_time, BestTip, ChainPoint, CheckpointPin, Depth, Error,
    FundingTerms, HeaderChain, Network, RefundTerms, Transaction, TxProof, WitnessProof,
    ANCESTOR_TIMES, COMPACT_HEADER_SIZE, HEADER_SIZE, MAX_FUTURE_BLOCK_TIME, U256,
};

/// Phase A admits funding with one descendant block.
const FUNDING_DEPTH: Depth = Depth {
    confirmations: 2,
    minimum_work: U256::ZERO,
};
/// Phase A records a refund with six descendant blocks.
const REFUND_DEPTH: Depth = Depth {
    confirmations: 7,
    minimum_work: U256::ZERO,
};

fn genesis() -> ChainPoint {
    ChainPoint::genesis(Network::Regtest)
}

fn genesis_best() -> BestTip {
    BestTip {
        hash: genesis().hash,
        chain_work: genesis().chain_work,
    }
}

fn funding_terms(scenario: &Scenario) -> FundingTerms {
    FundingTerms {
        vout: 0,
        value: VAULT_SATS,
        output_key: scenario.vault.output_key(),
        commitment: Some(COMMITMENT),
    }
}

fn refund_terms(scenario: &Scenario) -> RefundTerms {
    RefundTerms {
        funding_txid: scenario.funding.compute_txid().to_byte_array(),
        funding_vout: 0,
        funded_value: VAULT_SATS,
        refund_key: scenario.vault.refund_key(),
        csv_delay: CSV_DELAY,
    }
}

/// The compact records of a chain's headers above genesis, and its tip.
fn verify(chain: &Chain) -> (Vec<u8>, ChainPoint) {
    let headers = compact(&chain.headers_after(0));
    let tip = *HeaderChain::verify(Network::Regtest, genesis(), &headers, hashes())
        .expect("valid regtest headers")
        .tip();
    (headers, tip)
}

#[test]
fn genesis_checkpoints_match_rust_bitcoin() {
    for (network, ours) in [
        (bitcoin::Network::Bitcoin, Network::Bitcoin),
        (bitcoin::Network::Regtest, Network::Regtest),
        #[cfg(feature = "signet")]
        (bitcoin::Network::Signet, Network::Signet),
    ] {
        let block = genesis_block(network);
        let point = ChainPoint::genesis(ours);
        assert_eq!(point.hash, block.block_hash().to_byte_array());
        assert_eq!(point.time, block.header.time);
        assert_eq!(point.bits, block.header.bits.to_consensus());
        let work = block.header.work().to_be_bytes();
        assert_eq!(point.chain_work, U256::from_be_bytes(work));
        assert_eq!(ChainPoint::from_bytes(&point.to_bytes()), point);
    }
}

#[test]
fn accepts_a_buried_funding_output() {
    let scenario = Scenario::new(COMMITMENT);
    let (headers, tip) = verify(&scenario.chain);
    assert_eq!(tip.height, 16);
    assert_eq!(tip.hash, scenario.chain.tip().block_hash().to_byte_array());
    assert_eq!(tip.chain_work, U256::from_u64(2 * 17));

    let chain = HeaderChain::verify(Network::Regtest, genesis(), &headers, hashes()).unwrap();
    chain.check_fork_choice(&genesis_best()).unwrap();
    let encoded = tx_proof(&scenario.chain, scenario.funding.compute_txid());
    let inclusion = chain
        .verify_transaction(&FUNDING_DEPTH, &TxProof::decode(&encoded).unwrap())
        .unwrap();
    assert_eq!(
        inclusion.txid,
        scenario.funding.compute_txid().to_byte_array()
    );
    assert_eq!(
        inclusion.block_hash,
        scenario.chain.blocks[4].block_hash().to_byte_array()
    );
    assert_eq!((inclusion.height, inclusion.confirmations), (4, 13));
    check_funding(&inclusion.tx, &funding_terms(&scenario)).unwrap();

    // The same transaction without its witnesses proves the same txid.
    let stripped = serialize(&strip(&scenario.funding));
    let block = &scenario.chain.blocks[4];
    let encoded = encode_tx_proof(block, 4, 3, &txid_branch(block, 3), &stripped);
    let inclusion = chain
        .verify_transaction(&FUNDING_DEPTH, &TxProof::decode(&encoded).unwrap())
        .unwrap();
    assert_eq!(
        inclusion.txid,
        scenario.funding.compute_txid().to_byte_array()
    );
}

#[test]
fn accepts_a_csv_refund_through_the_witness_commitment() {
    let scenario = Scenario::new(COMMITMENT);
    let (headers, _) = verify(&scenario.chain);
    let chain = HeaderChain::verify(Network::Regtest, genesis(), &headers, hashes()).unwrap();
    let encoded = encode_witness_proof(&scenario.chain, scenario.refund.compute_txid());
    let inclusion = chain
        .verify_witness(&REFUND_DEPTH, &WitnessProof::decode(&encoded).unwrap())
        .unwrap();
    assert_eq!(
        inclusion.txid,
        scenario.refund.compute_txid().to_byte_array()
    );
    assert_eq!(
        inclusion.block_hash,
        scenario.chain.blocks[10].block_hash().to_byte_array()
    );
    assert_eq!((inclusion.height, inclusion.confirmations), (10, 7));
    check_csv_refund(&inclusion.tx, &refund_terms(&scenario)).unwrap();
}

#[test]
fn refuses_a_wrong_merkle_branch() {
    let scenario = Scenario::new(COMMITMENT);
    let (headers, _) = verify(&scenario.chain);
    let chain = HeaderChain::verify(Network::Regtest, genesis(), &headers, hashes()).unwrap();
    let funding = serialize(&scenario.funding);
    let block = &scenario.chain.blocks[4];
    let coinbase = serialize(&strip(&block.txdata[0]));
    let refuse = |index: u32, branch: &[u8]| {
        // Both branches have one depth, so a shorter branch comes with a
        // shorter coinbase branch.
        let coinbase_branch = &txid_branch(block, 0)[..branch.len()];
        let encoded = encode_tx_proof_parts(4, index, coinbase_branch, branch, &coinbase, &funding);
        chain
            .verify_transaction(&FUNDING_DEPTH, &TxProof::decode(&encoded).unwrap())
            .unwrap_err()
    };

    let mut flipped = txid_branch(block, 3);
    flipped[40] ^= 1;
    assert_eq!(refuse(3, &flipped), Error::MerkleMismatch);
    assert_eq!(refuse(2, &txid_branch(block, 3)), Error::MerkleMismatch);
    assert_eq!(refuse(1, &txid_branch(block, 1)), Error::MerkleMismatch);
    assert_eq!(
        refuse(3, &txid_branch(block, 3)[32..]),
        Error::MerkleMismatch
    );
    assert_eq!(refuse(8, &txid_branch(block, 3)), Error::Malformed);
    // Position 0 is the coinbase, which no call proves.
    assert_eq!(refuse(0, &txid_branch(block, 3)), Error::MerkleMismatch);

    // A changed coinbase branch, or another transaction in the coinbase's
    // place, fails as well.
    let mut changed = txid_branch(block, 0);
    changed[0] ^= 1;
    let encoded =
        encode_tx_proof_parts(4, 3, &changed, &txid_branch(block, 3), &coinbase, &funding);
    assert_eq!(
        chain
            .verify_transaction(&FUNDING_DEPTH, &TxProof::decode(&encoded).unwrap())
            .unwrap_err(),
        Error::MerkleMismatch
    );
    let encoded = encode_tx_proof_parts(
        4,
        3,
        &txid_branch(block, 0),
        &txid_branch(block, 3),
        &funding,
        &funding,
    );
    assert_eq!(
        chain
            .verify_transaction(&FUNDING_DEPTH, &TxProof::decode(&encoded).unwrap())
            .unwrap_err(),
        Error::NotCoinbase
    );

    // The witness path refuses a changed wtxid branch, coinbase branch or
    // reserved value.
    let encoded = encode_witness_proof(&scenario.chain, scenario.refund.compute_txid());
    let depth = usize::from(encoded[8]);
    let coinbase_branch = 9;
    let branch = coinbase_branch + 32 * depth;
    let reserved = branch + 32 * depth;
    for (offset, reason) in [
        (coinbase_branch, Error::MerkleMismatch),
        (branch, Error::WitnessCommitment),
        (reserved, Error::WitnessCommitment),
    ] {
        let mut changed = encoded.clone();
        changed[offset] ^= 1;
        let proof = WitnessProof::decode(&changed).unwrap();
        assert_eq!(
            chain.verify_witness(&REFUND_DEPTH, &proof).unwrap_err(),
            reason
        );
    }
}

#[test]
fn refuses_a_header_more_than_two_hours_ahead_of_the_clock() {
    let mut chain = Chain::new();
    chain.mine_empty(3, 0);
    let (headers, _) = verify(&chain);
    let verified = HeaderChain::verify(Network::Regtest, genesis(), &headers, hashes()).unwrap();
    let latest = (1..=chain.height())
        .map(|height| chain.blocks[height as usize].header.time)
        .max()
        .unwrap();
    let clock = u64::from(latest) - MAX_FUTURE_BLOCK_TIME;
    assert_eq!(verified.check_time(clock, 0), Ok(()));
    assert_eq!(verified.check_time(clock - 1, 0), Err(Error::TimeTooNew));
    assert_eq!(verified.check_time(u64::MAX, 0), Ok(()));
}

#[test]
fn refuses_a_header_not_after_the_floor() {
    let mut chain = Chain::new();
    chain.mine_empty(3, 0);
    let (headers, _) = verify(&chain);
    let verified = HeaderChain::verify(Network::Regtest, genesis(), &headers, hashes()).unwrap();
    let earliest = (1..=chain.height())
        .map(|height| chain.blocks[height as usize].header.time)
        .min()
        .unwrap();
    assert_eq!(verified.check_time(u64::MAX, earliest - 1), Ok(()));
    assert_eq!(
        verified.check_time(u64::MAX, earliest),
        Err(Error::TimeTooOld)
    );
}

#[test]
fn takes_the_median_time_past_from_the_checkpoint_and_its_ancestors() {
    let mut chain = Chain::new();
    chain.mine_empty(14, 0);
    let (headers, _) = verify(&chain);
    let time = |height: i64| chain.blocks[height.max(0) as usize].header.time;
    // Below the genesis block, its own time stands for missing ancestors.
    let expected = |height: u32| {
        let times: Vec<u32> = (i64::from(height) - 10..=i64::from(height))
            .map(time)
            .collect();
        let mut sorted = times.clone();
        sorted.sort_unstable();
        (times, sorted[5])
    };
    let from_genesis =
        HeaderChain::verify(Network::Regtest, genesis(), &headers, hashes()).unwrap();
    let below = [time(0); ANCESTOR_TIMES];
    for height in 0..=chain.height() {
        let times = from_genesis.times_to(height, &below).unwrap();
        assert_eq!(
            (times.to_vec(), median_time(&times)),
            expected(height),
            "height {height}"
        );
    }
    assert_eq!(from_genesis.times_to(chain.height() + 1, &below), None);
    // From a checkpoint at 6, the ancestors' times come from the caller.
    let base = from_genesis.point_at(6).unwrap();
    let records = &headers[6 * COMPACT_HEADER_SIZE..];
    let from_six = HeaderChain::verify(Network::Regtest, base, records, hashes()).unwrap();
    let below: [u32; ANCESTOR_TIMES] = core::array::from_fn(|index| time(index as i64 - 4));
    for height in 6..=chain.height() {
        let times = from_six.times_to(height, &below).unwrap();
        assert_eq!(
            (times.to_vec(), median_time(&times)),
            expected(height),
            "height {height}"
        );
    }
    assert_eq!(from_six.times_to(5, &below), None);
}

#[test]
fn derives_a_checkpoint_pin_from_linked_headers() {
    let mut chain = Chain::new();
    chain.mine_empty(14, 0);
    let (records, _) = verify(&chain);
    let from_genesis =
        HeaderChain::verify(Network::Regtest, genesis(), &records, hashes()).unwrap();
    let headers: Vec<[u8; HEADER_SIZE]> = chain
        .blocks
        .iter()
        .map(|block| serialize(&block.header).try_into().unwrap())
        .collect();
    // A pin from the genesis block up to each height matches what the
    // verifier derives from the genesis block: the record, and the times
    // and median time past that `times_to` gives with the genesis block's
    // time for the missing ancestors.
    let below = [genesis().time; ANCESTOR_TIMES];
    for height in 0..=chain.height() {
        let point = if height == 0 {
            genesis()
        } else {
            from_genesis.point_at(height).unwrap()
        };
        let pin = CheckpointPin::derive(
            Network::Regtest,
            0,
            &headers[..=height as usize],
            point.chain_work,
        )
        .unwrap();
        let times = from_genesis.times_to(height, &below).unwrap();
        assert_eq!(pin.point, point, "height {height}");
        assert_eq!(
            pin.ancestor_times[..],
            times[1..ANCESTOR_TIMES],
            "height {height}"
        );
        assert_eq!(pin.floor, median_time(&times), "height {height}");
    }
    let work = from_genesis.tip().chain_work;
    let derive = |first: u32, headers: &[[u8; HEADER_SIZE]]| {
        CheckpointPin::derive(Network::Regtest, first, headers, work)
    };
    assert_eq!(derive(0, &[]), Err(Error::Malformed));
    // Every regtest block below 2,016 belongs to the genesis block's
    // period, whose first block's time the record keeps.
    assert_eq!(derive(4, &headers[4..]), Err(Error::Malformed));
    // Headers that claim to start at the genesis block must start with it.
    assert_eq!(derive(0, &headers[1..]), Err(Error::Disconnected));
    let mut unlinked = headers.clone();
    unlinked[9][4] ^= 1;
    assert_eq!(derive(0, &unlinked), Err(Error::Disconnected));
    let mut rebits = headers.clone();
    rebits[9][72] ^= 1;
    assert_eq!(derive(0, &rebits), Err(Error::UnexpectedDifficulty));
    // A checkpoint header whose hash misses its target.
    let mut missed = headers.clone();
    let target = U256::from_compact(REGTEST_BITS).unwrap();
    let last = missed.len() - 1;
    for nonce in 0u32.. {
        missed[last][76..].copy_from_slice(&nonce.to_le_bytes());
        let hash = bitcoin::hashes::sha256d::Hash::hash(&missed[last]).to_byte_array();
        if U256::from_le_bytes(hash) > target {
            break;
        }
    }
    assert_eq!(derive(0, &missed), Err(Error::InsufficientProofOfWork));
    // From the genesis block the headers prove the work as well.
    assert_eq!(
        CheckpointPin::derive(Network::Regtest, 0, &headers, U256::ZERO),
        Err(Error::Malformed)
    );
    // Elsewhere the height comes from the caller; one that ends at the
    // largest height derives without overflow.
    let mut long = Chain::new();
    long.mine_empty(255, 0);
    let headers: Vec<[u8; HEADER_SIZE]> = long
        .blocks
        .iter()
        .map(|block| serialize(&block.header).try_into().unwrap())
        .collect();
    let first = u32::MAX - 255;
    let pin = CheckpointPin::derive(Network::Regtest, first, &headers, U256::ZERO).unwrap();
    assert_eq!(pin.point.height, u32::MAX);
    assert_eq!(pin.point.period_start_time, long.blocks[0].header.time);
    assert_eq!(
        CheckpointPin::derive(Network::Regtest, first + 1, &headers, U256::ZERO),
        Err(Error::Malformed)
    );
}

#[test]
fn tells_which_blocks_a_chain_holds() {
    let mut chain = Chain::new();
    chain.mine_empty(6, 0);
    let mut branch = chain.truncated(3);
    branch.mine_empty(4, 1);
    let (records, _) = verify(&chain);
    let main = HeaderChain::verify(Network::Regtest, genesis(), &records, hashes()).unwrap();
    let hash =
        |chain: &Chain, height: usize| chain.blocks[height].header.block_hash().to_byte_array();
    // The checkpoint and every block above it, but no block of another
    // branch.
    for height in 0..=6 {
        assert!(main.holds(&hash(&chain, height)), "height {height}");
    }
    for height in 4..=7 {
        assert!(!main.holds(&hash(&branch, height)), "height {height}");
    }
    assert!(main.holds(&hash(&branch, 3)));
}

#[test]
fn a_chain_has_less_than_a_period_and_no_more_than_its_room() {
    let records = vec![0; 2_016 * COMPACT_HEADER_SIZE];
    let refused = |count: usize, room: usize| {
        let records = &records[..count * COMPACT_HEADER_SIZE];
        let mut hashes = vec![[0; 32]; room];
        HeaderChain::verify(Network::Regtest, genesis(), records, &mut hashes).unwrap_err()
    };
    assert_eq!(refused(2_016, 2_016), Error::Malformed);
    assert_eq!(refused(2_015, 2_014), Error::Malformed);
    // Nobody has mined these.
    assert_eq!(refused(2_015, 2_015), Error::InsufficientProofOfWork);
}

#[test]
fn refuses_a_short_chain() {
    let scenario = Scenario::new(COMMITMENT);
    // The funding block as the tip has no descendant.
    let short = scenario.chain.truncated(4);
    let (headers, _) = verify(&short);
    let chain = HeaderChain::verify(Network::Regtest, genesis(), &headers, hashes()).unwrap();
    let encoded = tx_proof(&short, scenario.funding.compute_txid());
    let proof = TxProof::decode(&encoded).unwrap();
    assert_eq!(
        chain
            .verify_transaction(&FUNDING_DEPTH, &proof)
            .unwrap_err(),
        Error::InsufficientConfirmations
    );

    // Five refund descendants are one short of the Phase A burial.
    let short = scenario.chain.truncated(15);
    let (headers, _) = verify(&short);
    let chain = HeaderChain::verify(Network::Regtest, genesis(), &headers, hashes()).unwrap();
    let encoded = encode_witness_proof(&short, scenario.refund.compute_txid());
    let proof = WitnessProof::decode(&encoded).unwrap();
    assert_eq!(
        chain.verify_witness(&REFUND_DEPTH, &proof).unwrap_err(),
        Error::InsufficientConfirmations
    );

    // A proof for a block above the presented tip is outside the chain.
    let short = scenario.chain.truncated(3);
    let (headers, _) = verify(&short);
    let chain = HeaderChain::verify(Network::Regtest, genesis(), &headers, hashes()).unwrap();
    let encoded = tx_proof(&scenario.chain, scenario.funding.compute_txid());
    let proof = TxProof::decode(&encoded).unwrap();
    assert_eq!(
        chain
            .verify_transaction(&FUNDING_DEPTH, &proof)
            .unwrap_err(),
        Error::BlockNotInChain
    );
}

#[test]
fn refuses_a_low_work_chain() {
    let scenario = Scenario::new(COMMITMENT);
    let (headers, _) = verify(&scenario.chain);
    let chain = HeaderChain::verify(Network::Regtest, genesis(), &headers, hashes()).unwrap();
    let encoded = encode_witness_proof(&scenario.chain, scenario.refund.compute_txid());
    let proof = WitnessProof::decode(&encoded).unwrap();
    // Seven regtest blocks carry 14 units of work.
    let enough = Depth {
        confirmations: 7,
        minimum_work: U256::from_u64(14),
    };
    chain.verify_witness(&enough, &proof).unwrap();
    // At the checkpoint's difficulty, seven confirmations ask for that work.
    assert_eq!(chain.depth_at_checkpoint(7), Ok(enough));
    let more = Depth {
        minimum_work: U256::from_u64(15),
        ..enough
    };
    assert_eq!(
        chain.verify_witness(&more, &proof).unwrap_err(),
        Error::InsufficientWork
    );

    // Regtest difficulty is far below the mainnet proof-of-work limit.
    let mainnet_profile = HeaderChain::verify(Network::Bitcoin, genesis(), &headers, hashes());
    assert_eq!(mainnet_profile.unwrap_err(), Error::UnexpectedDifficulty);

    // Compact records carry neither bits nor links. A record that does not
    // belong to the scheduled header at its place hashes to another block,
    // which misses the target or is not the block that the record came from.
    let not_the_block = |records: &[u8], block: [u8; 32]| match HeaderChain::verify(
        Network::Regtest,
        genesis(),
        records,
        hashes(),
    ) {
        Ok(verified) => assert_ne!(verified.tip().hash, block),
        Err(error) => assert_eq!(error, Error::InsufficientProofOfWork),
    };

    // A header whose hash misses its target.
    let mut missed = scenario.chain.headers_after(0);
    let offset = 4 * 80;
    loop {
        missed[offset + 76] = missed[offset + 76].wrapping_add(1);
        let hash = bitcoin::hashes::sha256d::Hash::hash(&missed[offset..offset + 80]);
        if hash.to_byte_array()[31] >= 0x80 {
            break;
        }
    }
    assert_eq!(
        HeaderChain::verify(Network::Regtest, genesis(), &compact(&missed), hashes()).unwrap_err(),
        Error::InsufficientProofOfWork
    );

    // A block mined at a difficulty off the schedule: the verifier hashes
    // its record with the scheduled bits.
    let mut harder = scenario.chain.truncated(4);
    let mut header = harder.blocks[4].header;
    header.bits = bitcoin::CompactTarget::from_consensus(0x1f7f_ffff);
    while header.validate_pow(header.target()).is_err() {
        header.nonce += 1;
    }
    harder.blocks[4].header = header;
    not_the_block(
        &compact(&harder.headers_after(0)),
        header.block_hash().to_byte_array(),
    );

    // Records out of order link to other parents.
    let mut swapped = headers.clone();
    let (first, second) = swapped.split_at_mut(2 * COMPACT_HEADER_SIZE);
    first[COMPACT_HEADER_SIZE..].swap_with_slice(&mut second[..COMPACT_HEADER_SIZE]);
    not_the_block(
        &swapped[..3 * COMPACT_HEADER_SIZE],
        scenario.chain.blocks[3].block_hash().to_byte_array(),
    );
}

#[test]
fn refuses_a_sixty_four_byte_transaction() {
    let mut chain = Chain::new();
    let short = sixty_four_byte_transaction();
    chain.mine(vec![filler(9), short.clone(), filler(10)], 0);
    chain.mine_empty(1, 0);
    let (headers, _) = verify(&chain);
    let verified = HeaderChain::verify(Network::Regtest, genesis(), &headers, hashes()).unwrap();
    let encoded = tx_proof(&chain, short.compute_txid());
    // The Merkle branch itself is valid.
    let proof = TxProof::decode(&encoded).unwrap();
    assert_eq!(proof.tx.len(), 64);
    assert_eq!(
        verified
            .verify_transaction(&FUNDING_DEPTH, &proof)
            .unwrap_err(),
        Error::SixtyFourByteTransaction
    );

    // An inner node posing as a transaction never verifies as one.
    let block = &chain.blocks[1];
    let leaves: Vec<_> = block
        .txdata
        .iter()
        .map(|tx| tx.compute_txid().to_byte_array())
        .collect();
    let inner = [leaves[0], leaves[1]].concat();
    let upper = txid_branch(block, 0)[32..].to_vec();
    let coinbase = serialize(&strip(&block.txdata[0]));
    let encoded = encode_tx_proof_parts(1, 0, &upper, &upper, &coinbase, &inner);
    assert!(verified
        .verify_transaction(&FUNDING_DEPTH, &TxProof::decode(&encoded).unwrap())
        .is_err());
}

#[test]
fn refuses_a_transaction_below_a_sixty_four_byte_leaf() {
    // CVE-2017-12842: a block holds a 64-byte transaction whose second half
    // is the txid of a funding that no block holds. A txid branch one level
    // deeper than the tree, through that leaf, reaches the header's root.
    let vault = Vault::new();
    let fake = vault.funding(COMMITMENT);
    let mut leaf = [0x77; 64];
    leaf[32..].copy_from_slice(&fake.compute_txid().to_byte_array());
    let sha256d = |bytes: &[u8]| bitcoin::hashes::sha256d::Hash::hash(bytes).to_byte_array();
    let first = coinbase(1, None, &[]);
    let first_txid = first.compute_txid().to_byte_array();
    let leaf_hash = sha256d(&leaf);
    let root = sha256d(&[first_txid, leaf_hash].concat());
    let mut chain = Chain::new();
    chain.mine_with_root(vec![first.clone()], root);
    chain.mine_empty(6, 0);
    let (headers, _) = verify(&chain);
    let verified = HeaderChain::verify(Network::Regtest, genesis(), &headers, hashes()).unwrap();

    // F sits below the leaf at position 3, under its first half and the
    // coinbase's txid.
    let deep = [&leaf[..32], &first_txid[..]].concat();
    assert_eq!(
        sha256d(&[&leaf[..32], &fake.compute_txid().to_byte_array()[..]].concat()),
        leaf_hash
    );
    assert_eq!(sha256d(&[first_txid, leaf_hash].concat()), root);

    // F's two-level branch needs a two-level coinbase branch, which would
    // need a node whose hash is the coinbase's txid.
    let coinbase = serialize(&first);
    let fake = serialize(&fake);
    let refuse = |index: u32, coinbase_branch: &[u8], branch: &[u8]| {
        let encoded = encode_tx_proof_parts(1, index, coinbase_branch, branch, &coinbase, &fake);
        verified
            .verify_transaction(&FUNDING_DEPTH, &TxProof::decode(&encoded).unwrap())
            .unwrap_err()
    };
    for coinbase_branch in [
        [[0; 32], leaf_hash].concat(),
        [leaf_hash, leaf_hash].concat(),
    ] {
        assert_eq!(refuse(3, &coinbase_branch, &deep), Error::MerkleMismatch);
    }
    // With the coinbase's real one-level branch, F's branch has one level
    // too, and it misses the root.
    assert_eq!(refuse(1, &leaf_hash, &first_txid), Error::MerkleMismatch);
}

#[test]
fn refuses_a_reorganized_block() {
    let scenario = Scenario::new(COMMITMENT);
    let (original_headers, original) = verify(&scenario.chain);
    let branch = scenario.reorganized();
    let (branch_headers, replacement) = verify(&branch);
    assert!(replacement.chain_work > original.chain_work);
    let original_chain =
        HeaderChain::verify(Network::Regtest, genesis(), &original_headers, hashes()).unwrap();
    let branch_chain =
        HeaderChain::verify(Network::Regtest, genesis(), &branch_headers, hashes()).unwrap();
    let anchor = scenario.chain.blocks[10].block_hash().to_byte_array();

    // Once the heavier branch is the best tip, the original chain is stale.
    let best = branch_chain.best_tip();
    assert_eq!(
        original_chain.check_fork_choice(&best).unwrap_err(),
        Error::StaleChain
    );
    // A different tip with the same work does not replace the best tip.
    let mut rival = scenario.chain.truncated(9);
    rival.mine_empty(7, 2);
    let (rival_headers, _) = verify(&rival);
    let rival_chain =
        HeaderChain::verify(Network::Regtest, genesis(), &rival_headers, hashes()).unwrap();
    assert_eq!(
        rival_chain
            .check_fork_choice(&original_chain.best_tip())
            .unwrap_err(),
        Error::EqualWorkFork
    );

    // The heavier branch justifies holding the anchor, the recorded chain
    // does not, and neither does an extension that keeps the block.
    branch_chain
        .check_reorganized(original.chain_work, &anchor, 10)
        .unwrap();
    assert_eq!(
        original_chain
            .check_reorganized(original.chain_work, &anchor, 10)
            .unwrap_err(),
        Error::StaleChain
    );
    let mut extended = scenario.chain.clone();
    extended.mine_empty(2, 0);
    let (extended_headers, _) = verify(&extended);
    let extended_chain =
        HeaderChain::verify(Network::Regtest, genesis(), &extended_headers, hashes()).unwrap();
    assert_eq!(
        extended_chain
            .check_reorganized(original.chain_work, &anchor, 10)
            .unwrap_err(),
        Error::BlockStillInChain
    );

    // The original proof no longer matches the block at its height.
    let old = encode_witness_proof(&scenario.chain, scenario.refund.compute_txid());
    let old = WitnessProof::decode(&old).unwrap();
    assert_eq!(
        branch_chain
            .verify_witness(&REFUND_DEPTH, &old)
            .unwrap_err(),
        Error::MerkleMismatch
    );

    // The same signed refund reconfirms on the new branch.
    let new = encode_witness_proof(&branch, scenario.refund.compute_txid());
    let inclusion = branch_chain
        .verify_witness(&REFUND_DEPTH, &WitnessProof::decode(&new).unwrap())
        .unwrap();
    assert_eq!(
        inclusion.txid,
        scenario.refund.compute_txid().to_byte_array()
    );
    assert_eq!((inclusion.height, inclusion.confirmations), (11, 7));
    assert_ne!(inclusion.block_hash, anchor);
    check_csv_refund(&inclusion.tx, &refund_terms(&scenario)).unwrap();
}

#[test]
fn refuses_outputs_and_spends_outside_the_admitted_terms() {
    let scenario = Scenario::new(COMMITMENT);
    let funding_bytes = serialize(&scenario.funding);
    let funding = Transaction::parse(&funding_bytes).unwrap();
    let terms = funding_terms(&scenario);
    for changed in [
        FundingTerms {
            value: VAULT_SATS - 1,
            ..terms
        },
        FundingTerms { vout: 1, ..terms },
        FundingTerms { vout: 7, ..terms },
        FundingTerms {
            output_key: [7; 32],
            ..terms
        },
        FundingTerms {
            commitment: Some([7; 32]),
            ..terms
        },
    ] {
        assert_eq!(
            check_funding(&funding, &changed).unwrap_err(),
            Error::FundingMismatch
        );
    }
    let without = scenario.vault.funding([0x6b; 32]);
    let without_bytes = serialize(&without);
    let without = Transaction::parse(&without_bytes).unwrap();
    assert_eq!(
        check_funding(&without, &terms).unwrap_err(),
        Error::FundingMismatch
    );
    check_funding(
        &without,
        &FundingTerms {
            commitment: None,
            ..terms
        },
    )
    .unwrap();

    let terms = refund_terms(&scenario);
    let mut changes: Vec<bitcoin::Transaction> = Vec::new();
    let mut sequence = scenario.refund.clone();
    sequence.input[0].sequence = bitcoin::Sequence::from_height(CSV_DELAY - 1);
    changes.push(sequence);
    let mut key_path = scenario.refund.clone();
    key_path.input[0].witness = bitcoin::Witness::from_slice(&[[0x01; 64]]);
    changes.push(key_path);
    let mut version = scenario.refund.clone();
    version.version = bitcoin::transaction::Version::ONE;
    changes.push(version);
    let mut outputs = scenario.refund.clone();
    outputs.output.push(outputs.output[0].clone());
    changes.push(outputs);
    let mut leaf = scenario.refund.clone();
    let mut items: Vec<Vec<u8>> = leaf.input[0].witness.iter().map(<[u8]>::to_vec).collect();
    items[1][1] ^= 1;
    leaf.input[0].witness = bitcoin::Witness::from_slice(&items);
    changes.push(leaf);
    let mut control = scenario.refund.clone();
    let mut items: Vec<Vec<u8>> = control.input[0]
        .witness
        .iter()
        .map(<[u8]>::to_vec)
        .collect();
    items[2].push(0);
    control.input[0].witness = bitcoin::Witness::from_slice(&items);
    changes.push(control);
    for changed in changes {
        let bytes = serialize(&changed);
        let tx = Transaction::parse(&bytes).unwrap();
        assert_eq!(
            check_csv_refund(&tx, &terms).unwrap_err(),
            Error::NotCsvRefund
        );
    }
    let refund_bytes = serialize(&scenario.refund);
    let refund = Transaction::parse(&refund_bytes).unwrap();
    for changed in [
        RefundTerms {
            funding_vout: 1,
            ..terms
        },
        RefundTerms {
            funded_value: VAULT_SATS - REFUND_FEE,
            ..terms
        },
        RefundTerms {
            refund_key: [7; 32],
            ..terms
        },
        RefundTerms {
            csv_delay: CSV_DELAY + 1,
            ..terms
        },
    ] {
        assert_eq!(
            check_csv_refund(&refund, &changed).unwrap_err(),
            Error::NotCsvRefund
        );
    }
}

#[test]
fn parses_transactions_as_rust_bitcoin_does() {
    let scenario = Scenario::new(COMMITMENT);
    let branch = scenario.reorganized();
    for block in scenario.chain.blocks.iter().chain(&branch.blocks) {
        for tx in &block.txdata {
            for encoding in [serialize(tx), serialize(&strip(tx))] {
                let parsed = Transaction::parse(&encoding).unwrap();
                assert_eq!(parsed.txid(), tx.compute_txid().to_byte_array());
                assert_eq!(parsed.base_size(), tx.base_size());
                assert_eq!(parsed.output_count(), tx.output.len());
            }
            let parsed_bytes = serialize(tx);
            let parsed = Transaction::parse(&parsed_bytes).unwrap();
            assert_eq!(parsed.wtxid(), tx.compute_wtxid().to_byte_array());
        }
    }
    let encoded = serialize(&scenario.refund);
    let mut trailing = encoded.clone();
    trailing.push(0);
    assert_eq!(Transaction::parse(&trailing).unwrap_err(), Error::Malformed);
    assert_eq!(
        Transaction::parse(&encoded[..encoded.len() - 1]).unwrap_err(),
        Error::Malformed
    );
    // A CompactSize of 0xfd that encodes a value below 253.
    let stripped = serialize(&strip(&scenario.refund));
    let mut noncanonical = stripped[..4].to_vec();
    noncanonical.extend([0xfd, 0x01, 0x00]);
    noncanonical.extend(&stripped[5..]);
    assert_eq!(
        Transaction::parse(&noncanonical).unwrap_err(),
        Error::Malformed
    );
    // A witness flag with only empty stacks.
    let mut empty_witness = stripped[..4].to_vec();
    empty_witness.extend([0x00, 0x01]);
    empty_witness.extend(&stripped[4..stripped.len() - 4]);
    empty_witness.push(0);
    empty_witness.extend(&stripped[stripped.len() - 4..]);
    assert_eq!(
        Transaction::parse(&empty_witness).unwrap_err(),
        Error::Malformed
    );
}

#[test]
fn checkpoints_taken_from_a_chain_extend_like_its_tip() {
    let scenario = Scenario::new(COMMITMENT);
    let (headers, tip) = verify(&scenario.chain);
    let chain = HeaderChain::verify(Network::Regtest, genesis(), &headers, hashes()).unwrap();
    for height in [0, 1, 9, 15, 16] {
        let point = chain.point_at(height).unwrap();
        let prefix = &headers[..COMPACT_HEADER_SIZE * height as usize];
        assert_eq!(
            point,
            *HeaderChain::verify(Network::Regtest, genesis(), prefix, hashes())
                .unwrap()
                .tip()
        );
        let rest = &headers[COMPACT_HEADER_SIZE * height as usize..];
        assert_eq!(
            *HeaderChain::verify(Network::Regtest, point, rest, hashes())
                .unwrap()
                .tip(),
            tip
        );
    }
}
