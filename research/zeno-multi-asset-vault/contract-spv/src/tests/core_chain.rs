//! Runs the vault on blocks that Bitcoin Core 32.1 mined and validated.
//! `vault-spv/tests/core_regtest.rs` derives `core-fixture.txt` from them:
//! 101 maturity blocks, the funding at height 102, the CSV refund at 108
//! with six descendants up to 114, and a heavier fork that replaces block
//! 108, reconfirms the same refund at 109 and ends at 120.
use super::*;

const CORE: &str = include_str!("../../core-fixture.txt");
const FUNDING_HEIGHT: usize = 102;
const REFUND_HEIGHT: usize = 108;
/// The first advance stops `MAX_ADVANCE` blocks above the genesis checkpoint.
const FIRST_CHECKPOINT: usize = 48;

fn core(name: &str) -> Vec<u8> {
    unhex(value(CORE, name))
}

fn core_hash(name: &str) -> Hash32 {
    Hash32::new(core(name).try_into().unwrap())
}

fn payout() -> u64 {
    value(CORE, "payout_sats").parse().unwrap()
}

/// The admission arguments for alice's vault.
#[allow(clippy::type_complexity)]
fn admission(
    depositor: L1Address,
    evidence: &[u8],
) -> (u32, L1Address, AssetId, u64, Hash32, Hash32, Hash32, &[u8]) {
    (
        0u32,
        depositor,
        ZNN,
        payout(),
        core_hash("recipient"),
        core_hash("output_key"),
        core_hash("refund_key"),
        evidence,
    )
}

fn register(domain: &mut TestDomain, contract: &Contract) -> U256 {
    let alice = domain.account(0xA1);
    let amount = U256::from(payout());
    let terms = (
        core_hash("funding_txid"),
        0u32,
        payout(),
        core_hash("recipient"),
    );
    domain
        .call_with_deposit(contract, &alice, "register", terms, ZNN, amount)
        .assert_success();
    amount
}

/// Core's maturity blocks put the funding far above the genesis checkpoint,
/// so an advance over the first 100 headers comes first. It would put the
/// checkpoint at 93, seven blocks below the presented tip, but one advance
/// moves it at most 48 blocks, so it stores block 48. Later calls run at the
/// finalization's Momentum, `CHECKPOINT_DELAY`.
fn advance_past_maturity(domain: &mut TestDomain, contract: &Contract) {
    let headers = evidence(&heights(&core("main_headers"), 1, 100), &[]);
    let (proposal, finalization) = advance(domain, contract, &headers, 0);
    report("core advance_checkpoint", headers.len(), &proposal);
    report("core finalize_checkpoint", headers.len(), &finalization);
}

#[test]
fn bitcoin_core_blocks_carry_a_vault_through_a_reorg_to_delivery() {
    let mut domain = domain();
    let contract = deploy(&mut domain);
    let alice = domain.account(0xA1);
    let relayer = domain.account(0xC3);
    let main = core("main_headers");
    let fork = core("fork_headers");
    let txid = core_hash("funding_txid");
    let funding_proof = core("funding_proof");

    advance_past_maturity(&mut domain, &contract);
    // Headers from the genesis checkpoint no longer connect.
    // Records that start below the checkpoint are hashed onto it, so they
    // stand for other blocks, which miss the target.
    let from_genesis = evidence(&heights(&main, 1, 10), &funding_proof);
    domain
        .call_with_deposit(
            &contract,
            &relayer,
            "admit_funding",
            admission(alice.address(), &from_genesis),
            ZNN,
            fee(),
        )
        .assert_error(&bitcoin(INSUFFICIENT_PROOF_OF_WORK));
    let above_93 = evidence(&heights(&main, 94, FUNDING_HEIGHT + 1), &funding_proof);
    domain
        .call_with_deposit(
            &contract,
            &relayer,
            "admit_funding",
            admission(alice.address(), &above_93),
            ZNN,
            fee(),
        )
        .assert_error(&bitcoin(INSUFFICIENT_PROOF_OF_WORK));
    // The funding block and one descendant, above the checkpoint at 48.
    let admit = evidence(
        &heights(&main, FIRST_CHECKPOINT + 1, FUNDING_HEIGHT + 1),
        &funding_proof,
    );
    let receipt = domain.call_with_deposit(
        &contract,
        &relayer,
        "admit_funding",
        admission(alice.address(), &admit),
        ZNN,
        fee(),
    );
    report("core admit_funding", admit.len(), &receipt);
    let amount = register(&mut domain, &contract);
    domain
        .call(
            &contract,
            &alice,
            "authorize",
            (txid, 0u32, ZNN, payout(), core_hash("recipient")),
        )
        .assert_success();

    // The refund at 108 and its six descendants close the payout path, for
    // its owner only: another caller's record could come from a private
    // branch and close it for good.
    let record = evidence(
        &heights(&main, FIRST_CHECKPOINT + 1, REFUND_HEIGHT + 6),
        &core("refund_witness"),
    );
    domain
        .call(
            &contract,
            &relayer,
            "record_bitcoin_refund",
            (txid, 0u32, record.as_slice()),
        )
        .assert_error(&VaultError::UnknownVault);
    let receipt = domain.call(
        &contract,
        &alice,
        "record_bitcoin_refund",
        (txid, 0u32, record.as_slice()),
    );
    report("core record_bitcoin_refund", record.len(), &receipt);
    assert_eq!(
        outpoint_leaf(&mut domain, &contract, 0x0a, txid),
        Some(core_hash("refund_block").to_bytes().to_vec())
    );

    // Core's heavier fork drops block 108, so the anchor goes on hold.
    let revision = outpoint_u64(&mut domain, &contract, 0x0b, txid);
    let hold = evidence(
        &heights(&fork, FIRST_CHECKPOINT + 1, REFUND_HEIGHT + 7),
        &[],
    );
    let receipt = domain.call(
        &contract,
        &relayer,
        "hold_bitcoin_refund",
        (txid, 0u32, revision, hold.as_slice()),
    );
    report("core hold_bitcoin_refund", hold.len(), &receipt);
    let revision = outpoint_u64(&mut domain, &contract, 0x0b, txid);
    let stale = evidence(
        &heights(&main, FIRST_CHECKPOINT + 1, REFUND_HEIGHT + 6),
        &core("refund_proof"),
    );
    domain
        .call(
            &contract,
            &relayer,
            "reanchor_bitcoin_refund",
            (txid, 0u32, revision, stale.as_slice()),
        )
        .assert_error(&bitcoin(STALE_CHAIN));
    // The same signed refund, reconfirmed at 109 with six descendants.
    let reanchor = evidence(
        &heights(&fork, FIRST_CHECKPOINT + 1, REFUND_HEIGHT + 7),
        &core("reconfirmed_proof"),
    );
    let receipt = domain.call(
        &contract,
        &relayer,
        "reanchor_bitcoin_refund",
        (txid, 0u32, revision, reanchor.as_slice()),
    );
    report("core reanchor_bitcoin_refund", reanchor.len(), &receipt);
    let block = core_hash("reanchor_block");
    assert_eq!(
        outpoint_leaf(&mut domain, &contract, 0x0a, txid),
        Some(block.to_bytes().to_vec())
    );

    let revision = outpoint_u64(&mut domain, &contract, 0x0b, txid);
    domain
        .call(
            &contract,
            &alice,
            "claim_refund",
            (txid, 0u32, block, revision),
        )
        .assert_success();
    let claim_input = outpoint_u64(&mut domain, &contract, 0x09, txid);
    at_momentum(&mut domain, CHECKPOINT_DELAY + DELIVERY_DELAY);
    let receipt = domain.call(
        &contract,
        &relayer,
        "approve_refund_delivery",
        (txid, 0u32, claim_input, reanchor.as_slice()),
    );
    report("core approve_refund_delivery", reanchor.len(), &receipt);
    assert_eq!(receipt.outbox.len(), 1);
    assert_eq!(receipt.outbox[0].recipient, alice.address());
    assert_eq!(receipt.outbox[0].asset, ZNN);
    assert_eq!(receipt.outbox[0].amount, amount);
}

#[test]
fn bitcoin_core_blocks_prove_a_vault_below_the_checkpoint() {
    let mut domain = domain();
    let contract = deploy(&mut domain);
    let alice = domain.account(0xA1);
    let relayer = domain.account(0xC3);
    let fork = core("fork_headers");
    let txid = core_hash("funding_txid");
    let funding_proof = core("funding_proof");

    // Two more advances to the fork's tip at 120 store blocks 96 and 113,
    // past the funding and the reconfirmed refund, before anyone proves
    // either.
    advance_past_maturity(&mut domain, &contract);
    let headers = evidence(&heights(&fork, FIRST_CHECKPOINT + 1, 120), &[]);
    advance(&mut domain, &contract, &headers, CHECKPOINT_DELAY);
    let headers = evidence(&heights(&fork, 97, 120), &[]);
    advance(&mut domain, &contract, &headers, 2 * CHECKPOINT_DELAY);
    let recent = evidence(&heights(&fork, 114, 120), &funding_proof);
    domain
        .call_with_deposit(
            &contract,
            &relayer,
            "admit_funding",
            admission(alice.address(), &recent),
            ZNN,
            fee(),
        )
        .assert_error(&bitcoin(BLOCK_NOT_IN_CHAIN));
    let linked = final_evidence(113, &heights(&fork, FUNDING_HEIGHT, 113), &funding_proof);
    let receipt = domain.call_with_deposit(
        &contract,
        &relayer,
        "admit_final_funding",
        admission(alice.address(), &linked),
        ZNN,
        fee(),
    );
    report("core admit_final_funding", linked.len(), &receipt);
    let amount = register(&mut domain, &contract);

    // The main chain's blocks 108 to 113 do not end at the stored block 113.
    let main = core("main_headers");
    let original = final_evidence(
        113,
        &heights(&main, REFUND_HEIGHT, 113),
        &core("refund_witness"),
    );
    domain
        .call(
            &contract,
            &alice,
            "record_final_bitcoin_refund",
            (txid, 0u32, original.as_slice()),
        )
        .assert_error(&bitcoin(UNKNOWN_CHECKPOINT));
    let record = final_evidence(
        113,
        &heights(&fork, REFUND_HEIGHT + 1, 113),
        &core("reconfirmed_witness"),
    );
    let receipt = domain.call(
        &contract,
        &alice,
        "record_final_bitcoin_refund",
        (txid, 0u32, record.as_slice()),
    );
    report("core record_final_bitcoin_refund", record.len(), &receipt);
    let block = core_hash("reanchor_block");
    assert_eq!(
        outpoint_leaf(&mut domain, &contract, 0x0a, txid),
        Some(block.to_bytes().to_vec())
    );

    let revision = outpoint_u64(&mut domain, &contract, 0x0b, txid);
    domain
        .call(
            &contract,
            &alice,
            "claim_refund",
            (txid, 0u32, block, revision),
        )
        .assert_success();
    let claim_input = outpoint_u64(&mut domain, &contract, 0x09, txid);
    let delivery = final_evidence(
        113,
        &heights(&fork, REFUND_HEIGHT + 1, 113),
        &core("reconfirmed_proof"),
    );
    at_momentum(&mut domain, 3 * CHECKPOINT_DELAY + DELIVERY_DELAY);
    let receipt = domain.call(
        &contract,
        &relayer,
        "approve_final_refund_delivery",
        (txid, 0u32, claim_input, delivery.as_slice()),
    );
    report(
        "core approve_final_refund_delivery",
        delivery.len(),
        &receipt,
    );
    assert_eq!(receipt.outbox.len(), 1);
    assert_eq!(receipt.outbox[0].recipient, alice.address());
    assert_eq!(receipt.outbox[0].amount, amount);
}

/// The stored checkpoint hash at `height`, if the vault keeps one. A map
/// key of up to 30 bytes is stored unhashed after its namespace.
fn stored_checkpoint(domain: &mut TestDomain, contract: &Contract, height: u32) -> Option<Vec<u8>> {
    let [a, b, c, d] = height.to_be_bytes();
    domain.storage(contract, &[0x1a, a, b, c, d])
}

#[test]
fn advances_keep_one_checkpoint_hash_per_48_blocks() {
    let mut domain = domain();
    let contract = deploy(&mut domain);
    let alice = domain.account(0xA1);
    let relayer = domain.account(0xC3);
    let main = core("main_headers");
    let fork = core("fork_headers");
    let funding_proof = core("funding_proof");
    let mut now = 0;
    let mut step = |domain: &mut TestDomain, headers: &[u8]| {
        let evidence = evidence(headers, &[]);
        let receipts = advance(domain, &contract, &evidence, now);
        now += CHECKPOINT_DELAY;
        (receipts, evidence.len())
    };

    // Tips at 41, 42 and 43 move the checkpoint to 34, 35 and 36. Each
    // finalization drops the hash before it, so one-block advances do not
    // accumulate storage.
    step(&mut domain, &heights(&main, 1, 41));
    let ((proposal, finalization), size) = step(&mut domain, &heights(&main, 35, 42));
    report("core advance_checkpoint, 1 block", size, &proposal);
    report("core finalize_checkpoint, 1 block", size, &finalization);
    step(&mut domain, &heights(&main, 36, 43));
    for height in [34, 35] {
        assert_eq!(stored_checkpoint(&mut domain, &contract, height), None);
    }
    assert!(stored_checkpoint(&mut domain, &contract, 36).is_some());

    // A tip at 90 moves the checkpoint to 83. The finalization keeps the
    // hash of block 48, the multiple of `MAX_ADVANCE` it passes, and drops
    // block 36's.
    let ((proposal, finalization), size) = step(&mut domain, &heights(&main, 37, 90));
    report("core advance_checkpoint past 48", size, &proposal);
    report("core finalize_checkpoint past 48", size, &finalization);
    assert_eq!(stored_checkpoint(&mut domain, &contract, 36), None);
    for height in [48, 83] {
        assert!(stored_checkpoint(&mut domain, &contract, height).is_some());
    }
    // The fork's tip at 120 then moves it to 113, past block 96.
    step(&mut domain, &heights(&fork, 84, 120));
    assert_eq!(stored_checkpoint(&mut domain, &contract, 83), None);
    for height in [48, 96, 113] {
        assert!(stored_checkpoint(&mut domain, &contract, height).is_some());
    }
    let to_36 = final_evidence(36, &heights(&main, 34, 36), &funding_proof);
    domain
        .call_with_deposit(
            &contract,
            &relayer,
            "admit_final_funding",
            admission(alice.address(), &to_36),
            ZNN,
            fee(),
        )
        .assert_error(&VaultError::UnknownCheckpoint);
    // A link to block 96 reaches its kept hash; the call then fails only
    // because the funding is in block 102, outside the link.
    let to_96 = final_evidence(96, &heights(&main, 92, 96), &funding_proof);
    domain
        .call_with_deposit(
            &contract,
            &relayer,
            "admit_final_funding",
            admission(alice.address(), &to_96),
            ZNN,
            fee(),
        )
        .assert_error(&bitcoin(BLOCK_NOT_IN_CHAIN));
    let linked = final_evidence(113, &heights(&fork, FUNDING_HEIGHT, 113), &funding_proof);
    domain
        .call_with_deposit(
            &contract,
            &relayer,
            "admit_final_funding",
            admission(alice.address(), &linked),
            ZNN,
            fee(),
        )
        .assert_success();
}

#[test]
fn no_proposal_on_a_chain_removes_another() {
    let mut domain = domain();
    let contract = deploy(&mut domain);
    let griefer = domain.account(0xD5);
    let relayer = domain.account(0xC3);
    let main = core("main_headers");
    let call = |domain: &mut TestDomain, account: &Account, method: &str, from: usize, to: usize| {
        domain.call(
            &contract,
            account,
            method,
            (evidence(&heights(&main, from, to), &[]).as_slice(),),
        )
    };
    // A chain cut at block 8 proposes block 1, one block above the
    // checkpoint, however far the node's chain goes on.
    call(&mut domain, &griefer, "advance_checkpoint", 1, 8).assert_success();
    // A longer chain that holds it proposes its block 23 beside it.
    at_momentum(&mut domain, 1);
    let beside = evidence(&heights(&main, 1, 30), &[]);
    let receipt = domain.call(&contract, &relayer, "advance_checkpoint", (beside.as_slice(),));
    report("core advance_checkpoint, beside one", beside.len(), &receipt);
    // One Momentum before block 1's delay ends, a block just above block 23
    // would restart nothing: a proposal must lie at least 8 blocks above
    // the highest one, so the heavier chain to 31 only becomes the best tip.
    // The same chain again is refused, and a shorter one no longer passes
    // fork choice.
    at_momentum(&mut domain, CHECKPOINT_DELAY - 1);
    let waiting = proposed(&mut domain, &contract);
    call(&mut domain, &griefer, "advance_checkpoint", 1, 31).assert_success();
    assert_eq!(proposed(&mut domain, &contract), waiting);
    call(&mut domain, &griefer, "advance_checkpoint", 1, 31)
        .assert_error(&VaultError::CheckpointPending);
    call(&mut domain, &griefer, "advance_checkpoint", 1, 20)
        .assert_error(&bitcoin(STALE_CHAIN));
    // Block 41 lies 18 blocks above it and waits beside both.
    call(&mut domain, &griefer, "advance_checkpoint", 1, 48).assert_success();
    // Block 47 would lie 6 blocks above block 41, but the full move to block
    // 48 may lie closer, and nothing goes above it.
    let waiting = proposed(&mut domain, &contract);
    call(&mut domain, &relayer, "advance_checkpoint", 1, 54).assert_success();
    assert_eq!(proposed(&mut domain, &contract), waiting);
    let full = evidence(&heights(&main, 1, 55), &[]);
    let receipt = domain.call(&contract, &relayer, "advance_checkpoint", (full.as_slice(),));
    report("core advance_checkpoint, full move beside three", full.len(), &receipt);
    assert_eq!(proposed(&mut domain, &contract), 1 | 1 << 22 | 1 << 40 | 1 << 47);
    // Nothing goes above the full move, so its chain again is refused.
    call(&mut domain, &griefer, "advance_checkpoint", 1, 55)
        .assert_error(&VaultError::CheckpointPending);
    // Block 1's delay ends first, and its finalization stores it alone.
    at_momentum(&mut domain, CHECKPOINT_DELAY);
    call(&mut domain, &griefer, "finalize_checkpoint", 1, 55).assert_success();
    assert!(stored_checkpoint(&mut domain, &contract, 1).is_some());
    // Block 23's delay, which ran from Momentum 1, ends next.
    at_momentum(&mut domain, 1 + CHECKPOINT_DELAY);
    let finalize = evidence(&heights(&main, 2, 55), &[]);
    let receipt = domain.call(&contract, &relayer, "finalize_checkpoint", (finalize.as_slice(),));
    report("core finalize_checkpoint, two left waiting", finalize.len(), &receipt);
    assert!(stored_checkpoint(&mut domain, &contract, 23).is_some());
    assert_eq!(stored_checkpoint(&mut domain, &contract, 1), None);
    // Blocks 41 and 48 were proposed at the same Momentum, so the highest
    // whose delay has passed is the full move.
    at_momentum(&mut domain, 2 * CHECKPOINT_DELAY - 2);
    call(&mut domain, &relayer, "finalize_checkpoint", 24, 55)
        .assert_error(&VaultError::CheckpointTooEarly);
    at_momentum(&mut domain, 2 * CHECKPOINT_DELAY - 1);
    call(&mut domain, &relayer, "finalize_checkpoint", 24, 55).assert_success();
    assert_eq!(stored_checkpoint(&mut domain, &contract, 23), None);
    assert!(stored_checkpoint(&mut domain, &contract, 48).is_some());
    call(&mut domain, &relayer, "finalize_checkpoint", 49, 55)
        .assert_error(&VaultError::NoPendingCheckpoint);
}

#[test]
fn at_most_eight_proposals_wait_at_once() {
    let mut domain = domain();
    let contract = deploy(&mut domain);
    let griefer = domain.account(0xD5);
    let main = core("main_headers");
    let call = |domain: &mut TestDomain, method: &str, from: usize, to: usize| {
        domain.call(
            &contract,
            &griefer,
            method,
            (evidence(&heights(&main, from, to), &[]).as_slice(),),
        )
    };
    // Blocks 1 to 46, nine apart and one per Momentum, then the full move to
    // block 48, which lies only 2 above block 46.
    for (momentum, height) in [1usize, 10, 19, 28, 37, 46].into_iter().enumerate() {
        at_momentum(&mut domain, momentum as u64);
        call(&mut domain, "advance_checkpoint", 1, height + 7).assert_success();
    }
    at_momentum(&mut domain, 6);
    call(&mut domain, "advance_checkpoint", 1, 55).assert_success();
    assert_eq!(proposed(&mut domain, &contract).count_ones(), 7);
    // From Momentum 30 on, one delay ends per Momentum. Each finalization
    // passes the lowest proposal, and the full move's short gap stays, so
    // proposing a block 8 above the highest and the new full move would add
    // one proposal each time. Once seven wait, only the full move is taken.
    let mut base = 0;
    let mut tip = 55;
    let mut most = 0;
    for (round, lowest) in [1usize, 10, 19, 28, 37, 46].into_iter().enumerate() {
        at_momentum(&mut domain, CHECKPOINT_DELAY + round as u64);
        call(&mut domain, "finalize_checkpoint", base + 1, tip).assert_success();
        assert!(stored_checkpoint(&mut domain, &contract, lowest as u32).is_some());
        assert_eq!(proposal_leaves(&mut domain, &contract, lowest as u32), (false, false));
        base = lowest;
        let bits = proposed(&mut domain, &contract);
        let top = base + 64 - bits.leading_zeros() as usize;
        let full = base + 48;
        if full - top > 8 {
            tip = top + 8 + 7;
            call(&mut domain, "advance_checkpoint", base + 1, tip).assert_success();
            let taken = proposed(&mut domain, &contract) != bits;
            assert_eq!(taken, bits.count_ones() < 7);
        }
        tip = full + 7;
        call(&mut domain, "advance_checkpoint", base + 1, tip).assert_success();
        let bits = proposed(&mut domain, &contract);
        assert_ne!(bits & 1 << 47, 0);
        most = most.max(bits.count_ones());
    }
    assert_eq!((base, most), (46, 8));
    let waiting = [48, 49, 57, 58, 67, 76, 85, 94];
    let bits = proposed(&mut domain, &contract);
    assert_eq!(
        bits,
        waiting.iter().fold(0, |bits, height| bits | 1 << (height - 47))
    );
    // Once every delay has passed, one finalization passes all eight and
    // removes their leaves.
    at_momentum(&mut domain, 3 * CHECKPOINT_DELAY);
    let all = evidence(&heights(&main, 47, tip), &[]);
    let receipt = domain.call(&contract, &griefer, "finalize_checkpoint", (all.as_slice(),));
    report("core finalize_checkpoint, passing eight", all.len(), &receipt);
    receipt.assert_success();
    assert!(stored_checkpoint(&mut domain, &contract, 94).is_some());
    assert_eq!(proposed(&mut domain, &contract), 0);
    for height in waiting {
        assert_eq!(proposal_leaves(&mut domain, &contract, height), (false, false));
    }
}

#[test]
fn a_tie_at_the_edge_cannot_deliver_as_the_checkpoint_moves() {
    // A miner's branch holds the refund at 108, which the public chain
    // leaves out, and ties the public chain at the edge, where the vault
    // delivers nothing. A move of the checkpoint lets a call reach higher,
    // so a delivery from evidence above the checkpoint waits `MOVE_DELAY`
    // Momentums after it, for relayers to present the public chain.
    let mut domain = domain();
    domain.set_plasma_limit(LONG_CALL);
    let edge = FIRST_CHECKPOINT + REACH;
    let contract = deploy(&mut domain);
    let alice = domain.account(0xA1);
    let miner = domain.account(0xD4);
    let relayer = domain.account(0xC3);
    let main = core("main_headers");
    let txid = core_hash("funding_txid");
    advance_past_maturity(&mut domain, &contract);
    let admit = evidence(
        &heights(&main, FIRST_CHECKPOINT + 1, FUNDING_HEIGHT + 1),
        &core("funding_proof"),
    );
    domain
        .call_with_deposit(&contract, &relayer, "admit_funding", admission(alice.address(), &admit), ZNN, fee())
        .assert_success();
    register(&mut domain, &contract);
    let private = extend(&heights(&main, 1, REFUND_HEIGHT + 6), (edge - REFUND_HEIGHT - 6) as u32);
    let public = fork(&heights(&main, 1, REFUND_HEIGHT - 1), (edge + 5 - REFUND_HEIGHT) as u32);
    let record = evidence(
        &heights(&main, FIRST_CHECKPOINT + 1, REFUND_HEIGHT + 6),
        &core("refund_witness"),
    );
    domain
        .call(&contract, &alice, "record_bitcoin_refund", (txid, 0u32, record.as_slice()))
        .assert_success();
    let revision = outpoint_u64(&mut domain, &contract, 0x0b, txid);
    domain
        .call(&contract, &alice, "claim_refund", (txid, 0u32, core_hash("refund_block"), revision))
        .assert_success();
    let claim_input = outpoint_u64(&mut domain, &contract, 0x09, txid);
    let call = |domain: &mut TestDomain, account: &Account, method: &str, headers: &[u8]| {
        let evidence = evidence(headers, &[]);
        domain.call(&contract, account, method, (evidence.as_slice(),))
    };
    // Block 96, the full move, which both chains hold, waits, and the
    // miner's tip ties the public chain at the edge.
    call(&mut domain, &miner, "advance_checkpoint", &heights(&private, 49, 114)).assert_success();
    assert_eq!(proposed(&mut domain, &contract), 1 << 47);
    call(&mut domain, &miner, "advance_checkpoint", &heights(&private, 49, edge)).assert_success();
    call(&mut domain, &relayer, "advance_checkpoint", &heights(&public, 49, edge))
        .assert_error(&bitcoin(EQUAL_WORK_FORK));
    // Once both delays have passed, the vault still delivers nothing at the
    // edge.
    let moved = CHECKPOINT_DELAY + DELIVERY_DELAY;
    at_momentum(&mut domain, moved);
    let tied = evidence(&heights(&private, 49, edge), &core("refund_proof"));
    domain
        .call(&contract, &miner, "approve_refund_delivery", (txid, 0u32, claim_input, tied.as_slice()))
        .assert_error(&VaultError::DeliveryAtEdge);
    // The miner finalizes block 96 over the same headers, which starts no
    // second delay. Its delivery is then below the edge, but waits.
    call(&mut domain, &miner, "finalize_checkpoint", &heights(&private, 49, edge)).assert_success();
    let delivery = evidence(&heights(&private, 97, edge), &core("refund_proof"));
    let deliver = |domain: &mut TestDomain| {
        domain.call(
            &contract,
            &miner,
            "approve_refund_delivery",
            (txid, 0u32, claim_input, delivery.as_slice()),
        )
    };
    deliver(&mut domain).assert_error(&VaultError::CheckpointJustMoved);
    // Within the wait a call reaches 48 blocks higher, and the public chain
    // outweighs the miner's tip.
    at_momentum(&mut domain, moved + MOVE_DELAY - 1);
    deliver(&mut domain).assert_error(&VaultError::CheckpointJustMoved);
    call(&mut domain, &relayer, "advance_checkpoint", &heights(&public, 97, edge + 4)).assert_success();
    at_momentum(&mut domain, moved + MOVE_DELAY);
    deliver(&mut domain).assert_error(&bitcoin(STALE_CHAIN));
}

#[test]
fn a_delivery_takes_one_header_fewer_than_a_call() {
    // The public chain holds the refund at 108 and has run on to the edge.
    // The vault delivers nothing over as many headers as a call carries, but
    // an owner whose checkpoint lags that far can deliver over one fewer.
    let mut domain = domain();
    domain.set_plasma_limit(LONG_CALL);
    let edge = FIRST_CHECKPOINT + REACH;
    let contract = deploy(&mut domain);
    let alice = domain.account(0xA1);
    let relayer = domain.account(0xC3);
    let main = core("main_headers");
    let txid = core_hash("funding_txid");
    advance_past_maturity(&mut domain, &contract);
    let admit = evidence(
        &heights(&main, FIRST_CHECKPOINT + 1, FUNDING_HEIGHT + 1),
        &core("funding_proof"),
    );
    domain
        .call_with_deposit(&contract, &relayer, "admit_funding", admission(alice.address(), &admit), ZNN, fee())
        .assert_success();
    register(&mut domain, &contract);
    let record = evidence(
        &heights(&main, FIRST_CHECKPOINT + 1, REFUND_HEIGHT + 6),
        &core("refund_witness"),
    );
    domain
        .call(&contract, &alice, "record_bitcoin_refund", (txid, 0u32, record.as_slice()))
        .assert_success();
    let revision = outpoint_u64(&mut domain, &contract, 0x0b, txid);
    domain
        .call(&contract, &alice, "claim_refund", (txid, 0u32, core_hash("refund_block"), revision))
        .assert_success();
    let claim_input = outpoint_u64(&mut domain, &contract, 0x09, txid);
    let public = extend(&heights(&main, 1, REFUND_HEIGHT + 6), (edge - REFUND_HEIGHT - 6) as u32);
    at_momentum(&mut domain, CHECKPOINT_DELAY + DELIVERY_DELAY);
    let deliver = |domain: &mut TestDomain, tip: usize| {
        let evidence = evidence(&heights(&public, FIRST_CHECKPOINT + 1, tip), &core("refund_proof"));
        let terms = (txid, 0u32, claim_input, evidence.as_slice());
        (domain.call(&contract, &relayer, "approve_refund_delivery", terms), evidence.len())
    };
    deliver(&mut domain, edge).0.assert_error(&VaultError::DeliveryAtEdge);
    let (receipt, bytes) = deliver(&mut domain, edge - 1);
    report("core approve_refund_delivery, 369 headers", bytes, &receipt);
}

#[test]
fn a_claim_on_an_overtaken_branch_waits_a_whole_delay_once_it_returns() {
    // A miner's branch holds the refund at 108, which the public chain
    // leaves out. A relayer presents the heavier public chain once after the
    // claim and then stays quiet. Outweighing that tip later is not enough:
    // a delivery from evidence above the checkpoint waits `DELIVERY_DELAY`
    // after the best tip last moved to a chain without the one before, so
    // the branch must stay heavier than every chain presented for a whole
    // delay, as after the claim.
    let mut domain = domain();
    let contract = deploy(&mut domain);
    let alice = domain.account(0xA1);
    let miner = domain.account(0xD4);
    let relayer = domain.account(0xC3);
    let main = core("main_headers");
    let txid = core_hash("funding_txid");
    advance_past_maturity(&mut domain, &contract);
    let admit = evidence(
        &heights(&main, FIRST_CHECKPOINT + 1, FUNDING_HEIGHT + 1),
        &core("funding_proof"),
    );
    domain
        .call_with_deposit(
            &contract,
            &relayer,
            "admit_funding",
            admission(alice.address(), &admit),
            ZNN,
            fee(),
        )
        .assert_success();
    register(&mut domain, &contract);
    let private = extend(&heights(&main, 1, REFUND_HEIGHT + 6), 30);
    let public = fork(&heights(&main, 1, REFUND_HEIGHT - 1), 30);
    let record = evidence(
        &heights(&main, FIRST_CHECKPOINT + 1, REFUND_HEIGHT + 6),
        &core("refund_witness"),
    );
    domain
        .call(
            &contract,
            &alice,
            "record_bitcoin_refund",
            (txid, 0u32, record.as_slice()),
        )
        .assert_success();
    let revision = outpoint_u64(&mut domain, &contract, 0x0b, txid);
    let claim = |domain: &mut TestDomain| {
        let terms = (txid, 0u32, core_hash("refund_block"), revision);
        domain.call(&contract, &alice, "claim_refund", terms).assert_success();
    };
    claim(&mut domain);
    let claimed = CHECKPOINT_DELAY;
    let present = |domain: &mut TestDomain, account: &Account, chain: &[u8], tip: usize| {
        let evidence = evidence(&heights(chain, FIRST_CHECKPOINT + 1, tip), &[]);
        domain.call(
            &contract,
            account,
            "advance_checkpoint",
            (evidence.as_slice(),),
        )
    };
    let deliver = |domain: &mut TestDomain, tip: usize| {
        let delivery = evidence(
            &heights(&private, FIRST_CHECKPOINT + 1, tip),
            &core("refund_proof"),
        );
        let claim_input = outpoint_u64(domain, &contract, 0x09, txid);
        domain.call(
            &contract,
            &miner,
            "approve_refund_delivery",
            (txid, 0u32, claim_input, delivery.as_slice()),
        )
    };
    // The relayer's chain outweighs the miner's tip and drops the refund.
    at_momentum(&mut domain, claimed + 1);
    present(&mut domain, &relayer, &public, REFUND_HEIGHT + 8).assert_success();
    // Once the claim's delay has passed, the miner's branch outweighs that
    // tip but has not been the best tip for a delay.
    at_momentum(&mut domain, claimed + DELIVERY_DELAY);
    deliver(&mut domain, REFUND_HEIGHT + 10).assert_error(&VaultError::ChainJustReorganized);
    // Presenting the branch starts that delay, and the relayer answers
    // within it. The first claim has expired by then, and the owner makes
    // another.
    let claimed = claimed + CLAIM_LIFE;
    at_momentum(&mut domain, claimed);
    claim(&mut domain);
    let returned = claimed + 1;
    at_momentum(&mut domain, returned);
    present(&mut domain, &miner, &private, REFUND_HEIGHT + 10).assert_success();
    at_momentum(&mut domain, returned + DELIVERY_DELAY - 1);
    deliver(&mut domain, REFUND_HEIGHT + 10).assert_error(&VaultError::ChainJustReorganized);
    present(&mut domain, &relayer, &public, REFUND_HEIGHT + 12).assert_success();
    at_momentum(&mut domain, returned + DELIVERY_DELAY);
    deliver(&mut domain, REFUND_HEIGHT + 10).assert_error(&bitcoin(STALE_CHAIN));
    // A branch that stays the best tip for a whole delay, with no relayer
    // answering, delivers: that delay is what relayers must cover.
    let claimed = claimed + CLAIM_LIFE;
    at_momentum(&mut domain, claimed);
    claim(&mut domain);
    let again = claimed + 1;
    at_momentum(&mut domain, again);
    present(&mut domain, &miner, &private, REFUND_HEIGHT + 14).assert_success();
    at_momentum(&mut domain, again + DELIVERY_DELAY - 1);
    deliver(&mut domain, REFUND_HEIGHT + 14).assert_error(&VaultError::ChainJustReorganized);
    at_momentum(&mut domain, again + DELIVERY_DELAY);
    deliver(&mut domain, REFUND_HEIGHT + 14).assert_success();
}

#[test]
fn a_recent_delivery_proves_the_refund_in_its_anchor() {
    // The refund recorded at 108 also confirms at 109 on Core's heavier
    // fork, which a relayer presents without a hold. A block mined later on
    // the best tip could hold the same refund just as well, so a recent
    // delivery must prove the claim's anchor. A refund that a
    // reorganization moved is held, re-anchored and claimed again first.
    let mut domain = domain();
    let contract = deploy(&mut domain);
    let alice = domain.account(0xA1);
    let relayer = domain.account(0xC3);
    let main = core("main_headers");
    let fork = core("fork_headers");
    let txid = core_hash("funding_txid");
    advance_past_maturity(&mut domain, &contract);
    let admit = evidence(
        &heights(&main, FIRST_CHECKPOINT + 1, FUNDING_HEIGHT + 1),
        &core("funding_proof"),
    );
    domain
        .call_with_deposit(&contract, &relayer, "admit_funding", admission(alice.address(), &admit), ZNN, fee())
        .assert_success();
    register(&mut domain, &contract);
    let record = evidence(
        &heights(&main, FIRST_CHECKPOINT + 1, REFUND_HEIGHT + 6),
        &core("refund_witness"),
    );
    domain
        .call(&contract, &alice, "record_bitcoin_refund", (txid, 0u32, record.as_slice()))
        .assert_success();
    let revision = outpoint_u64(&mut domain, &contract, 0x0b, txid);
    domain
        .call(&contract, &alice, "claim_refund", (txid, 0u32, core_hash("refund_block"), revision))
        .assert_success();
    let claim_input = outpoint_u64(&mut domain, &contract, 0x09, txid);
    let presented = CHECKPOINT_DELAY + 1;
    at_momentum(&mut domain, presented);
    let heavier = evidence(&heights(&fork, FIRST_CHECKPOINT + 1, REFUND_HEIGHT + 7), &[]);
    domain
        .call(&contract, &relayer, "advance_checkpoint", (heavier.as_slice(),))
        .assert_success();
    let reconfirmed = evidence(
        &heights(&fork, FIRST_CHECKPOINT + 1, REFUND_HEIGHT + 7),
        &core("reconfirmed_proof"),
    );
    let deliver = |domain: &mut TestDomain, claim_input: u64| {
        domain.call(
            &contract,
            &alice,
            "approve_refund_delivery",
            (txid, 0u32, claim_input, reconfirmed.as_slice()),
        )
    };
    at_momentum(&mut domain, presented + DELIVERY_DELAY);
    deliver(&mut domain, claim_input).assert_error(&VaultError::RefundAnchorMismatch);
    // The hold cancels the claim, and the re-anchored refund is claimed
    // again and waits a whole delay.
    domain
        .call(&contract, &relayer, "hold_bitcoin_refund", (txid, 0u32, revision, heavier.as_slice()))
        .assert_success();
    let revision = outpoint_u64(&mut domain, &contract, 0x0b, txid);
    domain
        .call(
            &contract,
            &relayer,
            "reanchor_bitcoin_refund",
            (txid, 0u32, revision, reconfirmed.as_slice()),
        )
        .assert_success();
    let revision = outpoint_u64(&mut domain, &contract, 0x0b, txid);
    domain
        .call(&contract, &alice, "claim_refund", (txid, 0u32, core_hash("reanchor_block"), revision))
        .assert_success();
    let claim_input = outpoint_u64(&mut domain, &contract, 0x09, txid);
    at_momentum(&mut domain, presented + 2 * DELIVERY_DELAY - 1);
    deliver(&mut domain, claim_input).assert_error(&VaultError::DeliveryTooEarly);
    at_momentum(&mut domain, presented + 2 * DELIVERY_DELAY);
    deliver(&mut domain, claim_input).assert_success();
}

#[test]
fn a_drained_quota_still_takes_a_presented_chain() {
    // The depositor's branch holds the refund at 108, which the public chain
    // leaves out. With the quota used up, presenting the public chain writes
    // no new leaf, and an advance over it proposes from the reserve. Anyone
    // may buy quota, so the depositor buys what its delivery writes, but the
    // public chain is the best tip by then.
    let mut domain = domain();
    let contract = deploy(&mut domain);
    let alice = domain.account(0xA1);
    let relayer = domain.account(0xC3);
    let main = core("main_headers");
    let txid = core_hash("funding_txid");
    advance_past_maturity(&mut domain, &contract);
    // The first best tip wrote the leaf that a reorganization updates.
    assert_eq!(domain.storage(&contract, &[0x20]), Some(0u64.to_be_bytes().to_vec()));
    let admit = evidence(
        &heights(&main, FIRST_CHECKPOINT + 1, FUNDING_HEIGHT + 1),
        &core("funding_proof"),
    );
    domain
        .call_with_deposit(&contract, &relayer, "admit_funding", admission(alice.address(), &admit), ZNN, fee())
        .assert_success();
    register(&mut domain, &contract);
    let record = evidence(
        &heights(&main, FIRST_CHECKPOINT + 1, REFUND_HEIGHT + 6),
        &core("refund_witness"),
    );
    domain
        .call(&contract, &alice, "record_bitcoin_refund", (txid, 0u32, record.as_slice()))
        .assert_success();
    let revision = outpoint_u64(&mut domain, &contract, 0x0b, txid);
    domain
        .call(&contract, &alice, "claim_refund", (txid, 0u32, core_hash("refund_block"), revision))
        .assert_success();
    let claim_input = outpoint_u64(&mut domain, &contract, 0x09, txid);
    drain_quota(&mut domain, &contract);

    at_momentum(&mut domain, CHECKPOINT_DELAY + 1);
    let public = fork(&heights(&main, 1, REFUND_HEIGHT - 1), 30);
    let answer = evidence(&heights(&public, FIRST_CHECKPOINT + 1, REFUND_HEIGHT + 8), &[]);
    let receipt = domain.call(&contract, &relayer, "present_chain", (answer.as_slice(),));
    report("core present_chain", answer.len(), &receipt);
    assert_eq!(quota_left(&mut domain, &contract), 0);
    assert_eq!(proposed(&mut domain, &contract), 0);
    domain
        .call(&contract, &relayer, "present_chain", (answer.as_slice(),))
        .assert_error(&VaultError::KnownTip);
    // The first proposal takes the reserve's leaves.
    domain
        .call(&contract, &relayer, "advance_checkpoint", (answer.as_slice(),))
        .assert_success();
    assert_eq!(quota_left(&mut domain, &contract), 0);
    assert_eq!(proposed(&mut domain, &contract), 1 << 47);
    assert_eq!(domain.storage(&contract, &[0x22]), None);

    at_momentum(&mut domain, CHECKPOINT_DELAY + DELIVERY_DELAY);
    domain.buy_storage(&contract, &alice, 264).assert_success();
    let delivery = evidence(
        &heights(&main, FIRST_CHECKPOINT + 1, REFUND_HEIGHT + 6),
        &core("refund_proof"),
    );
    domain
        .call(
            &contract,
            &alice,
            "approve_refund_delivery",
            (txid, 0u32, claim_input, delivery.as_slice()),
        )
        .assert_error(&bitcoin(STALE_CHAIN));
}

/// The vault at checkpoint 48 with alice's vault admitted and registered,
/// its best tip at main's block 103, no proposal waiting, and its quota
/// used up.
fn stalled(domain: &mut TestDomain) -> Contract {
    domain.set_plasma_limit(LONG_CALL);
    let contract = deploy(domain);
    let alice = domain.account(0xA1);
    let relayer = domain.account(0xC3);
    let main = core("main_headers");
    advance_past_maturity(domain, &contract);
    let admit = evidence(
        &heights(&main, FIRST_CHECKPOINT + 1, FUNDING_HEIGHT + 1),
        &core("funding_proof"),
    );
    domain
        .call_with_deposit(&contract, &relayer, "admit_funding", admission(alice.address(), &admit), ZNN, fee())
        .assert_success();
    register(domain, &contract);
    assert_eq!(proposed(domain, &contract), 0);
    drain_to(domain, &contract, 0, 1);
    contract
}

#[test]
fn a_drained_quota_past_the_edge_still_takes_the_public_chain() {
    // The public chain, which leaves the refund out, runs to 382, more than
    // `EDGE` blocks above the stalled checkpoint at 48. The depositor's
    // branch, main up to 114, outweighs the stale best tip at 103, and the
    // depositor buys only what its own record, claim and delivery write.
    // Presenting the public chain proposes the full move at the edge, which
    // takes the reserve's leaves, so the answer lands with no quota left and
    // the branch cannot deliver.
    let mut domain = domain();
    let contract = stalled(&mut domain);
    let alice = domain.account(0xA1);
    let relayer = domain.account(0xC3);
    let main = core("main_headers");
    let txid = core_hash("funding_txid");
    let public = fork(&heights(&main, 1, REFUND_HEIGHT - 1), 275);
    assert_eq!(public.len() / 80, 382);
    domain.buy_storage(&contract, &alice, 2_048).assert_success();
    let record = evidence(
        &heights(&main, FIRST_CHECKPOINT + 1, REFUND_HEIGHT + 6),
        &core("refund_witness"),
    );
    domain
        .call(&contract, &alice, "record_bitcoin_refund", (txid, 0u32, record.as_slice()))
        .assert_success();
    let revision = outpoint_u64(&mut domain, &contract, 0x0b, txid);
    domain
        .call(&contract, &alice, "claim_refund", (txid, 0u32, core_hash("refund_block"), revision))
        .assert_success();
    let claim_input = outpoint_u64(&mut domain, &contract, 0x09, txid);
    drain_to(&mut domain, &contract, 0, 2);
    assert_eq!(proposed(&mut domain, &contract), 0);

    at_momentum(&mut domain, CHECKPOINT_DELAY + 1);
    let answer = evidence(&heights(&public, FIRST_CHECKPOINT + 1, 382), &[]);
    let receipt = domain.call(&contract, &relayer, "present_chain", (answer.as_slice(),));
    report("core present_chain at the edge", answer.len(), &receipt);
    assert_eq!(quota_left(&mut domain, &contract), 0);
    assert_eq!(proposed(&mut domain, &contract), 1 << 47);

    at_momentum(&mut domain, CHECKPOINT_DELAY + DELIVERY_DELAY);
    domain.buy_storage(&contract, &alice, 512).assert_success();
    let delivery = evidence(
        &heights(&main, FIRST_CHECKPOINT + 1, REFUND_HEIGHT + 6),
        &core("refund_proof"),
    );
    domain
        .call(
            &contract,
            &alice,
            "approve_refund_delivery",
            (txid, 0u32, claim_input, delivery.as_slice()),
        )
        .assert_error(&bitcoin(STALE_CHAIN));
}

#[test]
fn each_call_needs_the_quota_that_the_relayer_counts() {
    // The quota that `spv-relayer.ts` counts for each call. The first call
    // records the best tip and the reserve, and its proposal takes the
    // reserve. A proposal beside a waiting one writes its hash and
    // Momentum. The first finalization stores the checkpoint's leaves; a
    // later one that empties the list writes the reserve back as it frees
    // the last proposal, and one that passes a multiple of 48 keeps its hash.
    let mut domain = domain();
    let contract = deploy(&mut domain);
    let relayer = domain.account(0xC3);
    let main = core("main_headers");
    let mut left = quota_left(&mut domain, &contract);
    let mut used = |domain: &mut TestDomain| {
        let now = quota_left(domain, &contract);
        let delta = left as i64 - now as i64;
        left = now;
        delta
    };
    let first = evidence(&heights(&main, 1, 8), &[]);
    domain.call(&contract, &relayer, "advance_checkpoint", (first.as_slice(),)).assert_success();
    assert_eq!(used(&mut domain), FIRST_TIP_QUOTA);
    at_momentum(&mut domain, 1);
    let longer = evidence(&heights(&main, 1, 30), &[]);
    domain.call(&contract, &relayer, "advance_checkpoint", (longer.as_slice(),)).assert_success();
    assert_eq!(proposed(&mut domain, &contract), 1 | 1 << 22);
    assert_eq!(used(&mut domain), PROPOSAL_QUOTA);
    at_momentum(&mut domain, CHECKPOINT_DELAY);
    domain.call(&contract, &relayer, "finalize_checkpoint", (longer.as_slice(),)).assert_success();
    // Block 1's hash and the checkpoint's other leaves, less block 1's
    // proposal; block 23 still waits.
    assert_eq!(used(&mut domain), CHECKPOINT_HASH_QUOTA + FIRST_CHECKPOINT_QUOTA - PROPOSAL_QUOTA);
    at_momentum(&mut domain, CHECKPOINT_DELAY + 1);
    let above_1 = evidence(&heights(&main, 2, 30), &[]);
    domain.call(&contract, &relayer, "finalize_checkpoint", (above_1.as_slice(),)).assert_success();
    assert_eq!(proposed(&mut domain, &contract), 0);
    assert_eq!(used(&mut domain), 0);
    // From block 23 the next proposal, block 53, takes the reserve again, and
    // its finalization keeps block 48's hash.
    let past_48 = evidence(&heights(&main, 24, 60), &[]);
    domain.call(&contract, &relayer, "advance_checkpoint", (past_48.as_slice(),)).assert_success();
    assert_eq!(proposed(&mut domain, &contract), 1 << 29);
    assert_eq!(used(&mut domain), 0);
    at_momentum(&mut domain, 2 * CHECKPOINT_DELAY + 1);
    domain.call(&contract, &relayer, "finalize_checkpoint", (past_48.as_slice(),)).assert_success();
    assert_eq!(used(&mut domain), CHECKPOINT_HASH_QUOTA);
}
