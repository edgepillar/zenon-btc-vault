use zeno_contract::Hash32;
use zeno_testing::{Account, AssetId, Contract, Outbox, TestDomain, U256, sha3_256};

use crate::vault::VaultError;
use crate::{QSR, ZNN};

fn seed_admission(
    domain: &mut TestDomain,
    contract: &Contract,
    depositor: &Account,
    asset: AssetId,
    (txid, vout, sats, recipient): (Hash32, u32, u64, Hash32),
) {
    // The SDK harness uses synthetic accounts. The isolated handoff runs
    // the actual admission method with the pinned devnet registrar.
    let txid = txid.to_bytes();
    let vout = vout.to_be_bytes();
    let owner = depositor.caller().to_bytes();
    let outpoint_key = sha3_256(&[&[0x05], &txid, &vout]);
    domain.set_storage(contract, &outpoint_key, Some(&owner));
    let address_key = sha3_256(&[&[0x07], &txid, &vout]);
    domain.set_storage(contract, &address_key, Some(&depositor.address().to_bytes()));
    let values: [(u8, &[u8]); 3] = [
        (0x01, &asset.to_bytes()),
        (0x02, &sats.to_be_bytes()),
        (0x03, &recipient.to_bytes()),
    ];
    for (selector, value) in values {
        let key = sha3_256(&[&[selector], &owner, &txid, &vout]);
        domain.set_storage(contract, &key, Some(value));
    }
}

#[test]
fn two_vaults_authorize_only_their_recorded_terms_once() {
    let mut domain = TestDomain::new();
    let alice = domain.account(0xA1);
    let bob = domain.account(0xB2);
    let contract = domain.deploy_immutable("multi_asset_vault", &alice);
    domain.buy_storage(&contract, &alice, 16_384).assert_success();

    let asset_a = ZNN;
    let asset_b = QSR;
    let txid = Hash32::new([3; 32]);
    let recipient_a = Hash32::new([4; 32]);
    let recipient_b = Hash32::new([5; 32]);
    let sats_a = 1_000u64;
    let sats_b = 2_000u64;

    let first = (txid, 0u32, sats_a, recipient_a);
    let second = (txid, 1u32, sats_b, recipient_b);
    domain
        .call(&contract, &alice, "register", first)
        .assert_error(&VaultError::MissingDeposit);
    domain
        .call_with_deposit(&contract, &alice, "register", first, asset_a, U256::from(sats_b))
        .assert_error(&VaultError::DepositAmountMismatch);
    let unsupported = AssetId::from_zts([7; 10]);
    let refused = domain.call_with_deposit(
        &contract,
        &alice,
        "register",
        first,
        unsupported,
        U256::from(sats_a),
    );
    refused.assert_error(&VaultError::UnsupportedAsset);
    assert_eq!(refused.claimed_deposit, U256::ZERO);
    assert_eq!(
        refused.outbox,
        [Outbox {
            source_contract: [0; 32],
            recipient: alice.address(),
            asset: unsupported,
            amount: U256::from(sats_a),
        }]
    );
    domain
        .call(&contract, &alice, "authorize", (txid, 0u32, asset_a, sats_a, recipient_a))
        .assert_error(&VaultError::UnknownVault);
    domain
        .call(
            &contract, &bob, "admit_funding",
            (txid, 0u32, bob.address(), asset_a, sats_a, recipient_a),
        )
        .assert_error(&VaultError::UnauthorizedRegistrar);
    domain
        .call_with_deposit(&contract, &alice, "register", first, asset_a, U256::from(sats_a))
        .assert_error(&VaultError::FundingNotAdmitted);

    seed_admission(&mut domain, &contract, &alice, asset_a, first);
    seed_admission(&mut domain, &contract, &bob, asset_b, second);
    domain
        .call(&contract, &alice, "authorize", (txid, 0u32, asset_a, sats_a, recipient_a))
        .assert_error(&VaultError::UnknownVault);
    let foreign = domain.call_with_deposit(
        &contract, &bob, "register", first, asset_a, U256::from(sats_a),
    );
    foreign.assert_error(&VaultError::FundingTermsMismatch);
    assert_eq!(foreign.claimed_deposit, U256::ZERO);
    assert_eq!(
        foreign.outbox,
        [Outbox {
            source_contract: [0; 32],
            recipient: bob.address(),
            asset: asset_a,
            amount: U256::from(sats_a),
        }]
    );
    domain
        .call_with_deposit(&contract, &alice, "register", first, asset_b, U256::from(sats_a))
        .assert_error(&VaultError::FundingTermsMismatch);
    for (owner, terms, asset, sats) in [
        (&alice, first, asset_a, sats_a),
        (&bob, second, asset_b, sats_b),
    ] {
        let amount = U256::from(sats);
        let receipt = domain.call_with_deposit(&contract, owner, "register", terms, asset, amount);
        receipt.assert_success();
        assert_eq!(receipt.claimed_deposit, amount);
        assert!(receipt.outbox.is_empty());
    }
    domain
        .call_with_deposit(&contract, &alice, "register", first, asset_b, U256::from(sats_a))
        .assert_error(&VaultError::AlreadyRegistered);

    let authorize_a = (txid, 0u32, asset_a, sats_a, recipient_a);
    let authorize_b = (txid, 1u32, asset_b, sats_b, recipient_b);
    for (caller, foreign) in [(&alice, authorize_b), (&bob, authorize_a)] {
        domain
            .call(&contract, caller, "authorize", foreign)
            .assert_error(&VaultError::UnknownVault);
    }
    domain
        .call(
            &contract,
            &alice,
            "authorize",
            (Hash32::new([6; 32]), 0u32, asset_a, sats_a, recipient_a),
        )
        .assert_error(&VaultError::UnknownVault);
    for altered in [
        (txid, 0u32, asset_b, sats_a, recipient_a),
        (txid, 0u32, asset_a, sats_b, recipient_a),
        (txid, 0u32, asset_a, sats_a, recipient_b),
    ] {
        domain
            .call(&contract, &alice, "authorize", altered)
            .assert_error(&VaultError::TargetMismatch);
    }

    for (owner, terms) in [(&alice, authorize_a), (&bob, authorize_b)] {
        let receipt = domain.call(&contract, owner, "authorize", terms);
        receipt.assert_success();
        assert_eq!(receipt.claimed_deposit, U256::ZERO);
        assert!(receipt.outbox.is_empty());
        let key = sha3_256(&[
            &[0x04],
            &owner.caller().to_bytes(),
            &terms.0.to_bytes(),
            &terms.1.to_be_bytes(),
        ]);
        let path = contract.leaf_path(&key);
        assert!(receipt.state_diff.iter().any(|write| {
            write.path == path && write.value.as_ref().is_some_and(|value| value.len() == 8)
        }));
        domain
            .call(&contract, owner, "authorize", terms)
            .assert_error(&VaultError::AlreadyAuthorized);
    }
}

#[test]
fn a_refunded_vault_returns_its_registered_deposit_once() {
    let mut domain = TestDomain::new();
    let owner = domain.account(0xA1);
    let foreign = domain.account(0xB2);
    let contract = domain.deploy_immutable("multi_asset_vault", &owner);
    domain.buy_storage(&contract, &owner, 16_384).assert_success();

    let outpoint = (Hash32::new([3; 32]), 1u32);
    let recipient = Hash32::new([4; 32]);
    let refund_txid = Hash32::new([6; 32]);
    let original_block = Hash32::new([9; 32]);
    let replacement_block = Hash32::new([10; 32]);
    let original_claim = (outpoint.0, outpoint.1, original_block, 42u64);
    let sats = 1_500u64;
    let amount = U256::from(sats);
    let terms = (outpoint.0, outpoint.1, sats, recipient);
    let authorization = (outpoint.0, outpoint.1, ZNN, sats, recipient);
    seed_admission(&mut domain, &contract, &owner, ZNN, terms);
    domain
        .call_with_deposit(&contract, &owner, "register", terms, ZNN, amount)
        .assert_success();
    domain
        .call(&contract, &owner, "authorize", authorization)
        .assert_success();
    domain
        .call(&contract, &owner, "claim_refund", original_claim)
        .assert_error(&VaultError::RefundNotRecorded);
    domain
        .call(&contract, &owner, "record_bitcoin_refund", (outpoint.0, outpoint.1, refund_txid, original_block))
        .assert_error(&VaultError::UnauthorizedRegistrar);
    domain
        .call(&contract, &owner, "update_bitcoin_refund_anchor", (outpoint.0, outpoint.1, 42u64, replacement_block))
        .assert_error(&VaultError::UnauthorizedRegistrar);

    // Simulate the registrar's storage transition in the native harness.
    // The full handoff checks the actual registrar method and CSV spend.
    let txid = outpoint.0.to_bytes();
    let vout = outpoint.1.to_be_bytes();
    let refund_key = sha3_256(&[&[0x08], &txid, &vout]);
    let anchor_key = sha3_256(&[&[0x0a], &txid, &vout]);
    let revision_key = sha3_256(&[&[0x0b], &txid, &vout]);
    let authorization_key = sha3_256(&[&[0x04], &owner.caller().to_bytes(), &txid, &vout]);
    domain.set_storage(&contract, &refund_key, Some(&refund_txid.to_bytes()));
    domain.set_storage(&contract, &authorization_key, None);
    domain.set_storage(&contract, &anchor_key, Some(&Hash32::default().to_bytes()));
    domain.set_storage(&contract, &revision_key, Some(&43u64.to_be_bytes()));

    domain
        .call(&contract, &owner, "authorize", authorization)
        .assert_error(&VaultError::RefundAlreadyRecorded);
    domain
        .call(&contract, &foreign, "claim_refund", original_claim)
        .assert_error(&VaultError::UnknownVault);
    domain
        .call(&contract, &owner, "claim_refund", original_claim)
        .assert_error(&VaultError::RefundOnHold);
    domain.set_storage(&contract, &anchor_key, Some(&replacement_block.to_bytes()));
    domain.set_storage(&contract, &revision_key, Some(&44u64.to_be_bytes()));
    for stale in [original_claim, (outpoint.0, outpoint.1, replacement_block, 43u64)] {
        domain
            .call(&contract, &owner, "claim_refund", stale)
            .assert_error(&VaultError::RefundAnchorMismatch);
    }
    let current_claim = (outpoint.0, outpoint.1, replacement_block, 44u64);
    let refund = domain.call(&contract, &owner, "claim_refund", current_claim);
    refund.assert_success();
    assert!(refund.outbox.is_empty());
    let claim_key = sha3_256(&[&[0x09], &txid, &vout]);
    let claim_path = contract.leaf_path(&claim_key);
    assert!(refund.state_diff.iter().any(|write| {
        write.path == claim_path && write.value.as_ref().is_some_and(|value| value.len() == 8)
    }));
    let header_digest = Hash32::new([11; 32]);
    for caller in [&owner, &foreign] {
        let delivery = domain.call(
            &contract, caller, "approve_refund_delivery",
            (outpoint.0, outpoint.1, 44u64, refund_txid, replacement_block, header_digest, header_digest),
        );
        delivery.assert_error(&VaultError::UnauthorizedRegistrar);
        assert!(delivery.outbox.is_empty());
    }
    domain
        .call(&contract, &owner, "claim_refund", current_claim)
        .assert_error(&VaultError::RefundAlreadyClaimed);
}
