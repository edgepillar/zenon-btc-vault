use zeno_contract::{Caller, Hash32};
use zeno_testing::{AssetId, Contract, Outbox, TestDomain, U256, sha3_256};

use crate::vault::VaultError;
use crate::{QSR, ZNN};

fn seed_admission(
    domain: &mut TestDomain,
    contract: &Contract,
    owner: Caller,
    asset: AssetId,
    (txid, vout, sats, recipient): (Hash32, u32, u64, Hash32),
) {
    // The SDK harness uses synthetic accounts. The isolated handoff runs
    // the actual admission method with the pinned devnet registrar.
    let txid = txid.to_bytes();
    let vout = vout.to_be_bytes();
    let owner = owner.to_bytes();
    let outpoint_key = sha3_256(&[&[0x05], &txid, &vout]);
    domain.set_storage(contract, &outpoint_key, Some(&owner));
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
            (txid, 0u32, bob.caller(), asset_a, sats_a, recipient_a),
        )
        .assert_error(&VaultError::UnauthorizedRegistrar);
    domain
        .call_with_deposit(&contract, &alice, "register", first, asset_a, U256::from(sats_a))
        .assert_error(&VaultError::FundingNotAdmitted);

    seed_admission(&mut domain, &contract, alice.caller(), asset_a, first);
    seed_admission(&mut domain, &contract, bob.caller(), asset_b, second);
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
