"""Verify a validity-backed authorization before a single Bitcoin regtest spend."""

import argparse
from dataclasses import asdict
from hashlib import sha256, sha3_256
import json
from pathlib import Path
from struct import pack

from mock_release import RegisteredRelease, Withdrawal
from regtest import (
    COIN, VAULT_SATS, RegtestError, bitcoin_amount, confirm_spend, fund_vault, register_release, require, start_regtest,
)
from regtest_fee_paths import submit_release_package
from regtest_taproot import (
    P2A_SCRIPT,
    REFUND_DELAY,
    SPONSOR_SATS,
    FundingBlock,
    create_vault_wallets,
    fund_depositor_vault,
    install_vault_descriptor,
    register_taproot_release,
    require_confirmed_payout,
    require_open_window,
    sign_key_path,
    sign_sponsor,
)
from withdrawal_authorization import REGTEST_GENESIS, encode_bitcoin_target

from .bitcoin_witness import capture_witness_block
from .proofs import b64, check_proof, digest32, read_json, read_leaf, word, write_private
from .regtest_capture import prepare_registration


MODULE = bytes.fromhex("b372ca2a5ba902364c07af2e2a2719acf4a524fcaed11b130588a77fa9ac73bd")
GUEST_KEY = "0x00e4e8f52c5c085d833abcfacbbf0270e9832cd2af090ae12f7659c08270ffa4"
PAYABLE_GUEST_KEY = "0x00c06ba6d395193064d37dc4532633650cea85727adc972bf767575b88ee87da"
TAPROOT_PROFILE = "taproot-musig2"


def prepare_taproot_registration(rpc):
    create_vault_wallets(rpc)
    miner = rpc.call("getnewaddress", "", "bech32", wallet="miner")
    depositor = rpc.call("getnewaddress", "", "bech32", wallet="depositor")
    recipient = rpc.call("getnewaddress", "", "bech32m", wallet="recipient")
    relayer = rpc.call("getnewaddress", "", "bech32m", wallet="relayer")
    anchor = rpc.call("decodescript", P2A_SCRIPT)["address"]
    vault = install_vault_descriptor(rpc)

    rpc.call("generatetoaddress", 103, miner)
    deposit_coin = fund_vault(rpc, depositor, amount_sats=VAULT_SATS + 25_000, wallet="miner")
    sponsor = fund_vault(rpc, relayer, amount_sats=SPONSOR_SATS, wallet="miner")
    rpc.call("generatetoaddress", 1, miner)
    outpoint = fund_depositor_vault(rpc, deposit_coin, vault, VAULT_SATS)
    funding_hash, = rpc.call("generatetoaddress", 1, miner)
    funding = FundingBlock(rpc.call("getblockcount"), funding_hash, rpc.call("validateaddress", vault)["scriptPubKey"])
    withdrawal = Withdrawal("zenon:69", "1", "single-contract-slot", amount_sats=VAULT_SATS,
                            recipient_script_pubkey=rpc.call("validateaddress", recipient)["scriptPubKey"], **outpoint)
    raw = sign_key_path(rpc, outpoint, [{recipient: bitcoin_amount(VAULT_SATS)}, {anchor: 0}])
    parent = rpc.call("decoderawtransaction", raw)["txid"]
    child = sign_sponsor(rpc, parent, sponsor, relayer, 2_000)
    registered = register_taproot_release(rpc, withdrawal, raw, funding, child)
    require(not rpc.call("getrawmempool") and rpc.call("getbestblockhash") == funding_hash,
            "Taproot registration changed the Bitcoin mempool or tip")
    rpc.call("unloadwallet", "recipient", False)
    return registered, {
        "profile": TAPROOT_PROFILE, "vaultScript": funding.vault_script, "miner": miner,
        "refundHeight": funding.height + REFUND_DELAY, "tip": funding.block_hash, "height": funding.height,
        "genesis": REGTEST_GENESIS, "sponsor": sponsor, "relayer": relayer,
    }


def prepare(work, bitcoind, *, taproot=False):
    datadir = work / "bitcoin"
    datadir.mkdir(mode=0o700)
    with start_regtest(bitcoind, datadir) as rpc:
        if taproot:
            registered, bitcoin = prepare_taproot_registration(rpc)
        else:
            registered, miner, refund_height, vault, tip, genesis = prepare_registration(rpc)
            bitcoin = {"vaultScript": rpc.call("validateaddress", vault)["scriptPubKey"], "miner": miner,
                       "refundHeight": refund_height, "tip": tip, "height": rpc.call("getblockcount"), "genesis": genesis}
        target = encode_bitcoin_target(registered.withdrawal, bitcoin["genesis"])
        registration = {
            "withdrawal": asdict(registered.withdrawal),
            "signed": registered.signed_transaction,
            **bitcoin,
        }
    write_private(work / "registration.json", json.dumps(registration, separators=(",", ":")).encode("ascii"))
    write_private(work / "target.hex", target.hex().encode("ascii") + b"\n")
    print(f"RELEASE_REGTEST_REGISTERED {bitcoin['tip']} {sha256(bytes.fromhex(registered.signed_transaction)).hexdigest()}")


def registered_target(work, registration):
    withdrawal = Withdrawal(**registration["withdrawal"])
    target = encode_bitcoin_target(withdrawal, REGTEST_GENESIS)
    with (work / "target.hex").open("rb") as source:
        require(source.read(402) == target.hex().encode("ascii") + b"\n", "Selected Bitcoin target differs")
    return withdrawal, target


def verify_contract(work, registration):
    withdrawal, target = registered_target(work, registration)
    target_digest, proposal, pending, _ = verify_proposed_authorization(work, target)
    return withdrawal, target, target_digest, proposal, pending


def verify_proposed_authorization(work, target):
    pending = read_json(work / "pending.json", 8192)
    require((pending["schema"], pending["chainId"], pending["domain"], pending["batch"]) == (1, 69, 1, 4),
            "Pending proposal uses an unexpected profile")
    contract = digest32(pending["contract"])
    target_digest = sha3_256(b"zenon-btc-vault/contract-authorization\x00\x01" + pack(">QI", 69, 1) + contract + target).digest()
    require(digest32(pending["authorization"]) == target_digest and digest32(pending["moduleHash"]) == MODULE,
            "Captured target or module differs from registration")
    proposal = b64(read_json(work / "proposal.json", 49_152)["commitment"])
    require(len(proposal) == 307 and proposal[18:30] == pack(">IQ", 1, 4), "Unexpected proposal commitment")
    evidence = read_json(work / "authorization.json", 16_384)
    pre_state, post_state = proposal[46:78], proposal[78:110]
    require(digest32(evidence["contract"]) == contract and digest32(evidence["preState"]) == pre_state and
            digest32(evidence["postState"]) == post_state, "Authorization paths do not bind the proposal roots")
    check_proof(sha3_256(contract + b"\x01").digest(), pre_state, b64(evidence["priorAbsence"]), None)
    require(len(evidence["proofs"]) == 3, "Expected three authorization state proofs")
    for leaf, (key, value) in zip(evidence["proofs"], ((b"\x00\x02", MODULE), (b"\x00\x03", b"\x00"), (b"\x01", target_digest))):
        require(b64(leaf["value"]) == value, "Authorization state leaf differs")
        check_proof(sha3_256(contract + key).digest(), post_state, b64(leaf["proof"]), value)
    return target_digest, proposal, pending, evidence


def verify_settlement_paths(acceptance, commitment, end, *, payable=False):
    batch_key = b"\x02" + pack(">IQ", 1, 4)
    cursor_key = b"\x03" + pack(">I", 1)
    anchor_key = b"\xf1" + pack(">I", 1)
    if payable:
        anchor_key += b"\x02"
    consumed_count = 11 if payable else 7
    next_anchor = pack(">QQ", 5, consumed_count) + end
    stages = (("before", 4, 4, None), ("resumed", 4, 4, None),
              ("accepted", consumed_count, 5, next_anchor), ("eligible", consumed_count, 5, next_anchor))
    entries = {}
    for name, consumed, next_batch, anchor in stages:
        view = acceptance[name]
        cursor = read_leaf(view, "cursor", cursor_key)
        require(cursor is not None and (word(cursor, 0), word(cursor, 1)) == (consumed, next_batch) and
                (view["consumed"], view["nextBatch"]) == (consumed, next_batch),
                f"The {name} Settlement cursor differs")
        require(read_leaf(view, "anchor", anchor_key) == anchor, f"The {name} Settlement input link differs")
        entries[name] = read_leaf(view, "batch", batch_key)

    before, resumed, accepted, eligible = (acceptance[name] for name, *_ in stages)
    require(entries["before"] is None and entries["resumed"] is None,
            "Expected the proposal to be absent at both pre-submission checkpoints")
    require(accepted["receiveCode"] == 1 and 0 < before["height"] < resumed["height"] <
            accepted["height"] < eligible["height"], "Expected a successful receive followed by eligibility")
    entry = entries["eligible"]
    require(entry is not None and entry == entries["accepted"], "Accepted batch changed before eligibility")
    require(entry[96:320] == commitment[46:270] and word(entry, 0) == int.from_bytes(commitment[:2], "big") and
            word(entry, 1) == int.from_bytes(commitment[30:38], "big") and
            word(entry, 2) == int.from_bytes(commitment[38:46], "big"),
            "Settlement entry does not commit to the proposed execution")
    if payable:
        offset = word(entry, 14)
        require(offset % 32 == 0 and 17 * 32 <= offset <= len(entry) - 32,
                "Unexpected payable asset summary offset")
        size = word(entry, offset // 32)
        require(size == 196 and entry[offset + 32:offset + 32 + size] == commitment[299:-4],
                "The accepted dual-asset summary differs from the proposal")
    submitted, deadline = word(entry, 12), word(entry, 13)
    require(0 < submitted <= accepted["height"] < deadline == eligible["finalizeAtHeight"] and
            eligible["height"] >= deadline and deadline - submitted == 30 and word(entry, 16) == 0,
            "The selected devnet entry is ineligible")
    return deadline


def verify_eligible_batch(work, proposal, pending, *, payable=False):
    acceptance = read_json(work / "acceptance.json")
    statement = read_json(work / "statement.json", 2048)
    fixture = read_json(work / "fixture.json", 8192)
    schema, guest_key = (2, PAYABLE_GUEST_KEY) if payable else (1, GUEST_KEY)
    require(acceptance["schema"] == schema and (acceptance["chainId"], acceptance["domain"], acceptance["batch"]) == (69, 1, 4),
            "Acceptance uses an unexpected profile")
    require(acceptance["genesis"] == pending["genesis"] and acceptance["inputSends"] == pending["sends"] and
            b64(acceptance["commitment"]) == proposal and fixture["guestKey"] == acceptance["guestKey"] == guest_key and
            fixture["journal"] == acceptance["journal"] == statement["journal"], "Acceptance differs from the verified pending proposal")
    proof = bytes.fromhex(fixture["proof"])
    require(len(proof) == 256 and sha256(proof).hexdigest() == acceptance["proofSha256"], "The accepted proof digest differs")
    before, accepted, eligible = (acceptance[name] for name in ("before", "accepted", "eligible"))
    require((before["height"], before["hash"], before["root"]) == (pending["height"], pending["hash"], pending["root"]),
            "The independently selected devnet checkpoint differs")
    if payable:
        require((pending["schema"], pending["chainId"], pending["domain"], pending["batch"], len(pending["sends"])) ==
                (2, 69, 1, 4, 7) and len(proposal) == 499 and proposal[18:30] == pack(">IQ", 1, 4) and
                int.from_bytes(proposal[299:303], "big") == 2 and proposal[-4:] == bytes(4),
                "Unexpected payable proposal or admitted range")
        native = read_json(work / "native.json", 2048)
        require((native["height"], native["hash"], native["root"], native["journal"]) ==
                (pending["height"], pending["hash"], pending["root"], statement["journal"]),
                "Native payable journal differs from the selected checkpoint")
        require(digest32(statement["preStateRoot"]) == proposal[46:78] and
                digest32(statement["postStateRoot"]) == proposal[78:110] and
                acceptance["chainEnd"] == native["chainEnd"], "Payable state roots or input link differ")
        chain_end = native["chainEnd"]
    else:
        chain_end = statement["chainEnd"]
    deadline = verify_settlement_paths(acceptance, proposal, digest32(chain_end), payable=payable)
    require(eligible["height"] == deadline, "Expected the earliest eligible devnet checkpoint")
    return accepted, eligible


def taproot_funding_block(registration):
    funding = FundingBlock(registration["height"], registration["tip"], registration["vaultScript"])
    require(registration["refundHeight"] == funding.height + REFUND_DELAY, "The registered CSV refund height differs")
    return funding


def check_pending(work, bitcoind, registration):
    withdrawal, _, _, _, _ = verify_contract(work, registration)
    if registration.get("profile") == TAPROOT_PROFILE:
        funding = taproot_funding_block(registration)
        with start_regtest(bitcoind, work / "bitcoin", resume=True) as rpc:
            if require_open_window(rpc, withdrawal, funding) == funding.height:
                rpc.call("generatetoaddress", 1, registration["miner"])
            height = require_open_window(rpc, withdrawal, funding)
            require(height > funding.height, "Bitcoin did not advance while the proposal was pending")
        print(f"RELEASE_PENDING_BITCOIN_ADVANCED {funding.height} {height}")
    print("RELEASE_TARGET_CHECKED_AGAINST_PROPOSED_STATE")


def confirm_taproot_release(rpc, withdrawal, registration, *, funding=None):
    if funding is None:
        funding = taproot_funding_block(registration)
    opened_at = require_open_window(rpc, withdrawal, funding)
    require(opened_at > funding.height, "Bitcoin did not advance while awaiting authorization")
    wallets = rpc.call("listwallets")
    require("recipient" not in wallets, "The recipient wallet must remain unloaded")
    if "relayer" not in wallets:
        rpc.call("loadwallet", "relayer")

    raw = registration["signed"]
    parent = rpc.call("decoderawtransaction", raw)["txid"]
    child_fee = 5_000
    child = sign_sponsor(rpc, parent, registration["sponsor"], registration["relayer"], child_fee)
    checked = register_taproot_release(rpc, withdrawal, raw, funding, child)
    require(checked.release_signed_transaction(withdrawal) == raw, "The release bytes differ from registration")
    submission_tip = require_open_window(rpc, withdrawal, funding)
    txids = submit_release_package(rpc, raw, child, child_fee)
    require(len(txids) == 2 and parent in txids, "Expected the registered parent and its sponsor")
    sponsor_txid, = txids - {parent}
    block, = rpc.call("generatetoaddress", 1, registration["miner"])
    require(set(rpc.call("getblock", block)["tx"][1:]) == txids, "The release package was not confirmed together")
    require_confirmed_payout(rpc, parent, withdrawal.recipient_script_pubkey, withdrawal.amount_sats)
    return parent, block, {"profile": TAPROOT_PROFILE, "fundingHeight": funding.height, "releaseTipHeight": submission_tip,
                           "sponsorTxid": sponsor_txid, "sponsorFeeSats": child_fee}


def release(work, bitcoind, registration, *, checkpoint_guard=None, proof_guard=None):
    profile = registration.get("profile")
    require(profile is None or profile == TAPROOT_PROFILE, "Unknown Bitcoin release profile")
    require(profile is None or checkpoint_guard is not None, "The Taproot release requires a native checkpoint gate")
    require(proof_guard is None or profile == TAPROOT_PROFILE, "The release proof requires the Taproot profile")
    withdrawal, target, commitment, proposal, pending = verify_contract(work, registration)
    accepted, eligible = verify_eligible_batch(work, proposal, pending)
    source = {"txid": withdrawal.txid, "vout": withdrawal.vout}
    resume = {"resume": True} if profile == TAPROOT_PROFILE else {"resume_tip": registration["tip"]}
    with start_regtest(bitcoind, work / "bitcoin", **resume) as rpc:
        require(rpc.call("getblockhash", 0) == registration["genesis"] == REGTEST_GENESIS, "The Bitcoin genesis differs")
        funding = taproot_funding_block(registration) if profile == TAPROOT_PROFILE else None
        if funding is not None:
            require_open_window(rpc, withdrawal, funding)
        checkpoint = None if checkpoint_guard is None else checkpoint_guard(eligible)
        proof = None if proof_guard is None else proof_guard(rpc, eligible)
        require(proof_guard is None or proof is not None, "The release proof gate did not return its selection")
        require(not rpc.call("getrawmempool"), "The Bitcoin mempool changed before release")
        signed = registration["signed"]
        if profile == TAPROOT_PROFILE:
            require(checkpoint is not None, "The native checkpoint gate did not return a checkpoint")
            txid, block, bitcoin_details = confirm_taproot_release(rpc, withdrawal, registration, funding=funding)
        else:
            tip = rpc.call("getblockchaininfo")
            require(tip["bestblockhash"] == registration["tip"] and tip["blocks"] ==
                    registration["height"] < registration["refundHeight"], "The Bitcoin release window changed")
            checked = register_release(rpc, withdrawal, signed, vault_script=registration["vaultScript"])
            require(isinstance(checked, RegisteredRelease), "The exact signed release was not registered")
            raw = checked.release_signed_transaction(withdrawal)
            require(raw == signed, "The release bytes differ from registration")
            txid, block = confirm_spend(rpc, raw, source, withdrawal.recipient_script_pubkey, registration["miner"])
            bitcoin_details = {}
        confirmed = rpc.call("getrawtransaction", txid, False, block)
        payout = rpc.call("gettxout", txid, 0, False)
        require(bytes.fromhex(confirmed) == bytes.fromhex(signed) and payout["value"] * COIN == withdrawal.amount_sats,
                "Bitcoin Core confirmed a different release payload")
        result = {
            "schema": 2 if profile == TAPROOT_PROFILE else 1,
            "target": target.hex(),
            "authorizationCommitment": commitment.hex(),
            "zeno": {"chainId": 69, "domain": 1, "batch": 4, "contract": pending["contract"],
                     "acceptedAt": accepted["height"], "send": accepted["send"], "postStateRoot": proposal[78:110].hex(),
                     "eligibleAt": eligible["height"], "eligibleMomentum": eligible["hash"], "eligibleRoot": eligible["root"]},
            "bitcoin": {"genesis": REGTEST_GENESIS, "vaultTxid": withdrawal.txid, "vaultVout": withdrawal.vout,
                        "fundingTip": registration["tip"], "refundHeight": registration["refundHeight"],
                        "txid": txid, "block": block, "height": rpc.call("getblockcount"),
                        "payoutSats": withdrawal.amount_sats, "confirmations": payout["confirmations"],
                        "signedBytesSha256": sha256(bytes.fromhex(confirmed)).hexdigest(), **bitcoin_details},
        }
        if checkpoint is not None:
            result["nativeCheckpoint"] = checkpoint
        if proof is not None:
            result["releaseProof"] = proof
            result["bitcoin"].update(capture_witness_block(
                rpc, result["bitcoin"], pre_proof_height=proof["preProofHeight"],
                pre_proof_block=proof["preProofBlock"]))
    write_private(work / "release.json", (json.dumps(result, separators=(",", ":")) + "\n").encode("ascii"))
    print(f"VALIDITY_REGTEST_RELEASE {txid} {block} {withdrawal.amount_sats}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("prepare", "check-pending", "release"))
    parser.add_argument("work", type=Path)
    parser.add_argument("bitcoind", type=Path)
    parser.add_argument("--taproot", action="store_true", help="Register the sponsored Taproot profile")
    args = parser.parse_args()
    if args.taproot and args.mode != "prepare":
        parser.error("--taproot is only available with prepare")
    try:
        if args.mode == "prepare":
            prepare(args.work, args.bitcoind, taproot=args.taproot)
        else:
            registration = read_json(args.work / "registration.json", 16_384)
            if args.mode == "check-pending":
                check_pending(args.work, args.bitcoind, registration)
            else:
                release(args.work, args.bitcoind, registration)
    except (RegtestError, OSError, ValueError, KeyError, TypeError) as exc:
        details = str(exc) if isinstance(exc, RegtestError) else type(exc).__name__
        parser.exit(1, f"Validity-backed regtest qualification failed: {details}\n")


if __name__ == "__main__":
    main()
