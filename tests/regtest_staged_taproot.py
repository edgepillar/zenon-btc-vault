"""Exercise the staged Taproot release against Bitcoin Core with synthetic Zeno inputs."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
from unittest.mock import Mock, patch

from mock_release import Withdrawal
from regtest import RegtestError, require, start_regtest
from vault_evidence.archives import read_member
from vault_evidence.bitcoin_witness import verify_witness_block
from vault_evidence.praxis_payout import SEAL
from vault_evidence.proofs import read_json, write_private
from vault_evidence.regtest_checkpoint import capture_blocks, restore_blocks
from vault_evidence.regtest_handoff import MAX_REGISTRATION_BYTES, MAX_RELAYER_BACKUP_BYTES, open_handoff, seal_handoff
from vault_evidence import native_proof_regtest, native_release, regtest_release
from withdrawal_authorization import REGTEST_GENESIS, encode_bitcoin_target


def require_refusal(action, reason):
    try:
        action()
    except RegtestError as exc:
        require(str(exc) == reason, f"Expected refusal with reason '{reason}'")
    else:
        raise RegtestError(f"Expected refusal with reason '{reason}'")


def run_release_control(work, bitcoind, *, mature, opened=False):
    work.mkdir(mode=0o700)
    regtest_release.prepare(work, bitcoind, taproot=True)
    registration = read_json(work / "registration.json")
    signed = bytes.fromhex(registration["signed"])
    signed_digest = sha256(signed).hexdigest()
    withdrawal = Withdrawal(**registration["withdrawal"])
    target = encode_bitcoin_target(withdrawal, REGTEST_GENESIS)
    require(len(target) == 112 and target[76:80] == b"\x00\x22\x51\x20", "Expected a Taproot target")
    require((work / "target.hex").read_text() == target.hex() + "\n", "The staged target differs from registration")
    require_refusal(lambda: regtest_release.release(work, bitcoind, registration),
                    "The Taproot release requires a native checkpoint gate")

    accepted = {"height": 20, "send": "21" * 32}
    eligible = {"height": 50, "hash": "51" * 32, "root": "52" * 32}
    guard = Mock(return_value={"fixture": "synthetic-checkpoint"})
    pending = {"contract": "53" * 32}
    with patch.multiple(
        regtest_release,
        verify_contract=Mock(return_value=(withdrawal, target, bytes(32), bytes(307), pending)),
        verify_eligible_batch=Mock(return_value=(accepted, eligible)),
    ):
        regtest_release.check_pending(work, bitcoind, registration)
        funding_height = registration["height"]
        with start_regtest(bitcoind, work / "bitcoin", resume=True) as rpc:
            require(rpc.call("getblockcount") == funding_height + 1, "The pending stage did not advance Bitcoin")
            intent = {"preProofHeight": funding_height + 1, "preProofBlock": rpc.call("getbestblockhash")}
            if opened:
                checkpoint = capture_blocks(rpc, intent["preProofHeight"], intent["preProofBlock"])
                if "relayer" not in rpc.call("listwallets"):
                    rpc.call("loadwallet", "relayer")
                rpc.call("backupwallet", str(work / "source-relayer.sqlite"), wallet="relayer")
            blocks = registration["refundHeight"] - funding_height - 2 if mature else 1
            rpc.call("generatetoaddress", blocks, registration["miner"])

        if opened:
            recipient, private_key = work / "restore-recipient.pem", work / "restore-key.pem"
            subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "rsa:3072", "-noenc",
                 "-subj", "/CN=zenon-btc-vault-regtest", "-days", "1",
                 "-keyout", str(private_key), "-out", str(recipient)],
                capture_output=True, check=True, timeout=30,
            )
            binding = sha256(target).hexdigest()
            raw_registration = read_member(work, "registration.json", MAX_REGISTRATION_BYTES)
            envelope = seal_handoff(checkpoint, raw_registration,
                                    read_member(work, "source-relayer.sqlite", MAX_RELAYER_BACKUP_BYTES),
                                    recipient, binding)
            envelope_sha = sha256(envelope).hexdigest()
            modified = envelope[:-1] + bytes((envelope[-1] ^ 1,))
            require_refusal(lambda: open_handoff(modified, recipient, private_key, binding, sha256(modified).hexdigest()),
                            "The sealed regtest handoff did not authenticate")
            require_refusal(lambda: open_handoff(envelope, recipient, private_key, "00" * 32, envelope_sha),
                            "The regtest handoff belongs to a different proposal")
            recovered, recovered_registration, relayer_backup = open_handoff(
                envelope, recipient, private_key, binding, envelope_sha)
            require(recovered == checkpoint and recovered_registration == raw_registration,
                    "The authenticated regtest handoff differs from its source")
            recovered_record = json.loads(recovered_registration)

            restored = work / "restored-bitcoin"
            restored.mkdir(mode=0o700)
            with start_regtest(bitcoind, restored) as rpc:
                height, tip = intent["preProofHeight"], intent["preProofBlock"]
                digest = sha256(checkpoint).hexdigest()
                changed = checkpoint[:-1] + bytes((checkpoint[-1] ^ 1,))
                require_refusal(lambda: restore_blocks(rpc, changed, height, tip, digest),
                                "The regtest checkpoint differs from its recorded digest")
                require(rpc.call("getblockcount") == 0, "The refused checkpoint changed the restored node")
                restore_blocks(rpc, recovered, height, tip, digest)
                funding = regtest_release.taproot_funding_block(recovered_record)
                require(regtest_release.require_open_window(rpc, withdrawal, funding) == height,
                        "The restored Taproot funding window differs")
                sponsor = recovered_record["sponsor"]
                require(rpc.call("gettxout", sponsor["txid"], sponsor["vout"], True) and
                        not rpc.call("getrawmempool") and not rpc.call("listwallets"),
                        "The restored public blocks differ from the pending vault or sponsor state")
                backup = work / "restored-relayer.sqlite"
                write_private(backup, relayer_backup)
                rpc.call("restorewallet", "relayer", str(backup), False)
                restored_parent = recovered_record["signed"]
                parent = rpc.call("decoderawtransaction", restored_parent)["txid"]
                child = regtest_release.sign_sponsor(rpc, parent, sponsor, recovered_record["relayer"], 5_000)
                regtest_release.register_taproot_release(rpc, withdrawal, restored_parent, funding, child)
                require(rpc.call("listwallets") == ["relayer"] and not rpc.call("getrawmempool") and
                        rpc.call("getbestblockhash") == tip,
                        "The recovered relayer changed the regtest chain while validating the payout")
            print(f"PASS: Bitcoin Core restored the pending Taproot vault from {len(checkpoint)} public block bytes")
            print(f"PASS: the {len(envelope)}-byte sealed regtest handoff restored a working relayer")

        def release(**options):
            regtest_release.release(work, bitcoind, registration, checkpoint_guard=guard, **options)

        def check_praxis(selected=intent):
            return native_proof_regtest.check_praxis_regtest(work, bitcoind, registration, withdrawal, selected)

        if mature:
            require_refusal(check_praxis, "The release window has closed")
            print("PASS: the Praxis regtest check refuses a closed window before opening")
            require_refusal(release, "The release window has closed")
        else:
            guard.side_effect = RegtestError("The synthetic checkpoint was refused")
            require_refusal(release, "The synthetic checkpoint was refused")
            require(not (work / "release.json").exists(), "A rejected checkpoint produced a release receipt")
            with start_regtest(bitcoind, work / "bitcoin", resume=True) as rpc:
                require(not rpc.call("getrawmempool") and rpc.call("gettxout", withdrawal.txid, withdrawal.vout, True),
                        "A rejected checkpoint changed the mempool or spent the vault")
            print("PASS: the staged Taproot payout remains unspent after the checkpoint gate refuses release")
            guard.reset_mock(side_effect=True)
            if opened:
                require_refusal(lambda: check_praxis({**intent, "preProofBlock": "00" * 32}),
                                "The regtest chain differs from its pre-proof checkpoint")
                require(check_praxis() == funding_height + 2, "The Praxis regtest check did not select the active tip")
                print("PASS: the Praxis regtest check accepts the anchored tip and refuses a changed checkpoint")
                registration.pop("signed")
                write_private(work / SEAL, b"{\"fixture\":\"synthetic-opening\"}\n")
                proof_guard = Mock(return_value={**intent, "praxisCiphertext": {"signedBytesSha256": signed_digest}})
                require_refusal(release, "The Praxis release requires the opened payout")
                require_refusal(lambda: release(proof_guard=proof_guard, signed_payout=b"changed payout"),
                                "The opened payout differs from the proof-gated commitment")
                require(not (work / "release.json").exists(), "A rejected payout produced a release receipt")
                with start_regtest(bitcoind, work / "bitcoin", resume=True) as rpc:
                    require(not rpc.call("getrawmempool") and rpc.call("gettxout", withdrawal.txid, withdrawal.vout, True),
                            "A rejected payout changed the mempool or spent the vault")
                guard.reset_mock()
                release(proof_guard=proof_guard, signed_payout=signed)
            else:
                release()
        require(guard.call_count == 1 and guard.call_args.args == (eligible,),
                "The staged release did not pass its selected checkpoint to the gate")

    if mature:
        require(not (work / "release.json").exists(), "A release receipt was created past the cutoff")
        with start_regtest(bitcoind, work / "bitcoin", resume=True) as rpc:
            require(not rpc.call("getrawmempool") and rpc.call("gettxout", withdrawal.txid, withdrawal.vout, True),
                    "The closed window changed the mempool or spent the vault")
        print("PASS: the staged Taproot release stops at CSV maturity even with an accepted synthetic checkpoint")
    else:
        receipt = read_json(work / "release.json", native_release.ARCHIVES["result"]["release.json"])
        bitcoin = receipt["bitcoin"]
        require(receipt["schema"] == 2 and bitcoin["profile"] == regtest_release.TAPROOT_PROFILE and
                bitcoin["fundingHeight"] == funding_height and bitcoin["releaseTipHeight"] == funding_height + 2 and
                bitcoin["height"] == funding_height + 3 and bitcoin["height"] < bitcoin["refundHeight"],
                "The release receipt does not preserve the staged Bitcoin heights")
        require(bitcoin["payoutSats"] == withdrawal.amount_sats and bitcoin["sponsorFeeSats"] == 5_000 and
                bitcoin["signedBytesSha256"] == signed_digest,
                "The release receipt does not bind the registered payout and sponsor")
        if opened:
            require(receipt["releaseProof"]["praxisCiphertext"]["signedBytesSha256"] == signed_digest,
                    "The release receipt does not pin the opened payout")
            checkpoint = {"pre_proof_height": intent["preProofHeight"], "pre_proof_block": intent["preProofBlock"]}
            verify_witness_block(bitcoin, **checkpoint)
            with start_regtest(bitcoind, work / "bitcoin", resume=True) as rpc:
                mined = rpc.call("getrawtransaction", bitcoin["txid"], 1, bitcoin["block"])
                require(mined["in_active_chain"] and mined["hash"] == bitcoin["wtxid"],
                        "Bitcoin Core reports a different confirmed witness ID")
                funding_proof = rpc.call("gettxoutproof", [withdrawal.txid], bitcoin["fundingTip"])
                require(rpc.call("verifytxoutproof", funding_proof) == [bitcoin["vaultTxid"]],
                        "Bitcoin Core reports a different vault transaction inclusion")
            require_refusal(lambda: verify_witness_block({**bitcoin, "signedBytesSha256": "00" * 32}, **checkpoint),
                            "The confirmed witness ID differs from the signed payout commitment")
            changed_witness = {**bitcoin["witnessBlock"], "sponsorWtxid": "00" * 32}
            require_refusal(lambda: verify_witness_block({**bitcoin, "witnessBlock": changed_witness}, **checkpoint),
                            "The Praxis witness commitment differs from the block transaction root")
            require_refusal(lambda: verify_witness_block({**bitcoin, "block": "00" * 32}, **checkpoint),
                            "The Praxis witness header differs from the recorded block")
            require_refusal(lambda: verify_witness_block({**bitcoin, "fundingTip": "00" * 32}, **checkpoint),
                            "The Praxis witness headers do not extend the recorded funding block")
            wrong_checkpoint = {**checkpoint, "pre_proof_block": "00" * 32}
            require_refusal(lambda: verify_witness_block(bitcoin, **wrong_checkpoint),
                            "The Praxis witness headers differ from the pre-proof checkpoint")
            witness = bitcoin["witnessBlock"]
            shortened = {**witness, "precedingHeaders": witness["precedingHeaders"][:-1]}
            require_refusal(lambda: verify_witness_block({**bitcoin, "witnessBlock": shortened}, **checkpoint),
                            "The Praxis witness header count differs from the registered release window")
            header = witness["header"]
            invalid_work = {**witness, "header": header[:144] + "00000000" + header[152:]}
            require_refusal(lambda: verify_witness_block({**bitcoin, "witnessBlock": invalid_work}, **checkpoint),
                            "The Praxis witness header has invalid regtest proof of work")
            require_refusal(lambda: verify_witness_block({**bitcoin, "vaultTxid": "00" * 32}, **checkpoint),
                            "The Praxis funding block does not commit to the registered vault transaction")
            funding = witness["fundingProof"]
            changed_sibling = {**witness, "fundingProof": {**funding, "coinbaseTxid": "00" * 32}}
            require_refusal(lambda: verify_witness_block({**bitcoin, "witnessBlock": changed_sibling}, **checkpoint),
                            "The Praxis funding block does not commit to the registered vault transaction")
            wrong_funding_header = {**witness, "fundingProof": {**funding, "header": header}}
            require_refusal(lambda: verify_witness_block({**bitcoin, "witnessBlock": wrong_funding_header}, **checkpoint),
                            "The Praxis funding header differs from the registered funding block")
            print("PASS: the Praxis funding receipt proves vault transaction inclusion in the recorded block")
            print("PASS: the Praxis Bitcoin headers connect the funding block and pre-proof checkpoint to the payout")
            print("PASS: the Praxis witness commitment verifies against the mined Bitcoin Core block")
            print("PASS: the staged Bitcoin Core payout uses only the supplied opening under a synthetic proof gate")
        else:
            print("PASS: the staged Taproot release confirms the exact registered payout with a fresh sponsor")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path)
    parser.add_argument("bitcoind", type=Path)
    args = parser.parse_args()
    run_release_control(args.work / "open", args.bitcoind, mature=False)
    run_release_control(args.work / "closed", args.bitcoind, mature=True)
    run_release_control(args.work / "opened-payout", args.bitcoind, mature=False, opened=True)


if __name__ == "__main__":
    main()
