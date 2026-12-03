"""Confirm both original Taproot packages after the paired devnet Proof B verifies."""

import argparse
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
from struct import unpack
import subprocess
import sys

from regtest import RegtestError, require
from withdrawal_authorization import REGTEST_GENESIS

from .payable_release_witness import prepare
from .proofs import digest32, read_json, write_private


REGTEST_REVISION = "b2c12f9d3abf05a2dc1da7bf975a51ce6100e88c"


@dataclass(frozen=True)
class ProofBSelection:
    bundle: Path
    bundle_sha256: str
    key_sha256: str
    instance: str


def run_verifier(verifier, *arguments):
    return subprocess.run([str(verifier.resolve()), *map(str, arguments)],
                          capture_output=True, text=True, timeout=30)


def verify_registered_proof_b(work, witness, verifier, selected):
    submission = witness["submission"]
    for value in (selected.bundle_sha256, selected.key_sha256, selected.instance):
        digest32(value)
    recorded = work / "recorded"
    instance = run_verifier(verifier, "select-payable-registration",
                            recorded / "payable-authorizations.json", submission["authorizationsSha256"],
                            recorded / "bitcoin-registration.json", submission["bitcoinRegistrationSha256"])
    require(instance.returncode == 0 and instance.stdout.splitlines() == [selected.instance],
            "The selected Proof B instance differs from the original Bitcoin registration")
    proof = run_verifier(verifier, "verify-payable-devnet", selected.bundle.resolve(), selected.bundle_sha256,
                         selected.key_sha256, selected.instance)
    expected = f"PAYABLE_PROOF_B_INSTANCE_VERIFIED instance={selected.instance} bundle_sha256={selected.bundle_sha256}"
    require(proof.returncode == 0 and proof.stdout.splitlines() == [expected], "The exact registered Proof B did not verify")
    return {"instance": selected.instance, "bundleSha256": selected.bundle_sha256, "verifyingKeySha256": selected.key_sha256}


def regtest_target(encoded):
    target = bytes.fromhex(encoded)
    require(target.hex() == encoded and len(target) == 112 and target[:32].hex() == REGTEST_GENESIS and
            target[76:80] == b"\x00\x22\x51\x20", "Expected a canonical Taproot regtest target")
    vout, sats = unpack(">IQ", target[64:76])
    return {"txid": target[32:64].hex(), "vout": vout, "sats": sats, "recipient": target[80:].hex()}


def verify_receipt(receipt, approval, witness):
    require(all(receipt.get(field) == value for field, value in approval.items()), "The receipt differs from the Proof B approval")
    bitcoin = witness["bitcoin"]
    handoff = receipt["bitcoinHandoff"]
    require((handoff["walletSupport"], handoff["height"], handoff["tip"]) ==
            ("disabled", bitcoin["fundingHeight"], bitcoin["fundingBlock"]), "Bitcoin replay used a different funding chain")
    payouts = receipt["payouts"]
    require(len(payouts) == len(witness["claims"]) == 2, "Expected both original Taproot payouts")
    txids = set()
    for payout, approved, claim in zip(payouts, approval["claims"], witness["claims"]):
        require(all(payout.get(field) == value for field, value in approved.items()), "Payout differs from its authorized target")
        require((payout["signedBytesSha256"], payout["signedChildSha256"]) ==
                (claim["signedBytesSha256"], claim["signedChildSha256"]), "Confirmed Bitcoin bytes differ from registration")
        require(bitcoin["fundingHeight"] < payout["height"] < payout["refundHeight"] == bitcoin["refundHeight"],
                "A payout was confirmed outside the registered refund window")
        txids.add(digest32(payout["txid"]))
        txids.add(digest32(payout["sponsorTxid"]))
        digest32(payout["block"])
    require(len(txids) == 4, "Expected two distinct payouts and two distinct sponsor transactions")


def require_regtest_source(source):
    revision = subprocess.run(["git", "-C", str(source), "rev-parse", "HEAD"],
                              capture_output=True, text=True, check=True, timeout=10)
    status = subprocess.run(["git", "-C", str(source), "status", "--porcelain=v1", "--untracked-files=all"],
                            capture_output=True, text=True, check=True, timeout=10)
    require(revision.stdout.strip() == REGTEST_REVISION and not status.stdout,
            "Expected the isolated, pinned Bitcoin regtest replay checkout")


def confirm(work, witness, verifier, selected, regtest_source, bitcoind):
    proof = verify_registered_proof_b(work, witness, verifier, selected)
    bitcoin = work / "bitcoin"
    approval_path = bitcoin / "verified-authorizations.json"
    receipt_path = bitcoin / "multi-asset-release.json"
    outcome_path = bitcoin / "proof-b-regtest-command.json"
    require(not any(path.exists() for path in (approval_path, receipt_path, outcome_path, bitcoin / "bitcoin-replay")),
            "Expected an unused Bitcoin replay workspace")
    require_regtest_source(regtest_source)
    submission = witness["submission"]
    approval = {
        "schema": 1, "chainId": 69, "domain": 1, "batch": 4,
        "submissionSha256": witness["submissionSha256"],
        "proofASha256": submission["proofSha256"], "checkpoint": submission["cut"], "proofB": proof,
        "claims": [{"target": regtest_target(claim["targetBytes"]),
                    **{key: claim[key] for key in ("owner", "asset", "input")}} for claim in witness["claims"]],
    }
    require(len(approval["claims"]) == 2, "Expected two paired payable claims")
    write_private(approval_path, (json.dumps(approval, separators=(",", ":")) + "\n").encode("ascii"))
    runner = (
        "import runpy, sys; sys.path.insert(0, sys.argv.pop(1)); "
        "runpy.run_module('vault_evidence.multi_asset_regtest', run_name='__main__')"
    )
    command = [sys.executable, "-I", "-B", "-c", runner, str(regtest_source.resolve()), "confirm",
               str(bitcoin.resolve()), str(bitcoind.resolve()), "--handoff"]
    try:
        result = subprocess.run(command, cwd=regtest_source.resolve(), capture_output=True, timeout=5 * 60)
    except subprocess.TimeoutExpired as exc:
        outcome = {"status": "UNKNOWN", "actualExit": None, "outputComplete": False,
                   "stdoutSha256": sha256(exc.stdout or b"").hexdigest(), "stderrSha256": sha256(exc.stderr or b"").hexdigest()}
        write_private(outcome_path, (json.dumps(outcome, separators=(",", ":")) + "\n").encode("ascii"))
        raise
    outcome = {"status": "SUCCESS" if result.returncode == 0 else "FAILURE", "actualExit": result.returncode,
               "outputComplete": True, "stdoutSha256": sha256(result.stdout).hexdigest(),
               "stderrSha256": sha256(result.stderr).hexdigest()}
    write_private(outcome_path, (json.dumps(outcome, separators=(",", ":")) + "\n").encode("ascii"))
    require(result.returncode == 0, "Bitcoin replay did not complete")
    receipt = read_json(receipt_path, 16_384)
    verify_receipt(receipt, approval, witness)
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path)
    parser.add_argument("submission_sha256")
    parser.add_argument("--signature-verifier", type=Path, required=True)
    parser.add_argument("--proof-a-verifier", type=Path, required=True)
    parser.add_argument("--proof-a-key", type=Path, required=True)
    parser.add_argument("--proof-b-verifier", type=Path, required=True)
    parser.add_argument("--proof-b", type=Path, required=True)
    parser.add_argument("--proof-b-sha256", required=True)
    parser.add_argument("--proof-b-key-sha256", required=True)
    parser.add_argument("--registered-instance", required=True)
    parser.add_argument("--regtest-source", type=Path, required=True)
    parser.add_argument("--bitcoind", type=Path, required=True)
    args = parser.parse_args()
    selected = ProofBSelection(args.proof_b, args.proof_b_sha256, args.proof_b_key_sha256, args.registered_instance)
    try:
        witness = prepare(args.work, args.submission_sha256, args.signature_verifier, args.proof_a_verifier, args.proof_a_key)
        receipt = confirm(args.work, witness, args.proof_b_verifier, selected, args.regtest_source, args.bitcoind)
    except (RegtestError, KeyError, OSError, TypeError, ValueError, subprocess.SubprocessError) as exc:
        detail = str(exc) if isinstance(exc, RegtestError) else type(exc).__name__
        parser.exit(1, f"Payable regtest release refused: {detail}\n")
    print(f"PAYABLE_PROOF_B_REGTEST_CONFIRMED payouts={len(receipt['payouts'])} instance={selected.instance}")


if __name__ == "__main__":
    main()
