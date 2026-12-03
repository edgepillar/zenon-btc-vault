"""Replay signed devnet Settlement and registered regtest release evidence."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from struct import error as StructError, unpack as unpack_fields
import subprocess
import sys
from zipfile import BadZipFile

from mock_release import Withdrawal
from regtest import VAULT_SATS, RegtestError, require
from regtest_taproot import REFUND_DELAY
from withdrawal_authorization import REGTEST_GENESIS, encode_bitcoin_target

from .archives import checked_archive, read_member, verify_manifest
from .bitcoin_witness import verify_witness_block
from .capture_audit import MEMBER_LIMITS as CAPTURE_LIMITS
from .native_checkpoint import (
    GENESIS, MAX_RECORD, NODE_REVISION, NODES, SUCCESSORS,
    checkpoint_summary, validate_segment, verify_checkpoint_record,
)
from .proofs import b64, digest32, read_json, write_private, zenon_address_bytes
from .regtest_release import TAPROOT_PROFILE, verify_eligible_batch, verify_proposed_authorization
from .release_audit import derive_journal


OBSERVED_RUN = 46115346873
OBSERVED_REVISION = "e897ff850c35bddc57e8e094db10f45b7ab9dbdf"
ARCHIVES = {
    "proposal": CAPTURE_LIMITS,
    "groth16": {"fixture.json": 8192, "fixture.sha256": 1024},
    "acceptance": {"acceptance.json": 96 * 1024},
    "checkpoint": {"native-checkpoint.json": MAX_RECORD},
    "result": {"release.json": 4096, "release.sha256": 1024,
               "native-checkpoint.json": MAX_RECORD, "native-replay.json": 4096},
}


def member_limits(name, profile):
    limits = dict(ARCHIVES[name])
    if profile == "observed":
        limits.pop("target.hex", None)
        limits.pop("native-replay.json", None)
    return limits


def unpack_archive(directory, name, profile, byte_count, digest):
    limits = member_limits(name, profile)
    with checked_archive(sys.stdin.buffer, byte_count, digest, limits) as root:
        data = {member: read_member(root, member, limit) for member, limit in limits.items()}
    for member, payload in data.items():
        write_private(directory / member, payload)


def verify_observed_checkpoint(record, eligible):
    require((record["schema"], record["nodeRevision"], record["requiredSuccessors"]) == (1, NODE_REVISION, SUCCESSORS),
            "Unexpected historical checkpoint record")
    require(set(record["observedFrontiers"]) == set(NODES), "Expected both historical node observations")
    headers = record["headers"]
    for frontier in record["observedFrontiers"].values():
        validate_segment({"chainId": record["chainId"], "genesis": record["genesis"], "headers": headers,
                          "frontierHeight": frontier["height"], "frontierHash": frontier["hash"]}, eligible)
    for header in headers:
        require(header == checkpoint_summary(header), "Unexpected historical header fields")
        zenon_address_bytes(header["producer"])
    require(record["selected"] == headers[0] and record["cut"] == headers[-1],
            "Historical checkpoint endpoints differ from the observed segment")


def verify_receipt_target(receipt, profile):
    bitcoin = receipt["bitcoin"]
    target = bytes.fromhex(receipt["target"])
    require(receipt["target"] == target.hex() and bitcoin["genesis"] == REGTEST_GENESIS,
            "Expected the canonical regtest receipt")
    require(bitcoin["confirmations"] == 1 and 0 < bitcoin["height"] < bitcoin["refundHeight"],
            "Unexpected regtest confirmation or refund window")
    for name in ("block", "txid", "fundingTip", "signedBytesSha256"):
        digest32(bitcoin[name])
    vout, amount, script_size = unpack_fields(">IQH", target[64:78])
    require((vout, amount) == (bitcoin["vaultVout"], bitcoin["payoutSats"]), "Receipt target amounts or index differ")
    script = target[78:]
    require(script_size == len(script), "Invalid receipt script length")
    if profile == "signed":
        require(receipt["schema"] == 2 and bitcoin["profile"] == TAPROOT_PROFILE and
                amount == VAULT_SATS and script_size == 34 and script[:2] == b"\x51\x20",
                "Expected the sponsored Taproot receipt")
        require(0 < bitcoin["fundingHeight"] < bitcoin["releaseTipHeight"] == bitcoin["height"] - 1 and
                bitcoin["refundHeight"] == bitcoin["fundingHeight"] + REFUND_DELAY and bitcoin["sponsorFeeSats"] == 5000,
                "Unexpected sponsored release window or fee")
        require(digest32(bitcoin["sponsorTxid"]) != digest32(bitcoin["txid"]), "Invalid sponsor transaction ID")
    else:
        require(receipt["schema"] == 1 and amount == 999_000 and script_size == 22 and script[:2] == b"\x00\x14",
                "Expected the historical P2WPKH receipt")
    withdrawal = Withdrawal("zenon:69", "1", "single-contract-slot", bitcoin["vaultTxid"], vout, amount, script.hex())
    require(target == encode_bitcoin_target(withdrawal, REGTEST_GENESIS), "Receipt target differs from the canonical payout")
    if "wtxid" in bitcoin or "witnessBlock" in bitcoin:
        require(profile == "signed", "A payout witness requires the signed checkpoint profile")
        proof = receipt["releaseProof"]
        verify_witness_block(bitcoin, pre_proof_height=proof["preProofHeight"], pre_proof_block=proof["preProofBlock"])
    return target


def verify_execution(directory, commitment, pending, verifier, key):
    require(pending["genesis"] == GENESIS and commitment[:2] == b"\x00\x01" and commitment[291:] == bytes(16),
            "Expected the canonical devnet execution")
    accepted, eligible = verify_eligible_batch(directory, commitment, pending)
    acceptance = read_json(directory / "acceptance.json")
    witness = read_json(directory / "proposal.json", CAPTURE_LIMITS["proposal.json"])
    journal, end = derive_journal(witness, pending, acceptance, commitment)
    statement = read_json(directory / "statement.json", CAPTURE_LIMITS["statement.json"])
    require(journal == statement["journal"] and end.hex() == statement["chainEnd"] == acceptance["chainEnd"],
            "The journal or input anchor differs from the reconstructed proposal")
    subprocess.run([str(verifier.resolve()), str(key.resolve()), journal],
                   input=read_member(directory, "fixture.json", 8192), stdout=sys.stderr, check=True, timeout=30)
    return accepted, eligible, journal, acceptance["proofSha256"]


def audit_settlement(directory, verifier, key, signature_verifier):
    capture = verify_manifest(directory, "capture.sha256", CAPTURE_LIMITS)
    verify_manifest(directory, "fixture.sha256", ARCHIVES["groth16"])
    target_file = read_member(directory, "target.hex", CAPTURE_LIMITS["target.hex"])
    target = bytes.fromhex(target_file.decode("ascii"))
    require(len(target) == 112 and target[:32].hex() == REGTEST_GENESIS and
            unpack_fields(">QH", target[68:78]) == (VAULT_SATS, 34) and target[78:80] == b"\x51\x20" and
            target_file == target.hex().encode("ascii") + b"\n",
            "Expected the canonical regtest target in the captured proposal")
    _, commitment, pending, _ = verify_proposed_authorization(directory, target)
    accepted, eligible, journal, proof_a = verify_execution(directory, commitment, pending, verifier, key)
    raw_checkpoint = read_member(directory, "native-checkpoint.json", MAX_RECORD)
    replay = verify_checkpoint_record(json.loads(raw_checkpoint), eligible, signature_verifier)
    return {
        "journal": journal, "proofASha256": proof_a,
        "targetFileSha256": capture["target.hex"], "checkpointSha256": sha256(raw_checkpoint).hexdigest(),
        "acceptedHeight": accepted["height"], "acceptedSend": accepted["send"], **replay,
    }


def replay_signed_checkpoint(directory, eligible, verifier):
    checkpoint = read_json(directory / "native-checkpoint.json", MAX_RECORD)
    replay = verify_checkpoint_record(checkpoint, eligible, verifier)
    require(replay == read_json(directory / "native-replay.json", ARCHIVES["result"]["native-replay.json"]),
            "The signed checkpoint replay differs from the source record")
    return checkpoint, replay


def encode_accepted_input(eligible, contract_paths, target, signed_digest):
    proof_input = {
        "schema": 1, "chainId": 69, "domain": 1, "batch": 4, "genesis": GENESIS,
        "checkpoint": {field: eligible[field] for field in ("height", "hash", "root")},
        "settlement": eligible["batch"], "authorization": contract_paths, "target": target.hex(),
        "signedBytesSha256": signed_digest,
    }
    return (json.dumps(proof_input, separators=(",", ":")) + "\n").encode("ascii")


def audit(directory, verifier, key, signature_verifier):
    source = read_json(directory / "source.json", 8192)
    profile = source["profile"]
    require(source["runAttempt"] == 1 and profile in ("signed", "observed"), "Unknown source attempt or evidence profile")
    if profile == "observed":
        require((source["runId"], source["headSha"]) == (OBSERVED_RUN, OBSERVED_REVISION),
                "The historical checkpoint requires the original run")
    capture_limits = member_limits("proposal", profile)
    verify_manifest(directory, "capture.sha256", capture_limits)
    verify_manifest(directory, "fixture.sha256", ARCHIVES["groth16"])
    verify_manifest(directory, "release.sha256",
                    {**member_limits("result", profile), **ARCHIVES["acceptance"], "fixture.json": 8192})

    receipt = read_json(directory / "release.json", ARCHIVES["result"]["release.json"])
    target = verify_receipt_target(receipt, profile)
    if profile == "signed":
        require(read_member(directory, "target.hex", capture_limits["target.hex"]) == target.hex().encode("ascii") + b"\n",
                "Captured target differs from the recorded receipt")
    authorization, commitment, pending, contract_paths = verify_proposed_authorization(directory, target)
    require(receipt["authorizationCommitment"] == authorization.hex(),
            "The receipt does not bind the canonical devnet authorization")
    accepted, eligible, journal, proof_a = verify_execution(directory, commitment, pending, verifier, key)

    if profile == "signed":
        checkpoint, replay = replay_signed_checkpoint(directory, eligible, signature_verifier)
    else:
        checkpoint = read_json(directory / "native-checkpoint.json", MAX_RECORD)
        verify_observed_checkpoint(checkpoint, eligible)
        replay = {"headerSignatures": 0, "cutStatePaths": 0}

    require(receipt["zeno"] == {
        "chainId": 69, "domain": 1, "batch": 4, "contract": pending["contract"],
        "acceptedAt": accepted["height"], "send": accepted["send"], "postStateRoot": commitment[78:110].hex(),
        "eligibleAt": eligible["height"], "eligibleMomentum": eligible["hash"], "eligibleRoot": eligible["root"],
    } and receipt["nativeCheckpoint"] == {"requiredSuccessors": SUCCESSORS, "cut": checkpoint["cut"]},
        "Release receipt does not match Settlement or the retained checkpoint")
    selected = {field: eligible[field] for field in ("height", "hash", "root")}
    bitcoin = receipt["bitcoin"]
    payload = encode_accepted_input(eligible, contract_paths, target, bitcoin["signedBytesSha256"])
    result = {
        "schema": 1, "source": source, "inputSha256": sha256(payload).hexdigest(), "journal": journal,
        "proofASha256": proof_a, "acceptedHeight": accepted["height"], "checkpoint": selected,
        "cut": checkpoint["cut"], "headerSignaturesReplayed": replay["headerSignatures"],
        "cutStatePathsReplayed": replay["cutStatePaths"], "recordedRegtestTxid": bitcoin["txid"],
        "recordedPayoutSats": bitcoin["payoutSats"],
    }
    if "wtxid" in bitcoin:
        result["recordedRegtestWitness"] = {field: bitcoin[field] for field in ("block", "txid", "wtxid")}
    write_private(directory / "accepted-release-input.json", payload)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    unpack_parser = modes.add_parser("unpack")
    unpack_parser.add_argument("directory", type=Path)
    unpack_parser.add_argument("name", choices=ARCHIVES)
    unpack_parser.add_argument("profile", choices=("signed", "observed"))
    unpack_parser.add_argument("bytes", type=int)
    unpack_parser.add_argument("digest")
    for name in ("audit", "audit-settlement"):
        audit_parser = modes.add_parser(name)
        audit_parser.add_argument("directory", type=Path)
        audit_parser.add_argument("verifier", type=Path)
        audit_parser.add_argument("key", type=Path)
        audit_parser.add_argument("signature_verifier", type=Path)
    args = parser.parse_args()
    try:
        if args.mode == "unpack":
            unpack_archive(args.directory, args.name, args.profile, args.bytes, args.digest)
        else:
            verifier = audit_settlement if args.mode == "audit-settlement" else audit
            result = verifier(args.directory, args.verifier, args.key, args.signature_verifier)
            print(json.dumps(result, separators=(",", ":")))
    except (BadZipFile, RegtestError, OSError, ValueError, KeyError, IndexError, TypeError, AttributeError,
            OverflowError, StructError, subprocess.SubprocessError) as exc:
        detail = str(exc) if isinstance(exc, RegtestError) else type(exc).__name__
        parser.exit(1, f"Accepted release evidence failed: {detail}\n")


if __name__ == "__main__":
    main()
