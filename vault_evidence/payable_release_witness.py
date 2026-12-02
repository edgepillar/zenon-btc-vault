"""Prepare Proof B inputs from one pinned, paired Phase 2 acceptance."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys

from regtest import RegtestError, require

from .native_checkpoint import GENESIS, MAX_RECORD, verify_checkpoint_record
from .payable_authorizations import verify as verify_authorizations
from .payable_registration import registration_record
from .proofs import MAX_EVIDENCE, b64, digest32, read_json
from .regtest_release import verify_eligible_records


PROPOSAL_INPUTS = {"pending.json": 8192, "proposal.json": 49_152, "statement.json": 2048, "targets.json": 2048}
BITCOIN_INPUTS = {"bitcoin-blocks.json": 2 * 256 * 1024 + 4096, "registrations.json": 8192, "targets.json": 2048}


def read_pinned(path, expected, limit):
    digest32(expected)
    require(path.is_file() and not path.is_symlink(), f"Expected a regular file for {path.name}")
    with path.open("rb") as stream:
        payload = stream.read(limit + 1)
    require(0 < len(payload) <= limit, f"Unexpected size for {path.name}")
    require(sha256(payload).hexdigest() == expected, f"Unexpected digest for {path.name}")
    return payload


def manifest_members(payload, expected_names):
    rows = payload.decode("ascii").splitlines()
    members = {name: digest32(digest).hex() for digest, name in (row.split("  ", 1) for row in rows)}
    require(len(rows) == len(members) and set(members) == set(expected_names), "Unexpected paired capture manifest")
    return members


def read_original_capture(recorded, bitcoin, capture_digest):
    link = read_pinned(bitcoin / "release-capture.sha256", capture_digest, 256)
    manifests = manifest_members(link, ("capture.sha256", "bitcoin-handoff.json"))
    proposal_manifest = read_pinned(recorded / "capture.sha256", manifests["capture.sha256"], 1024)
    proposal_pins = manifest_members(proposal_manifest, (*PROPOSAL_INPUTS, "assigned-inputs.json", "checkpoint.tar"))
    bitcoin_manifest = json.loads(read_pinned(bitcoin / "bitcoin-handoff.json", manifests["bitcoin-handoff.json"], 1024))
    require(bitcoin_manifest["schema"] == 1 and set(bitcoin_manifest["files"]) == set(BITCOIN_INPUTS),
            "Unexpected Bitcoin handoff manifest")
    bitcoin_pins = bitcoin_manifest["files"]
    require(bitcoin_pins["targets.json"] == proposal_pins["targets.json"], "The paired capture target files differ")
    proposal_inputs = {name: json.loads(read_pinned(recorded / name, proposal_pins[name], limit))
                       for name, limit in PROPOSAL_INPUTS.items()}
    bitcoin_inputs = {name: json.loads(read_pinned(bitcoin / name, bitcoin_pins[name], limit))
                      for name, limit in BITCOIN_INPUTS.items()}
    return proposal_inputs, bitcoin_inputs


def require_paired_submission(submission):
    require((submission["schema"], submission["repository"]) == (1, "edgepillar/zenon-btc-vault") and
            "bitcoinRegistrationSha256" in submission and "releaseCaptureSha256" in submission,
            "Expected a paired Phase 2 submission")
    revision = bytes.fromhex(submission["source"])
    require(len(revision) == 20 and revision.hex() == submission["source"], "Invalid paired source revision")
    require(all(type(submission[field]) is int and submission[field] > 0 for field in
                ("run", "attempt", "groth16Artifact", "groth16Attempt", "captureRun", "captureArtifact",
                 "bitcoinRegistrationRun", "bitcoinRegistrationArtifact")), "Invalid paired submission source")


def bind_submission(submission, acceptance, checkpoint, replay):
    accepted, eligible = acceptance["accepted"], acceptance["eligible"]
    for field in ("journal", "guestKey", "proofSha256"):
        require(submission[field] == acceptance[field], f"Submission differs on {field}")
    require((submission["send"], submission["receive"], submission["acceptedHeight"], submission["eligibleHeight"]) ==
            (accepted["send"], accepted["receive"], accepted["height"], eligible["height"]),
            "Submission differs from the accepted transaction or eligibility height")
    require(submission["cut"] == checkpoint["cut"] == replay["cut"] and
            (submission["headerSignatures"], submission["cutStatePaths"]) ==
            (replay["headerSignatures"], replay["cutStatePaths"]), "Submission differs from the offline checkpoint replay")


def witness_claims(authorization, registration):
    claims = []
    for claim, package in zip(authorization["claims"], registration["packages"]):
        require((claim["target"], claim["asset"], claim["input"]) ==
                (package["target"], package["asset"], package["input"]),
                "Bitcoin package differs from its payable authorization")
        claims.append({
            **{key: claim[key] for key in ("asset", "owner", "input", "source", "registration", "priorAbsence", "authorization")},
            **{key: package[key] for key in ("targetBytes", "signedBytesSha256", "signedChildSha256")},
        })
    require(len(claims) == len(authorization["claims"]) == len(registration["packages"]) == 2,
            "Expected two original payout claims")
    return claims


def prepare(work, submission_sha256, signature_verifier, proof_verifier, proof_key):
    recorded, bitcoin = work / "recorded", work / "bitcoin"
    submission = json.loads(read_pinned(recorded / "submission.json", submission_sha256, 8192))
    require_paired_submission(submission)

    acceptance = json.loads(read_pinned(recorded / "acceptance.json", submission["acceptanceSha256"], MAX_EVIDENCE))
    checkpoint = json.loads(read_pinned(recorded / "native-checkpoint.json", submission["checkpointSha256"], MAX_RECORD))
    authorization = json.loads(read_pinned(recorded / "payable-authorizations.json", submission["authorizationsSha256"], 49_152))
    fixture_bytes = read_pinned(recorded / "fixture.json", submission["fixtureSha256"], 8192)
    fixture = json.loads(fixture_bytes)

    captured, bitcoin_inputs = read_original_capture(recorded, bitcoin, submission["releaseCaptureSha256"])
    pending, proposal = captured["pending.json"], captured["proposal.json"]
    statement, targets = captured["statement.json"], captured["targets.json"]
    native = read_json(recorded / "native.json", 2048)
    require(pending["chainId"] == 69 and pending["genesis"] == GENESIS, "The capture uses a different devnet")
    _, eligible = verify_eligible_records(acceptance, statement, fixture, b64(proposal["commitment"]), pending,
                                          payable=True, native=native)
    verify_authorizations(authorization, proposal, statement, targets)
    require(digest32(authorization["contract"]) == digest32(pending["contract"]),
            "Payable authorization uses a different contract")

    registration = json.loads(read_pinned(recorded / "bitcoin-registration.json", submission["bitcoinRegistrationSha256"], 8192))
    original = registration_record(
        bitcoin_inputs["bitcoin-blocks.json"], bitcoin_inputs["registrations.json"],
        authorization, submission["releaseCaptureSha256"],
    )
    require(registration == original, "Original Bitcoin registration differs from the accepted capture")

    replay = verify_checkpoint_record(checkpoint, eligible, signature_verifier.resolve(), payable=True)
    bind_submission(submission, acceptance, checkpoint, replay)
    subprocess.run([str(proof_verifier.resolve()), "--payable", str(proof_key.resolve()), submission["journal"]],
                   input=fixture_bytes, stdout=sys.stderr, check=True, timeout=30)

    return {
        "schema": "payable-release-witness-v1",
        "submissionSha256": submission_sha256,
        "submission": submission,
        "proofA": fixture,
        "settlement": {
            **{field: acceptance[field] for field in ("chainId", "genesis", "domain", "batch", "commitment")},
            "checkpoint": replay["cut"],
            "state": checkpoint["cutState"]["rpc"],
        },
        "contract": {key: authorization[key] for key in ("contract", "module", "preStateRoot", "postStateRoot")},
        "bitcoin": {key: registration[key] for key in ("genesis", "fundingHeight", "fundingBlock", "refundHeight")},
        "claims": witness_claims(authorization, registration),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path, help="Restored capture with recorded acceptance and Bitcoin packages")
    parser.add_argument("submission_sha256", help="Digest selected from the verified acceptance archive")
    parser.add_argument("signature_verifier", type=Path, help="Pinned native Momentum signature verifier")
    parser.add_argument("proof_verifier", type=Path, help="Pinned offline Groth16 verifier")
    parser.add_argument("proof_key", type=Path, help="Pinned Ziren verification key")
    args = parser.parse_args()
    try:
        result = prepare(args.work, args.submission_sha256, args.signature_verifier, args.proof_verifier, args.proof_key)
    except (RegtestError, KeyError, OSError, TypeError, ValueError, subprocess.SubprocessError) as exc:
        detail = str(exc) if isinstance(exc, RegtestError) else type(exc).__name__
        parser.exit(1, f"Payable release witness refused: {detail}\n")
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))


if __name__ == "__main__":
    main()
