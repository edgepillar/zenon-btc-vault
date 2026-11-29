"""Release a registered Taproot payout after verifying the accepted devnet proof."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess

from regtest import RegtestError, require, start_regtest
from regtest_taproot import require_open_window
from withdrawal_authorization import REGTEST_GENESIS

from .native_checkpoint import GENESIS, MAX_RECORD, SUCCESSORS
from .native_release import encode_accepted_input, replay_signed_checkpoint, verify_execution
from .proofs import digest32, read_json, write_private
from .regtest_release import TAPROOT_PROFILE, registered_target, release, taproot_funding_block, verify_proposed_authorization
from .release_proof_regtest import MISSING_PROOF, artifact_digest, proof_command, verify_selected_proof


INPUT = "accepted-release-input.json"
INTENT = "native-proof-intent.json"
BUNDLE = "accepted-release-proof.json"
REGISTRATION = "native-proof-registration.json"


def registered_statement(work, contract, target, signed_digest):
    result = proof_command(work / "release-proof", "select-registration", contract, target, signed_digest)
    require(result.returncode == 0, "Could not select the registered release instance")
    return {
        "schema": 1, "instance": digest32(result.stdout.strip()).hex(),
        "contract": contract, "target": target, "signedBytesSha256": signed_digest,
        "setupSha256": artifact_digest(work / "setup" / "setup.json", 8192),
        "verifyingKeySha256": artifact_digest(work / "setup" / "release-bn254.vk", 64 * 1024),
    }


def register(work):
    registration = regtest_registration(work)
    _, target = registered_target(work, registration)
    _, _, pending, _ = verify_proposed_authorization(work, target)
    require(pending["genesis"] == GENESIS and not (work / "acceptance.json").exists(),
            "The proof registration requires the pending devnet proposal")
    signed_digest = sha256(bytes.fromhex(registration["signed"])).hexdigest()
    statement = registered_statement(work, pending["contract"], target.hex(), signed_digest)
    write_private(work / REGISTRATION, (json.dumps(statement, separators=(",", ":")) + "\n").encode("ascii"))
    print(f"NATIVE_INSTANCE_REGISTERED {statement['instance']} {statement['verifyingKeySha256']}")


def regtest_registration(work):
    registration = read_json(work / "registration.json", 16_384)
    require(registration["profile"] == TAPROOT_PROFILE and registration["genesis"] == REGTEST_GENESIS,
            "Expected a sponsored Taproot regtest registration")
    return registration


def authenticated_witness(work, registration):
    withdrawal, target = registered_target(work, registration)
    _, commitment, pending, contract_paths = verify_proposed_authorization(work, target)
    checker = work / "checker"
    _, eligible, journal, proof_a = verify_execution(
        work, commitment, pending, checker / "verify-groth16", checker / "groth16_vk.bin")
    checkpoint, _ = replay_signed_checkpoint(work, eligible, work / "verify-signatures")
    signed_digest = sha256(bytes.fromhex(registration["signed"])).hexdigest()
    payload = encode_accepted_input(eligible, contract_paths, target, signed_digest)
    selected = {
        "schema": 1,
        "contract": pending["contract"],
        "target": target.hex(),
        "inputSha256": sha256(payload).hexdigest(),
        "signedBytesSha256": signed_digest,
        "journal": journal,
        "proofASha256": proof_a,
        "checkpointSha256": artifact_digest(work / "native-checkpoint.json", MAX_RECORD),
        "eligibleMomentum": checkpoint["selected"]["hash"],
        "cut": checkpoint["cut"],
        "fundingBlock": taproot_funding_block(registration).block_hash,
    }
    return withdrawal, eligible, payload, selected


def proof_selection(work, selected, registration_sha):
    if registration_sha is None:
        result = proof_command(work / "release-proof", "select-accepted", work / INPUT, selected["inputSha256"])
        require(result.returncode == 0, "Could not select the accepted release proof instance")
        return {"instance": digest32(result.stdout.strip()).hex()}
    require(artifact_digest(work / REGISTRATION, 4096) == registration_sha, "The original proof registration differs")
    registered = registered_statement(work, selected["contract"], selected["target"], selected["signedBytesSha256"])
    require(registered == read_json(work / REGISTRATION, 4096) and
            artifact_digest(work / INPUT, 48 * 1024) == selected["inputSha256"],
            "The accepted witness differs from the registered proof statement")
    return {
        "instance": registered["instance"], "setupSha256": registered["setupSha256"],
        "registrationSha256": registration_sha, "verifyingKeySha256": registered["verifyingKeySha256"],
    }


def prepare(work, bitcoind, registration_sha=None):
    require(not any((work / name).exists() for name in (INPUT, INTENT, BUNDLE, "release.json")),
            "The native proof workspace already contains release evidence")
    registration = regtest_registration(work)
    withdrawal, _, payload, selected = authenticated_witness(work, registration)
    funding = taproot_funding_block(registration)
    with start_regtest(bitcoind, work / "bitcoin", resume=True) as rpc:
        height = require_open_window(rpc, withdrawal, funding)
        require(height > funding.height and not rpc.call("getrawmempool"),
                "Expected the unspent Taproot registration at its pending checkpoint")
        block = rpc.call("getbestblockhash")
    write_private(work / INPUT, payload)
    selected.update(proof_selection(work, selected, registration_sha), preProofHeight=height, preProofBlock=block)
    write_private(work / INTENT, (json.dumps(selected, separators=(",", ":")) + "\n").encode("ascii"))
    print(f"NATIVE_PROOF_SELECTED {selected['instance']} {selected['inputSha256']}")


def confirm(work, bitcoind, registration_sha=None):
    bundle = work / BUNDLE
    require(bundle.is_file(), MISSING_PROOF)
    require(not (work / "release.json").exists(), "The regtest release already has a receipt")
    registration = regtest_registration(work)
    _, eligible, _, selected = authenticated_witness(work, registration)
    intent = read_json(work / INTENT, 4096)
    selected.update(proof_selection(work, selected, registration_sha))
    require(all(intent.get(key) == value for key, value in selected.items()),
            "The persisted native proof selection differs")
    instance = selected["instance"]
    bundle_sha = artifact_digest(bundle, 16_384)
    key_sha = (artifact_digest(work / "release-key.bin", 4096) if registration_sha is None
               else selected["verifyingKeySha256"])
    verify_selected_proof(work / "release-proof", bundle, bundle_sha, key_sha, instance)
    print(f"NATIVE_PROOF_VERIFIED {instance} {bundle_sha}", flush=True)

    def checkpoint_guard(view):
        require(view == eligible, "Settlement changed after proof verification")
        return {"requiredSuccessors": SUCCESSORS, "cut": selected["cut"]}

    def proof_guard(rpc, _):
        height = intent["preProofHeight"]
        require(type(height) is int and registration["height"] < height <= rpc.call("getblockcount") and
                rpc.call("getblockhash", height) == intent["preProofBlock"],
                "The regtest chain differs from its pre-proof checkpoint")
        receipt = {
            "instance": instance, "bundleSha256": bundle_sha, "verifyingKeySha256": key_sha,
            "inputSha256": selected["inputSha256"], "checkpointSha256": selected["checkpointSha256"],
            "proofASha256": selected["proofASha256"], "preProofHeight": height, "preProofBlock": intent["preProofBlock"],
        }
        if registration_sha is not None:
            receipt["registrationSha256"] = selected["registrationSha256"]
        return receipt

    release(work, bitcoind, registration, checkpoint_guard=checkpoint_guard, proof_guard=proof_guard)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("register", "prepare", "confirm"))
    parser.add_argument("work", type=Path)
    parser.add_argument("bitcoind", type=Path)
    parser.add_argument("--registration-sha256")
    args = parser.parse_args()
    if args.mode == "register" and args.registration_sha256 is not None:
        parser.error("register produces the initial registration")
    try:
        if args.mode == "register":
            register(args.work)
        else:
            operation = prepare if args.mode == "prepare" else confirm
            operation(args.work, args.bitcoind, args.registration_sha256)
    except (RegtestError, OSError, ValueError, KeyError, IndexError, TypeError, subprocess.SubprocessError) as exc:
        details = str(exc) if isinstance(exc, RegtestError) else type(exc).__name__
        parser.exit(1, f"Native proof release refused: {details}\n")


if __name__ == "__main__":
    main()
