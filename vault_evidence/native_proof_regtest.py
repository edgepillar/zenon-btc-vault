"""Release a registered Taproot payout after verifying the accepted devnet proof."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess

from regtest import RegtestError, require, start_regtest
from regtest_taproot import require_open_window
from withdrawal_authorization import REGTEST_GENESIS

from .native_checkpoint import MAX_RECORD, SUCCESSORS
from .native_release import encode_accepted_input, replay_signed_checkpoint, verify_execution
from .proofs import digest32, read_json, write_private
from .regtest_release import TAPROOT_PROFILE, registered_target, release, taproot_funding_block, verify_proposed_authorization
from .release_proof_regtest import MISSING_PROOF, artifact_digest, proof_command, verify_selected_proof


INPUT = "accepted-release-input.json"
INTENT = "native-proof-intent.json"
BUNDLE = "accepted-release-proof.json"


def authenticated_witness(work, registration):
    require(registration["profile"] == TAPROOT_PROFILE and registration["genesis"] == REGTEST_GENESIS,
            "Expected a sponsored Taproot regtest registration")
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


def select_instance(work, input_sha):
    result = proof_command(work / "release-proof", "select-accepted", work / INPUT, input_sha)
    require(result.returncode == 0, "Could not select the accepted release proof instance")
    return digest32(result.stdout.strip()).hex()


def prepare(work, bitcoind):
    require(not any((work / name).exists() for name in (INPUT, INTENT, BUNDLE, "release.json")),
            "The native proof workspace already contains release evidence")
    registration = read_json(work / "registration.json", 16_384)
    withdrawal, _, payload, selected = authenticated_witness(work, registration)
    funding = taproot_funding_block(registration)
    with start_regtest(bitcoind, work / "bitcoin", resume=True) as rpc:
        height = require_open_window(rpc, withdrawal, funding)
        require(height > funding.height and not rpc.call("getrawmempool"),
                "Expected the unspent Taproot registration at its pending checkpoint")
        block = rpc.call("getbestblockhash")
    write_private(work / INPUT, payload)
    selected.update(instance=select_instance(work, selected["inputSha256"]), preProofHeight=height, preProofBlock=block)
    write_private(work / INTENT, (json.dumps(selected, separators=(",", ":")) + "\n").encode("ascii"))
    print(f"NATIVE_PROOF_SELECTED {selected['instance']} {selected['inputSha256']}")


def confirm(work, bitcoind):
    bundle = work / BUNDLE
    require(bundle.is_file(), MISSING_PROOF)
    require(not (work / "release.json").exists(), "The regtest release already has a receipt")
    registration = read_json(work / "registration.json", 16_384)
    _, eligible, _, selected = authenticated_witness(work, registration)
    intent = read_json(work / INTENT, 4096)
    instance = select_instance(work, selected["inputSha256"])
    require(all(intent.get(key) == value for key, value in selected.items()) and instance == intent["instance"],
            "The persisted native proof selection differs")
    bundle_sha = artifact_digest(bundle, 16_384)
    key_sha = artifact_digest(work / "release-key.bin", 4096)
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
        return {
            "instance": instance, "bundleSha256": bundle_sha, "verifyingKeySha256": key_sha,
            "inputSha256": selected["inputSha256"], "checkpointSha256": selected["checkpointSha256"],
            "proofASha256": selected["proofASha256"], "preProofHeight": height, "preProofBlock": intent["preProofBlock"],
        }

    release(work, bitcoind, registration, checkpoint_guard=checkpoint_guard, proof_guard=proof_guard)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("prepare", "confirm"))
    parser.add_argument("work", type=Path)
    parser.add_argument("bitcoind", type=Path)
    args = parser.parse_args()
    try:
        operation = prepare if args.mode == "prepare" else confirm
        operation(args.work, args.bitcoind)
    except (RegtestError, OSError, ValueError, KeyError, IndexError, TypeError, subprocess.SubprocessError) as exc:
        details = str(exc) if isinstance(exc, RegtestError) else type(exc).__name__
        parser.exit(1, f"Native proof release refused: {details}\n")


if __name__ == "__main__":
    main()
