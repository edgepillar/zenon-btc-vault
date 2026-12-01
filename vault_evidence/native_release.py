"""Prepare a release proof witness from one completed devnet and regtest run."""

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
from .praxis_payout import (
    REGISTRATION, SEAL, SP1_PROOF, SP1_PROOF_BYTES, SP1_REGISTRATION_SCHEMA, SP1_VERIFYING_KEY,
    load_seal, sp1_registration_fields, verify_layout,
)
from .proofs import b64, digest32, read_json, write_private, zenon_address_bytes
from .regtest_release import TAPROOT_PROFILE, verify_eligible_batch, verify_proposed_authorization
from .release_audit import derive_journal
from .release_proof_regtest import artifact_digest, proof_command, verify_selected_proof


OBSERVED_RUN = 46115346873
OBSERVED_REVISION = "e897ff850c35bddc57e8e094db10f45b7ab9dbdf"
REGISTERED_SOURCE = "registered-source"
ARCHIVES = {
    "proposal": CAPTURE_LIMITS,
    "groth16": {"fixture.json": 8192, "fixture.sha256": 1024},
    "acceptance": {"acceptance.json": 96 * 1024},
    "result": {"release.json": 4096, "release.sha256": 1024,
               "native-checkpoint.json": MAX_RECORD, "native-replay.json": 4096},
    "registered-instance": {REGISTRATION: 4096, "setup/setup.json": 8192, "setup/release-bn254.vk": 64 * 1024},
    "proof-b": {"accepted-release-input.json": 48 * 1024, "accepted-release-proof.json": 16_384,
                "native-proof-intent.json": 4096},
    "praxis-seal": {SEAL: 4096, "praxis-wrapper/setup.json": 8192,
                    "praxis-wrapper/praxis-release-wrapper.vk": 64 * 1024},
    "praxis-sp1-seal": {SEAL: 4096, SP1_VERIFYING_KEY: 492},
    "sp1-proof-b": {SP1_PROOF: SP1_PROOF_BYTES},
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
    if name in ("registered-instance", "proof-b", "praxis-seal", "praxis-sp1-seal", "sp1-proof-b"):
        directory /= REGISTERED_SOURCE
    for member, payload in data.items():
        destination = directory / member
        destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        write_private(destination, payload)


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


def replay_registered_proof(directory, receipt, payload, journal, proof_a, *, praxis, sp1=False):
    retained = directory / REGISTERED_SOURCE
    registration_limits = ARCHIVES["registered-instance"]
    proof_limits = ARCHIVES["proof-b"]
    registration_bytes = read_member(retained, REGISTRATION, registration_limits[REGISTRATION])
    setup_bytes = read_member(retained, "setup/setup.json", registration_limits["setup/setup.json"])
    key_bytes = read_member(retained, "setup/release-bn254.vk", registration_limits["setup/release-bn254.vk"])
    key_sha = sha256(key_bytes).hexdigest()
    setup = json.loads(setup_bytes)
    require(setup["Schema"] == "zenon-btc-vault/registered-proof-setup-v1" and
            setup["Stages"]["release-bn254"]["VerifyKey"] == {"Bytes": len(key_bytes), "SHA256": key_sha},
            "The retained Proof B key differs from the pre-Settlement setup")

    tool = directory / "release-proof"
    bitcoin = receipt["bitcoin"]
    contract = receipt["zeno"]["contract"]
    signed_digest = bitcoin["signedBytesSha256"]
    result = proof_command(tool, "select-registration", contract, receipt["target"], signed_digest)
    require(result.returncode == 0, "Could not derive the retained Proof B instance")
    instance = digest32(result.stdout.strip()).hex()
    original_registration = json.loads(registration_bytes)
    schema = original_registration.get("schema")
    schemas = (SP1_REGISTRATION_SCHEMA,) if sp1 else ((4, 5) if praxis else (1,))
    require(type(schema) is int and schema in schemas,
            "The retained Proof B registration schema differs from the release mode")
    registration = {
        "schema": schema, "instance": instance, "contract": contract, "target": receipt["target"],
        "signedBytesSha256": signed_digest, "setupSha256": sha256(setup_bytes).hexdigest(),
        "verifyingKeySha256": key_sha,
    }
    if sp1:
        registration.update(sp1_registration_fields(original_registration.get("praxisSp1Layout")))
    elif praxis:
        registration["praxisWrapperSetupSha256"] = digest32(original_registration["praxisWrapperSetupSha256"]).hex()
    require(original_registration == registration, "The retained Proof B registration differs from the payout")

    original = "accepted-release-input.json"
    require(read_member(retained, original, proof_limits[original]) == payload,
            "The retained Proof B input differs from the reconstructed Settlement input")
    proof = receipt["releaseProof"]
    intent = read_json(retained / "native-proof-intent.json", proof_limits["native-proof-intent.json"])
    height = proof["preProofHeight"]
    require(type(height) is int and bitcoin["fundingHeight"] < height <= bitcoin["releaseTipHeight"],
            "The recorded pre-proof Bitcoin height is outside the release window")
    digest32(proof["preProofBlock"])
    pins = {
        "instance": instance, "registrationSha256": sha256(registration_bytes).hexdigest(), "verifyingKeySha256": key_sha,
        "proofASha256": proof_a, "inputSha256": sha256(payload).hexdigest(),
        "checkpointSha256": artifact_digest(directory / "native-checkpoint.json", MAX_RECORD),
        "preProofHeight": height, "preProofBlock": proof["preProofBlock"],
    }
    expected_intent = {
        **pins, "schema": 1, "contract": contract, "target": receipt["target"], "signedBytesSha256": signed_digest,
        "setupSha256": registration["setupSha256"], "journal": journal, "eligibleMomentum": receipt["zeno"]["eligibleMomentum"],
        "cut": receipt["nativeCheckpoint"]["cut"], "fundingBlock": bitcoin["fundingTip"],
    }
    if praxis:
        sealed = proof["praxisCiphertext"]
        seal = load_seal(directory, pins["registrationSha256"], sealed["sealSha256"], accepted=True, records=retained)
        expected_seal = {
            "sealSha256": sealed["sealSha256"], "ciphertextSha256": seal["ciphertextSha256"],
            "ciphertextBytes": seal["ciphertextBytes"], "signedBytesSha256": signed_digest,
        }
        if sp1:
            outer_sha = digest32(sealed["sp1ProofSha256"]).hex()
            expected_seal["sp1ProofSha256"] = outer_sha
        require(sealed == expected_seal, "The Praxis seal differs from the recorded payout")
        verify_witness_block(bitcoin, pre_proof_height=height, pre_proof_block=proof["preProofBlock"])
        expected_intent.update(praxisSealSha256=sealed["sealSha256"], ciphertextSha256=seal["ciphertextSha256"])
        verify_layout(directory, seal, records=retained)
    bundle = retained / "accepted-release-proof.json"
    bundle_sha = artifact_digest(bundle, proof_limits[bundle.name])
    require(all(proof.get(key) == value for key, value in pins.items()) and proof["bundleSha256"] == bundle_sha and
            all(intent.get(key) == value for key, value in expected_intent.items()),
            "The Proof B intent, bundle and recorded payout differ")
    verify_selected_proof(tool, bundle, bundle_sha, key_sha, instance)
    if sp1:
        result = proof_command(tool, "verify-registered-sp1", retained, pins["registrationSha256"],
                               retained / SP1_PROOF, outer_sha)
        verified_line = (f"RELEASE_REGISTERED_SP1_VERIFIED registration_sha256={pins['registrationSha256']} "
                         f"proof_sha256={outer_sha}")
        require(result.returncode == 0 and result.stdout.splitlines().count(verified_line) == 1,
                "The exact SP1 proof did not verify against the registered Proof B")
    verified = {**pins, "bundleSha256": bundle_sha}
    if praxis:
        verified["praxisCiphertext"] = sealed
        verified["regtestWitness"] = {field: bitcoin[field] for field in (
            "txid", "wtxid", "block", "height", "confirmations", "signedBytesSha256",
        )}
    return verified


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
        "proofASha256": proof_a, "acceptedHeight": accepted["height"], "settlementSend": accepted["send"],
        "checkpoint": selected,
        "cut": checkpoint["cut"], "headerSignaturesReplayed": replay["headerSignatures"],
        "cutStatePathsReplayed": replay["cutStatePaths"], "recordedRegtestTxid": bitcoin["txid"],
        "recordedPayoutSats": bitcoin["payoutSats"],
    }
    registered = source["jobs"].get("registeredProofB", False)
    require(registered == ("registrationSha256" in receipt.get("releaseProof", {})),
            "The recorded Proof B registration differs from the source job")
    praxis = source["jobs"].get("praxisCiphertext", False)
    sp1 = source["jobs"].get("sp1ProofB", False)
    acceptance = read_json(directory / "acceptance.json", ARCHIVES["acceptance"]["acceptance.json"])
    require(praxis == ("praxisCiphertext" in receipt.get("releaseProof", {})) == ("praxisSealSha256" in acceptance) and
            (not praxis or registered), "The recorded Praxis seal differs from the source job")
    sealed = receipt.get("releaseProof", {}).get("praxisCiphertext", {})
    require(type(sp1) is bool and sp1 == ("sp1ProofSha256" in sealed) and (not sp1 or praxis),
            "The recorded SP1 proof differs from the source job")
    if registered:
        result["registeredProofB"] = replay_registered_proof(directory, receipt, payload, journal, proof_a,
                                                            praxis=praxis, sp1=sp1)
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
    audit_parser = modes.add_parser("audit")
    audit_parser.add_argument("directory", type=Path)
    audit_parser.add_argument("verifier", type=Path)
    audit_parser.add_argument("key", type=Path)
    audit_parser.add_argument("signature_verifier", type=Path)
    args = parser.parse_args()
    try:
        if args.mode == "unpack":
            unpack_archive(args.directory, args.name, args.profile, args.bytes, args.digest)
        else:
            print(json.dumps(audit(args.directory, args.verifier, args.key, args.signature_verifier), separators=(",", ":")))
    except (BadZipFile, RegtestError, OSError, ValueError, KeyError, IndexError, TypeError, AttributeError,
            OverflowError, StructError, subprocess.SubprocessError) as exc:
        detail = str(exc) if isinstance(exc, RegtestError) else type(exc).__name__
        parser.exit(1, f"Accepted release evidence failed: {detail}\n")


if __name__ == "__main__":
    main()
