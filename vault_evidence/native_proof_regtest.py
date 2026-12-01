"""Release a registered Taproot payout after verifying the accepted devnet proof."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess

from regtest import RegtestError, require, start_regtest
from regtest_taproot import require_open_window
from withdrawal_authorization import REGTEST_GENESIS

from . import praxis_payout
from .native_checkpoint import GENESIS, MAX_RECORD, SUCCESSORS
from .native_release import encode_accepted_input, replay_signed_checkpoint, verify_execution
from .proofs import digest32, read_json, write_private
from .regtest_release import (
    TAPROOT_PROFILE, registered_target, release, taproot_funding_block, taproot_release_state, verify_proposed_authorization,
)
from .release_proof_regtest import MISSING_PROOF, artifact_digest, proof_command, verify_selected_proof


INPUT = "accepted-release-input.json"
INTENT = "native-proof-intent.json"
BUNDLE = "accepted-release-proof.json"
REGISTRATION = praxis_payout.REGISTRATION


def registered_statement(work, contract, target, signed_digest, wrapper_setup_sha=None, *, schema=None, sp1_layout=None):
    if schema is None:
        schema = 1 if wrapper_setup_sha is None else 2
    require(type(schema) is int and schema in (1, *praxis_payout.WRAPPER_REGISTRATION_SCHEMAS),
            "Invalid proof registration schema")
    require(sp1_layout is None or schema == praxis_payout.SP1_REGISTRATION_SCHEMA,
            "Only an SP1 registration can select an SP1 layout")
    if schema == 1:
        require(wrapper_setup_sha is None, "The direct registration requires a native key")
    elif schema == praxis_payout.SP1_REGISTRATION_SCHEMA:
        require(wrapper_setup_sha is None, "The SP1 registration requires the pinned SP1 key")
    else:
        require(wrapper_setup_sha is not None, "The selected Praxis registration requires the wrapper setup digest")
    result = proof_command(work / "release-proof", "select-registration", contract, target, signed_digest)
    require(result.returncode == 0, "Could not select the registered release instance")
    statement = {
        "schema": schema, "instance": digest32(result.stdout.strip()).hex(),
        "contract": contract, "target": target, "signedBytesSha256": signed_digest,
        "setupSha256": artifact_digest(work / "setup" / "setup.json", 8192),
        "verifyingKeySha256": artifact_digest(work / "setup" / "release-bn254.vk", 64 * 1024),
    }
    if schema == praxis_payout.SP1_REGISTRATION_SCHEMA:
        key_sha = artifact_digest(work / praxis_payout.SP1_VERIFYING_KEY, 492)
        require(key_sha == praxis_payout.SP1_VERIFYING_KEY_SHA256, "The SP1 verifying key differs from its pin")
        statement.update(praxis_payout.sp1_registration_fields(sp1_layout))
    elif wrapper_setup_sha is not None:
        directory = work / "praxis-wrapper"
        wrapper = praxis_payout.pinned_record(directory, "setup.json", wrapper_setup_sha)
        require(wrapper.get("Schema") == "zenon-btc-vault/praxis-wrapper-setup-v1" and
                wrapper.get("SourceVerifyingKeySHA256") == statement["verifyingKeySha256"] and
                artifact_digest(directory / "praxis-release-wrapper.vk", 64 * 1024) ==
                wrapper["Stage"]["VerifyKey"]["SHA256"],
                "The Praxis wrapper setup differs from the registered verification keys")
        statement["praxisWrapperSetupSha256"] = wrapper_setup_sha
    return statement


def register(work, wrapper_setup_sha=None, *, schema=None, sp1_layout=None):
    registration = regtest_registration(work)
    _, target = registered_target(work, registration)
    _, _, pending, _ = verify_proposed_authorization(work, target)
    require(pending["genesis"] == GENESIS and not (work / "acceptance.json").exists(),
            "The proof registration requires the pending devnet proposal")
    signed_digest = sha256(bytes.fromhex(registration["signed"])).hexdigest()
    statement = registered_statement(work, pending["contract"], target.hex(), signed_digest,
                                     wrapper_setup_sha, schema=schema, sp1_layout=sp1_layout)
    write_private(work / REGISTRATION, (json.dumps(statement, separators=(",", ":")) + "\n").encode("ascii"))
    print(f"NATIVE_INSTANCE_REGISTERED {statement['instance']} {statement['verifyingKeySha256']}")


def regtest_registration(work):
    registration = read_json(work / "registration.json", 16_384)
    require(registration["profile"] == TAPROOT_PROFILE and registration["genesis"] == REGTEST_GENESIS,
            "Expected a sponsored Taproot regtest registration")
    return registration


def seal_praxis(work, registration_sha, ciphertext, byte_budget, *, encrypt_timeout=None, recover_only=False):
    require(not (work / "acceptance.json").exists(), "Praxis sealing requires the pending devnet proposal")
    registration = regtest_registration(work)
    _, target = registered_target(work, registration)
    _, _, pending, _ = verify_proposed_authorization(work, target)
    raw = bytes.fromhex(registration["signed"])
    original = praxis_payout.pinned_record(work, REGISTRATION, registration_sha)
    statement = registered_statement(work, pending["contract"], target.hex(), sha256(raw).hexdigest(),
                                     original.get("praxisWrapperSetupSha256"), schema=original["schema"],
                                     sp1_layout=original.get("praxisSp1Layout"))
    require(pending["genesis"] == GENESIS and statement == original,
            "The pending authorization differs from the selected Proof B registration")
    praxis_payout.write_seal(work, registration_sha, raw, ciphertext, byte_budget,
                            encrypt_timeout=encrypt_timeout, recover_only=recover_only)


def check_praxis(work, registration_sha, seal_sha, ciphertext):
    seal = praxis_payout.load_seal(work, registration_sha, seal_sha, accepted=False)
    praxis_payout.verify_ciphertext(ciphertext, seal, work=work)
    print(f"NATIVE_PRAXIS_SUBMISSION_CHECKED {seal_sha} {seal['ciphertextSha256']}")


def selected_seal(work, registration_sha, seal_sha):
    if seal_sha is None:
        require(not praxis_payout.requires_payout_opening(work), "The Praxis payout requires the pre-Settlement seal")
        if (work / REGISTRATION).exists():
            schema = read_json(work / REGISTRATION, 4096).get("schema")
            require(type(schema) is int and schema in (1, *praxis_payout.WRAPPER_REGISTRATION_SCHEMAS),
                    "Invalid proof registration schema")
            require(schema == 1,
                    "The registered Praxis wrapper requires the pre-Settlement seal")
        return None
    require(registration_sha is not None, "The Praxis payout requires the pre-Settlement proof registration")
    return praxis_payout.load_seal(work, registration_sha, seal_sha, accepted=True)


def authenticated_witness(work, registration, *, signed_digest=None):
    withdrawal, target = registered_target(work, registration)
    _, commitment, pending, contract_paths = verify_proposed_authorization(work, target)
    checker = work / "checker"
    _, eligible, journal, proof_a = verify_execution(
        work, commitment, pending, checker / "verify-groth16", checker / "groth16_vk.bin")
    checkpoint, _ = replay_signed_checkpoint(work, eligible, work / "verify-signatures")
    if signed_digest is None:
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
    original = praxis_payout.pinned_record(work, REGISTRATION, registration_sha)
    registered = registered_statement(work, selected["contract"], selected["target"], selected["signedBytesSha256"],
                                      original.get("praxisWrapperSetupSha256"), schema=original["schema"],
                                      sp1_layout=original.get("praxisSp1Layout"))
    require(registered == original and
            artifact_digest(work / INPUT, 48 * 1024) == selected["inputSha256"],
            "The accepted witness differs from the registered proof statement")
    return {
        "instance": registered["instance"], "setupSha256": registered["setupSha256"],
        "registrationSha256": registration_sha, "verifyingKeySha256": registered["verifyingKeySha256"],
    }


def prepare(work, bitcoind, registration_sha=None, *, seal_sha=None):
    require(not any((work / name).exists() for name in (INPUT, INTENT, BUNDLE, "release.json")),
            "The native proof workspace already contains release evidence")
    registration = regtest_registration(work)
    seal = selected_seal(work, registration_sha, seal_sha)
    withdrawal, _, payload, selected = authenticated_witness(
        work, registration, signed_digest=None if seal is None else seal["signedBytesSha256"])
    funding = taproot_funding_block(registration)
    with start_regtest(bitcoind, work / "bitcoin", resume=True) as rpc:
        height = require_open_window(rpc, withdrawal, funding)
        require(height > funding.height and not rpc.call("getrawmempool"),
                "Expected the unspent Taproot registration at its pending checkpoint")
        block = rpc.call("getbestblockhash")
    write_private(work / INPUT, payload)
    selected.update(proof_selection(work, selected, registration_sha), preProofHeight=height, preProofBlock=block)
    if seal is not None:
        selected.update(praxisSealSha256=seal_sha, ciphertextSha256=seal["ciphertextSha256"])
    write_private(work / INTENT, (json.dumps(selected, separators=(",", ":")) + "\n").encode("ascii"))
    print(f"NATIVE_PROOF_SELECTED {selected['instance']} {selected['inputSha256']}")


def require_pre_proof_checkpoint(rpc, registration, intent):
    height = intent["preProofHeight"]
    require(type(height) is int and registration["height"] < height <= rpc.call("getblockcount") and
            rpc.call("getblockhash", height) == intent["preProofBlock"],
            "The regtest chain differs from its pre-proof checkpoint")
    return height


def check_praxis_regtest(work, bitcoind, registration, withdrawal, intent):
    with start_regtest(bitcoind, work / "bitcoin", resume=True) as rpc:
        require_pre_proof_checkpoint(rpc, registration, intent)
        require(not rpc.call("getrawmempool"), "The Bitcoin mempool changed before Praxis opening")
        _, height, _ = taproot_release_state(rpc, withdrawal, registration)
    return height


def recheck_selected_release(work, registration, registration_sha, seal, seal_sha):
    withdrawal, eligible, _, selected = authenticated_witness(
        work, registration, signed_digest=None if seal is None else seal["signedBytesSha256"])
    intent = read_json(work / INTENT, 4096)
    selected.update(proof_selection(work, selected, registration_sha))
    if seal is not None:
        selected.update(praxisSealSha256=seal_sha, ciphertextSha256=seal["ciphertextSha256"])
    require(all(intent.get(key) == value for key, value in selected.items()),
            "The persisted native proof selection differs")
    return withdrawal, eligible, selected, intent


def confirm(work, bitcoind, registration_sha=None, *, seal_sha=None, ciphertext=None, opened_payout=None,
            baby_steps=None, giant_steps=None, proof_b_sha=None, sp1_proof_sha=None):
    bundle = work / BUNDLE
    require(bundle.is_file(), MISSING_PROOF)
    require(not (work / "release.json").exists(), "The regtest release already has a receipt")
    bundle_sha = artifact_digest(bundle, 16_384)
    if proof_b_sha is not None:
        require(bundle_sha == digest32(proof_b_sha).hex(), "The retained Proof B digest differs")
    registration = regtest_registration(work)
    seal = selected_seal(work, registration_sha, seal_sha)
    require(seal is not None or sp1_proof_sha is None, "The SP1 proof pin requires the pre-Settlement seal")
    withdrawal, eligible, selected, intent = recheck_selected_release(
        work, registration, registration_sha, seal, seal_sha)
    instance = selected["instance"]
    key_sha = (artifact_digest(work / "release-key.bin", 4096) if registration_sha is None
               else selected["verifyingKeySha256"])
    verify_selected_proof(work / "release-proof", bundle, bundle_sha, key_sha, instance)
    print(f"NATIVE_PROOF_VERIFIED {instance} {bundle_sha}", flush=True)
    payout = None
    if seal is not None:
        height = check_praxis_regtest(work, bitcoind, registration, withdrawal, intent)
        print(f"NATIVE_PRAXIS_REGTEST_CHECKED height={height}", flush=True)
        opening = {"sp1_proof_sha": sp1_proof_sha} if sp1_proof_sha is not None else {}
        payout = praxis_payout.open_payout(work, bundle, bundle_sha, seal, ciphertext, opened_payout,
                                         baby_steps, giant_steps, **opening)

    def checkpoint_guard(view):
        require(view == eligible, "Settlement changed after proof verification")
        return {"requiredSuccessors": SUCCESSORS, "cut": selected["cut"]}

    def proof_guard(rpc, _):
        height = require_pre_proof_checkpoint(rpc, registration, intent)
        receipt = {
            "instance": instance, "bundleSha256": bundle_sha, "verifyingKeySha256": key_sha,
            "inputSha256": selected["inputSha256"], "checkpointSha256": selected["checkpointSha256"],
            "proofASha256": selected["proofASha256"], "preProofHeight": height, "preProofBlock": intent["preProofBlock"],
        }
        if registration_sha is not None:
            receipt["registrationSha256"] = selected["registrationSha256"]
        if seal is not None:
            receipt["praxisCiphertext"] = {
                "sealSha256": seal_sha, "ciphertextSha256": seal["ciphertextSha256"],
                "ciphertextBytes": seal["ciphertextBytes"], "signedBytesSha256": seal["signedBytesSha256"],
            }
            if sp1_proof_sha is not None:
                receipt["praxisCiphertext"]["sp1ProofSha256"] = digest32(sp1_proof_sha).hex()
        return receipt

    release(work, bitcoind, registration, checkpoint_guard=checkpoint_guard, proof_guard=proof_guard, signed_payout=payout)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("register", "seal-praxis", "check-praxis", "prepare", "confirm"))
    parser.add_argument("work", type=Path)
    parser.add_argument("bitcoind", type=Path)
    parser.add_argument("--registration-sha256")
    parser.add_argument("--praxis-wrapper-setup-sha256")
    layouts = parser.add_mutually_exclusive_group()
    layouts.add_argument("--praxis-compact-wrapper", dest="registration_schema", action="store_const", const=3)
    layouts.add_argument("--praxis-optimized-wrapper", dest="registration_schema", action="store_const", const=4)
    layouts.add_argument("--praxis-fused-wrapper", dest="registration_schema", action="store_const", const=5)
    layouts.add_argument("--praxis-sp1-wrapper", dest="registration_schema", action="store_const",
                         const=praxis_payout.SP1_REGISTRATION_SCHEMA)
    parser.add_argument("--praxis-sp1-layout", choices=(praxis_payout.SP1_WINDOWED_LAYOUT,))
    parser.add_argument("--praxis-seal-sha256")
    parser.add_argument("--praxis-ciphertext", type=Path)
    parser.add_argument("--praxis-byte-budget", type=int)
    sealing = parser.add_mutually_exclusive_group()
    sealing.add_argument("--praxis-encrypt-timeout", type=int, help="Seconds to wait for the native encryptor")
    sealing.add_argument("--praxis-recover-seal", action="store_true",
                         help="Verify a completed ciphertext without starting encryption")
    parser.add_argument("--praxis-opened-payout", type=Path)
    parser.add_argument("--praxis-baby-steps", type=int)
    parser.add_argument("--praxis-giant-steps", type=int)
    parser.add_argument("--proof-b-sha256")
    parser.add_argument("--praxis-sp1-proof-sha256")
    args = parser.parse_args()
    if args.mode == "register" and args.registration_sha256 is not None:
        parser.error("register produces the initial registration")
    if args.mode != "register" and args.praxis_wrapper_setup_sha256 is not None:
        parser.error("the Praxis wrapper setup is selected during registration")
    if args.mode != "confirm" and args.proof_b_sha256 is not None:
        parser.error("the retained Proof B digest is selected during confirmation")
    if args.registration_schema is not None and args.mode != "register":
        parser.error("the Praxis wrapper is selected during registration")
    if args.praxis_sp1_layout is not None and (
        args.mode != "register" or args.registration_schema != praxis_payout.SP1_REGISTRATION_SCHEMA
    ):
        parser.error("the Praxis SP1 layout requires an SP1 registration")
    if args.registration_schema in (3, 4, 5) and not args.praxis_wrapper_setup_sha256:
        parser.error("the selected Praxis wrapper requires the wrapper setup digest")
    if args.praxis_sp1_proof_sha256 is not None and (args.mode != "confirm" or args.praxis_seal_sha256 is None):
        parser.error("the SP1 proof pin requires confirmation and the original seal digest")
    if args.mode in ("seal-praxis", "check-praxis") and (not args.registration_sha256 or args.praxis_ciphertext is None):
        parser.error("the Praxis command requires the proof registration digest and ciphertext path")
    if args.mode == "seal-praxis" and not 0 < (args.praxis_byte_budget or 0) < 1 << 63:
        parser.error("seal-praxis requires a positive ciphertext byte budget")
    if args.praxis_encrypt_timeout is not None and (args.mode != "seal-praxis" or args.praxis_encrypt_timeout <= 0):
        parser.error("the Praxis encryption timeout requires seal-praxis and a positive number of seconds")
    if args.praxis_recover_seal and args.mode != "seal-praxis":
        parser.error("Praxis seal recovery requires seal-praxis")
    if args.mode == "check-praxis" and not args.praxis_seal_sha256:
        parser.error("check-praxis requires the original seal digest")
    if args.mode == "confirm" and args.praxis_seal_sha256 is not None and (
        args.praxis_ciphertext is None or args.praxis_opened_payout is None or
        min(args.praxis_baby_steps or 0, args.praxis_giant_steps or 0) <= 0
    ):
        parser.error("the Praxis confirmation requires a ciphertext, payout path and positive search limits")
    if args.mode == "confirm" and args.praxis_seal_sha256 is None and any(
        value is not None for value in (args.praxis_ciphertext, args.praxis_opened_payout,
                                       args.praxis_baby_steps, args.praxis_giant_steps, args.praxis_byte_budget)
    ):
        parser.error("the Praxis confirmation requires the original seal digest")
    try:
        if args.mode == "register":
            register(args.work, args.praxis_wrapper_setup_sha256, schema=args.registration_schema,
                     sp1_layout=args.praxis_sp1_layout)
        elif args.mode == "seal-praxis":
            seal_praxis(args.work, args.registration_sha256, args.praxis_ciphertext, args.praxis_byte_budget,
                        encrypt_timeout=args.praxis_encrypt_timeout, recover_only=args.praxis_recover_seal)
        elif args.mode == "check-praxis":
            check_praxis(args.work, args.registration_sha256, args.praxis_seal_sha256, args.praxis_ciphertext)
        elif args.mode == "prepare":
            prepare(args.work, args.bitcoind, args.registration_sha256, seal_sha=args.praxis_seal_sha256)
        else:
            confirm(args.work, args.bitcoind, args.registration_sha256, seal_sha=args.praxis_seal_sha256,
                    ciphertext=args.praxis_ciphertext, opened_payout=args.praxis_opened_payout,
                    baby_steps=args.praxis_baby_steps, giant_steps=args.praxis_giant_steps,
                    proof_b_sha=args.proof_b_sha256, sp1_proof_sha=args.praxis_sp1_proof_sha256)
    except (RegtestError, OSError, ValueError, KeyError, IndexError, TypeError, subprocess.SubprocessError) as exc:
        details = str(exc) if isinstance(exc, RegtestError) else type(exc).__name__
        parser.exit(1, f"Native proof release refused: {details}\n")


if __name__ == "__main__":
    main()
