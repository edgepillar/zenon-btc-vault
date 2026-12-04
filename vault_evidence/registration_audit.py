"""Check a pending Proof B registration against a verified capture."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from subprocess import SubprocessError
import sys
from zipfile import BadZipFile

from regtest import RegtestError, require

from .archives import checked_archive, read_member
from .proofs import digest32
from .release_proof_regtest import proof_command


REGISTRATION = "native-proof-registration.json"
SETUP = "setup/setup.json"
OUTER_KEY = "setup/release-bn254.vk"
MEMBER_LIMITS = {REGISTRATION: 4096, SETUP: 8192, OUTER_KEY: 64 * 1024}
STAGES = {"release-segment", "release-paths", "release-bn254"}
STATEMENT_FIELDS = {"schema", "contract", "instance", "target", "signedBytesSha256", "setupSha256", "verifyingKeySha256"}


def pin(record, limit):
    require(set(record) == {"Bytes", "SHA256"} and type(record["Bytes"]) is int and
            0 < record["Bytes"] <= limit, "Invalid size or fields in setup pin")
    return digest32(record["SHA256"]).hex()


def verify_registration(stream, byte_count, digest, contract, target_digest, verifier):
    with checked_archive(stream, byte_count, digest, MEMBER_LIMITS) as root:
        statement_bytes = read_member(root, REGISTRATION, MEMBER_LIMITS[REGISTRATION])
        setup_bytes = read_member(root, SETUP, MEMBER_LIMITS[SETUP])
        key_bytes = read_member(root, OUTER_KEY, MEMBER_LIMITS[OUTER_KEY])

    statement = json.loads(statement_bytes)
    require(set(statement) == STATEMENT_FIELDS and type(statement["schema"]) is int and statement["schema"] == 1,
            "Unexpected registration schema or fields")
    target = statement["target"]
    signed = digest32(statement["signedBytesSha256"]).hex()
    require(statement["contract"] == digest32(contract).hex() and
            sha256((target + "\n").encode("ascii")).digest() == digest32(target_digest),
            "The registration does not bind the verified proposal and Taproot target")

    setup = json.loads(setup_bytes)
    require(setup["Schema"] == "zenon-btc-vault/registered-proof-setup-v1" and set(setup["Stages"]) == STAGES,
            "Unexpected registered setup schema or stages")
    program_sha = pin(setup["Program"], 128 << 20)
    for stage in setup["Stages"].values():
        require(type(stage["Constraints"]) is int and stage["Constraints"] > 0, "Invalid setup constraint count")
        pin(stage["ProvingKey"], 4 << 30)
        pin(stage["VerifyKey"], 64 << 10)
    setup_sha = sha256(setup_bytes).hexdigest()
    key_sha = sha256(key_bytes).hexdigest()
    require(statement["setupSha256"] == setup_sha and statement["verifyingKeySha256"] == key_sha and
            setup["Stages"]["release-bn254"]["VerifyKey"] == {"Bytes": len(key_bytes), "SHA256": key_sha},
            "The registration, manifest and archived outer verifying key differ")
    selected = proof_command(verifier, "select-registration", contract, target, signed)
    require(selected.returncode == 0 and digest32(selected.stdout.strip()) == digest32(statement["instance"]),
            "The archived instance differs from the verifier-selected registration")

    return {"archiveSha256": digest, "registrationSha256": sha256(statement_bytes).hexdigest(),
            "setupSha256": setup_sha, "verifyingKeySha256": key_sha, "instance": statement["instance"],
            "recordedProverSha256": program_sha, "recordedProverBytes": setup["Program"]["Bytes"],
            "outerConstraints": setup["Stages"]["release-bn254"]["Constraints"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bytes", type=int)
    parser.add_argument("sha256")
    parser.add_argument("contract")
    parser.add_argument("target_digest")
    parser.add_argument("verifier", type=Path)
    args = parser.parse_args()
    try:
        result = verify_registration(
            sys.stdin.buffer, args.bytes, args.sha256, args.contract, args.target_digest, args.verifier)
        print(json.dumps(result, sort_keys=True))
    except (BadZipFile, KeyError, OSError, RegtestError, SubprocessError, TypeError, ValueError) as exc:
        message = str(exc) if isinstance(exc, RegtestError) else type(exc).__name__
        parser.exit(1, f"Registration audit failed: {message}\n")


if __name__ == "__main__":
    main()
