"""Verify a projected SP1 archive against a locally selected Vault registration."""

import argparse
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import stat
import subprocess
import sys
from zipfile import BadZipFile, ZipFile

from regtest import RegtestError, require

from .proofs import digest32


PROFILE_SCHEMA = "zenon-btc-vault/projected-sp1-profile-v1"
PROJECTION = {"publicSlots": [0, 1, 3], "exitCode": 0, "nonce": 0}
# The SP1 program key and recursion root are fixed by the selected outer verifier.
PROGRAM_KEY = bytes.fromhex("004e38a45e9b0c0f3f007a149dddeb9b4d2c682a47977bc75aa56b2e63013511")
RECURSION_ROOT = bytes.fromhex("002f850ee998974d6cc00e50cd0814b098c05bfade466d28573240d057f25352")
SIZES = {"verifying-key.bin": 360, "proof.bin": 128, "public-inputs.bin": 96}
MAX_ARCHIVE_BYTES = 4096
MAX_MANIFEST_BYTES = 4096


def read_verified_profile(stream, size, archive_sha, instance, native_key, projected_key):
    require(0 < size <= MAX_ARCHIVE_BYTES, "Projected profile archive exceeds its transport limit")
    raw = stream.read(size + 1)
    require(len(raw) == size and sha256(raw).digest() == digest32(archive_sha),
            "Projected profile archive differs from the selected artifact")

    members = {}
    with ZipFile(BytesIO(raw)) as archive:
        infos = archive.infolist()
        names = {*SIZES, "manifest.json"}
        require(len(infos) == len(names) and {info.filename for info in infos} == names,
                "Unexpected projected profile archive members")
        for info in infos:
            require(stat.S_IFMT(info.external_attr >> 16) in (0, stat.S_IFREG),
                    "Projected profile members must be regular files")
            if info.filename == "manifest.json":
                require(0 < info.file_size <= MAX_MANIFEST_BYTES, "Projected profile manifest size differs")
            else:
                require(info.file_size == SIZES[info.filename], "Projected profile member size differs")
            with archive.open(info) as source:
                data = source.read(info.file_size + 1)
            require(len(data) == info.file_size, "Projected profile member size differs")
            members[info.filename] = data

    manifest = json.loads(members.pop("manifest.json"))
    require(manifest["schema"] == PROFILE_SCHEMA and manifest["projection"] == PROJECTION,
            "Projected profile uses a different SP1 layout")
    require((manifest["instance"], manifest["proofBKeySha256"]) == (instance, native_key),
            "Projected profile refers to a different release registration")
    files = {name: {"bytes": len(data), "sha256": sha256(data).hexdigest()} for name, data in members.items()}
    require(manifest["files"] == files, "Projected profile member digests differ from the manifest")
    require(sha256(members["verifying-key.bin"]).digest() == digest32(projected_key),
            "Projected verifier key differs from the registered key")

    # The existing SP1 statement hashes the instance followed by the native key digest.
    journal_be = bytearray(sha256(digest32(instance) + digest32(native_key)).digest())
    journal_be[0] &= 0x1F
    # Arkworks serializes each scalar little-endian in the fixed three-slot array.
    expected_inputs = PROGRAM_KEY[::-1] + journal_be[::-1] + RECURSION_ROOT[::-1]
    require(members["public-inputs.bin"] == expected_inputs,
            "Projected public inputs differ from the registered release statement")
    return b"".join(members[name] for name in SIZES)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bytes", type=int, required=True)
    parser.add_argument("--archive-sha256", required=True)
    parser.add_argument("--instance", required=True)
    parser.add_argument("--proof-b-key-sha256", required=True)
    parser.add_argument("--projected-key-sha256", required=True)
    parser.add_argument("--arkworks-checker", type=Path, required=True)
    args = parser.parse_args()
    try:
        profile = read_verified_profile(
            sys.stdin.buffer, args.bytes, args.archive_sha256, args.instance,
            args.proof_b_key_sha256, args.projected_key_sha256,
        )
        checker = args.arkworks_checker.resolve(strict=True)
        result = subprocess.run([str(checker)], input=profile, capture_output=True, timeout=20)
        equation = b"BABE_PUBLIC_PAIRING_EQUATION_VERIFIED changed_journal=rejected changed_proof_a=rejected\n"
        expected = b"ARKWORKS_PROJECTED_PROOF_VERIFIED\n" + equation
        require(result.returncode == 0 and result.stdout == expected,
                "Projected Groth16 proof or BABE public pairing equation failed")
        print(equation.decode("ascii"), end="")
        print(f"VAULT_ARCHIVED_PROFILE_VERIFIED instance={args.instance} archive_sha256={args.archive_sha256}")
    except (BadZipFile, KeyError, OSError, RegtestError, TypeError, ValueError, subprocess.SubprocessError) as exc:
        detail = str(exc) if isinstance(exc, RegtestError) else type(exc).__name__
        parser.exit(1, f"Projected profile replay failed: {detail}\n")


if __name__ == "__main__":
    main()
