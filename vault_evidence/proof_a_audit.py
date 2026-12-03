"""Check a retained Groth16 fixture against the independently derived journal."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from zipfile import BadZipFile

from regtest import RegtestError, require

from .archives import checked_archive, read_member, verify_manifest
from .native_release import ARCHIVES
from .proofs import digest32


def audit(stream, size, digest, journal, verifier, key):
    expected = digest32(journal)
    limits = ARCHIVES["groth16"]
    with checked_archive(stream, size, digest, limits) as root:
        manifest = verify_manifest(root, "fixture.sha256", limits)
        fixture = read_member(root, "fixture.json", limits["fixture.json"])

    def verify(selected, capture):
        return subprocess.run([str(verifier), str(key), selected], input=capture, capture_output=True, timeout=30)

    require(verify(journal, fixture).returncode == 0, "The retained Groth16 proof failed independent verification")
    changed = bytes((expected[0] ^ 1,)) + expected[1:]
    refusal = verify(changed.hex(), fixture)
    require(refusal.returncode == 1 and
            b"fixture differs from the independently derived statement" in refusal.stderr,
            "The verifier did not refuse the fixture for a different journal")

    # Keep the original proof and update the envelope so the pairing check sees the changed public input.
    changed_fixture = json.loads(fixture)
    changed_fixture["journal"] = changed.hex()
    public_digest = bytearray(sha256(changed).digest())
    public_digest[0] &= 0x1f
    changed_fixture["publicInputs"][1] = str(int.from_bytes(public_digest, "big"))
    refusal = verify(changed.hex(), json.dumps(changed_fixture).encode("ascii"))
    require(refusal.returncode == 1 and refusal.stderr.strip() == b"Groth16 verification failed: pairing doesn't match",
            "The pairing check did not refuse the original proof for a different journal")

    return {"archiveSha256": digest, "fixtureSha256": manifest["fixture.json"], "journal": journal,
            "groth16Verified": True, "differentJournalRefused": True, "differentJournalPairingRefused": True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("size", type=int)
    parser.add_argument("sha256")
    parser.add_argument("journal")
    parser.add_argument("verifier", type=Path)
    parser.add_argument("key", type=Path)
    args = parser.parse_args()
    try:
        print(json.dumps(audit(sys.stdin.buffer, args.size, args.sha256, args.journal, args.verifier, args.key)))
    except (BadZipFile, KeyError, OSError, RegtestError, subprocess.SubprocessError, TypeError, ValueError) as exc:
        detail = str(exc) if isinstance(exc, RegtestError) else type(exc).__name__
        parser.exit(1, f"Proof A audit failed: {detail}\n")


if __name__ == "__main__":
    main()
