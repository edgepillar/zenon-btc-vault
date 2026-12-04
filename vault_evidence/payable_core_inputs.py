"""Verify the original paired Core inputs before consuming their proof."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys
from zipfile import BadZipFile

from regtest import RegtestError, require

from .archives import checked_archive, read_member
from .proofs import digest32, read_json


HOST = "target/release/simple-go-host"
LIMITS = {"core-inputs.json": 4096, "witness.json": 49_152, HOST: 128 * 1024**2}
MAX_ARCHIVE_BYTES = LIMITS[HOST] + 128 * 1024


def canonical_json(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


def audit(source, archive, pins, original, guest_key, guest_elf):
    paired, proving = pins["pairedCapture"], pins["proving"]
    with checked_archive(source, archive["bytes"], archive["sha256"], LIMITS, maximum_bytes=MAX_ARCHIVE_BYTES) as root:
        manifest = json.loads(read_member(root, "core-inputs.json", LIMITS["core-inputs.json"]))
        witness = read_member(root, "witness.json", LIMITS["witness.json"])
        host_digest = sha256()
        with (root / HOST).open("rb") as binary:
            for chunk in iter(lambda: binary.read(1024**2), b""):
                host_digest.update(chunk)
        host_sha = host_digest.hexdigest()
    require(witness == read_member(original, "proposal.json", LIMITS["witness.json"]),
            "Core witness differs from the original proposal bytes")
    require(read_json(original / "statement.json", 2048)["journal"] == paired["journal"],
            "Core journal differs from the original proposal statement")
    expected = {
        "schema": 1, "platform": "linux-x86_64", "repository": paired["repository"],
        **{field: proving[field] for field in ("source", "run", "attempt")},
        "captureRun": paired["run"], "captureAttempt": paired["attempt"], "captureSource": paired["source"],
        "captureArtifact": paired["proposal"]["id"], "captureArchiveSha256": paired["proposal"]["sha256"],
        "journal": paired["journal"], "guestKey": guest_key, "guestElfSha256": digest32(guest_elf).hex(),
        "witnessSha256": sha256(witness).hexdigest(), "coreToolSha256": host_sha, "pairedCapture": paired,
    }
    require(canonical_json(manifest) == canonical_json(expected),
            "Core inputs manifest differs from the selected proposal, guest or registration")
    return {
        "schema": 1, "source": proving["source"], "run": proving["run"], "attempt": proving["attempt"],
        "inputsArchive": archive, "inputManifestSha256": sha256(canonical_json(manifest)).hexdigest(),
        "proposalArtifact": paired["proposal"]["id"], "journal": paired["journal"],
        "registrationArtifact": paired["registration"]["artifact"], "instance": paired["registration"]["instance"],
        "witnessSha256": expected["witnessSha256"], "coreToolSha256": host_sha,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pins", type=Path)
    parser.add_argument("proposal", type=Path)
    parser.add_argument("archive_id", type=int)
    parser.add_argument("archive_bytes", type=int)
    parser.add_argument("archive_sha256")
    parser.add_argument("guest_key")
    parser.add_argument("guest_elf_sha256")
    args = parser.parse_args()
    archive = {"id": args.archive_id, "bytes": args.archive_bytes, "sha256": args.archive_sha256}
    try:
        result = audit(sys.stdin.buffer, archive, read_json(args.pins, 8192), args.proposal,
                       args.guest_key, args.guest_elf_sha256)
    except (BadZipFile, RegtestError, OSError, KeyError, ValueError, TypeError) as exc:
        parser.exit(1, f"Paired Core inputs refused: {exc}\n")
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))


if __name__ == "__main__":
    main()
