"""Serve retained workflow artifacts from the permanent evidence release.

GitHub deletes Actions artifacts after the retention period. The release named
by ARCHIVE_TAG holds the original artifact ZIP files. The committed manifest
records each artifact's producing run, head commit, upload time, size and
SHA-256, and its digest is pinned below.
"""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys

from regtest import RegtestError, require


REPOSITORY = "edgepillar/zenon-btc-vault"
ARCHIVE_TAG = "vault-evidence-archive-2026-12-09"
MANIFEST_PATH = Path(__file__).resolve().parent.parent / "docs" / "manifests" / "evidence-archive-manifest.json"
MANIFEST_SHA256 = "9e9c73dec8320a28ca484c1204f65387b4dbfced3b830e6a84aec0db0f0c04c7"
MANIFEST_LIMIT = 1024 * 1024
ASSET_NAME = re.compile(r"[1-9][0-9]{0,15}-[a-z0-9][a-z0-9-]{0,99}\.zip")
CHUNK = 1024 * 1024


def release_asset(name, size, gh="gh"):
    """Download one release asset with the GitHub CLI and refuse any other length."""
    require(ASSET_NAME.fullmatch(name) is not None, "Unexpected evidence asset name")
    command = [str(gh), "release", "download", ARCHIVE_TAG, "--repo", REPOSITORY, "--pattern", name, "--output", "-"]
    chunks, received = [], 0
    with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE) as process:
        while received <= size:
            chunk = process.stdout.read(min(CHUNK, size + 1 - received))
            if not chunk:
                break
            chunks.append(chunk)
            received += len(chunk)
        if received > size:
            process.kill()
        code = process.wait(timeout=300)
    require(code == 0 and received == size, f"Could not download the archived asset {name}")
    return b"".join(chunks)


def load_manifest(path=None, expected_sha256=None):
    path = MANIFEST_PATH if path is None else Path(path)
    expected_sha256 = MANIFEST_SHA256 if expected_sha256 is None else expected_sha256
    with path.open("rb") as source:
        raw = source.read(MANIFEST_LIMIT + 1)
    require(len(raw) <= MANIFEST_LIMIT and sha256(raw).hexdigest() == expected_sha256,
            "The evidence manifest differs from its pinned SHA-256")
    manifest = json.loads(raw)
    require((manifest.get("schema"), manifest.get("repository"), manifest.get("release_tag")) ==
            (1, REPOSITORY, ARCHIVE_TAG), "Unexpected evidence manifest profile")
    return manifest


def entry(manifest, artifact_id):
    matches = [item for item in manifest["artifacts"] if item["artifact_id"] == artifact_id]
    require(len(matches) == 1, f"Artifact {artifact_id} is not in the evidence archive")
    item = matches[0]
    require(item["asset"] == f'{item["artifact_id"]}-{item["artifact_name"]}.zip' and
            ASSET_NAME.fullmatch(item["asset"]) is not None and
            type(item["bytes"]) is int and item["bytes"] > 0 and
            re.fullmatch(r"[0-9a-f]{64}", item["sha256"]) is not None, "Malformed evidence manifest entry")
    return item


def run_entries(manifest, run_id):
    return [item for item in manifest["artifacts"] if item["workflow_run_id"] == run_id]


def archive_bytes(manifest, artifact_id, fetch=release_asset):
    item = entry(manifest, artifact_id)
    raw = fetch(item["asset"], item["bytes"])
    require(len(raw) == item["bytes"] and sha256(raw).hexdigest() == item["sha256"],
            f"Archived artifact {artifact_id} differs from the evidence manifest")
    return raw


def main(argv=None, fetch=release_asset, stdout=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("meta", "run", "zip"))
    parser.add_argument("id", type=int)
    args = parser.parse_args(argv)
    out = stdout if stdout is not None else sys.stdout.buffer
    try:
        require(args.id > 0, "Expected a positive identifier")
        manifest = load_manifest()
        if args.command == "meta":
            payload = json.dumps(entry(manifest, args.id), sort_keys=True).encode("ascii") + b"\n"
        elif args.command == "run":
            payload = json.dumps({"artifacts": run_entries(manifest, args.id)}, sort_keys=True).encode("ascii") + b"\n"
        else:
            payload = archive_bytes(manifest, args.id, fetch)
        out.write(payload)
        out.flush()
    except (RegtestError, OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        detail = str(exc) if isinstance(exc, RegtestError) else type(exc).__name__
        parser.exit(1, f"Evidence archive lookup failed: {detail}\n")


if __name__ == "__main__":
    main()
