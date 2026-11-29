"""Replay the bounded Taproot proposal archive from standard input."""

import argparse
from dataclasses import asdict
from hashlib import sha256
from io import BytesIO
import json
import stat
from struct import error as StructError, unpack
import sys
from zipfile import BadZipFile, Path, ZipFile

from mock_release import Withdrawal
from regtest import VAULT_SATS, RegtestError, require
from withdrawal_authorization import REGTEST_GENESIS

from .check_statement import reconstruct_statement
from .proofs import b64, digest32, read_json
from .regtest_release import verify_contract


MAX_ARCHIVE_BYTES = 100 * 1024
MEMBER_LIMITS = {
    "authorization.json": 16_384,
    "pending.json": 8_192,
    "proposal.json": 49_152,
    "statement.json": 2_048,
    "target.hex": 225,
    "capture.sha256": 1_024,
}


def verify_archive(stream, byte_count, expected_digest):
    require(0 < byte_count <= MAX_ARCHIVE_BYTES, "Capture archive exceeds its transport limit")
    data = stream.read(byte_count + 1)
    require(len(data) == byte_count and sha256(data).digest() == digest32(expected_digest),
            "Capture archive does not match its original digest and size")

    with ZipFile(BytesIO(data)) as archive:
        members = archive.infolist()
        require(len(members) == len(MEMBER_LIMITS) and {item.filename for item in members} == set(MEMBER_LIMITS),
                "Unexpected capture archive members")
        for member in members:
            mode = stat.S_IFMT(member.external_attr >> 16)
            require(mode in (0, stat.S_IFREG) and 0 < member.file_size <= MEMBER_LIMITS[member.filename],
                    "Capture archive contains an invalid member type or size")

        root = Path(archive)
        manifest = {}
        for line in (root / "capture.sha256").read_text(encoding="ascii").splitlines():
            digest, name = line.split("  ", 1)
            require(name in MEMBER_LIMITS and name != "capture.sha256" and name not in manifest,
                    "Unexpected capture manifest entry")
            require(sha256((root / name).read_bytes()).digest() == digest32(digest),
                    "Capture member does not match the manifest")
            manifest[name] = digest
        require(set(manifest) == MEMBER_LIMITS.keys() - {"capture.sha256"}, "Capture manifest is incomplete")

        raw_target = (root / "target.hex").read_bytes()
        target = bytes.fromhex(raw_target.decode("ascii"))
        require(len(target) == 112 and raw_target == target.hex().encode("ascii") + b"\n" and
                target[:32].hex() == REGTEST_GENESIS and target[78:80] == b"\x51\x20",
                "Expected the canonical Taproot regtest target")
        vout, sats, script_bytes = unpack(">IQH", target[64:78])
        require(sats == VAULT_SATS and script_bytes == 34, "Unexpected Taproot target amount or script length")
        withdrawal = Withdrawal("zenon:69", "1", "single-contract-slot",
                                target[32:64].hex(), vout, sats, target[78:].hex())
        _, _, authorization, _, pending = verify_contract(root, {"withdrawal": asdict(withdrawal)})

        proposal = read_json(root / "proposal.json", MEMBER_LIMITS["proposal.json"])
        statement = read_json(root / "statement.json", MEMBER_LIMITS["statement.json"])
        journal, chain_end = reconstruct_statement(proposal)
        require((journal, chain_end) == (statement["journal"], statement["chainEnd"]),
                "The recorded statement differs from the independently encoded journal or input link")
        require([b64(item["Payload"])[1:33].hex() for item in proposal["inputs"]] ==
                [item["hash"] for item in pending["sends"]], "The proposal input sends differ from the capture")

    return {"archiveSha256": expected_digest, "targetFileSha256": manifest["target.hex"], "payoutSats": sats,
            "batch": pending["batch"], "pendingMomentum": pending["height"], "journal": journal,
            "authorizationCommitment": authorization.hex()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bytes", type=int)
    parser.add_argument("sha256")
    args = parser.parse_args()
    try:
        print(json.dumps(verify_archive(sys.stdin.buffer, args.bytes, args.sha256), sort_keys=True))
    except (BadZipFile, KeyError, OSError, RegtestError, StructError, TypeError, ValueError) as exc:
        detail = str(exc) if isinstance(exc, RegtestError) else type(exc).__name__
        parser.exit(1, f"Taproot capture replay failed: {detail}\n")


if __name__ == "__main__":
    main()
