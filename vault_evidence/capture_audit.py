"""Replay the bounded Taproot proposal archive from standard input."""

import argparse
from dataclasses import asdict
import json
from struct import error as StructError, unpack
import sys
from zipfile import BadZipFile

from mock_release import Withdrawal
from regtest import VAULT_SATS, RegtestError, require
from withdrawal_authorization import REGTEST_GENESIS

from .archives import checked_archive, verify_manifest
from .check_statement import reconstruct_statement
from .proofs import b64, read_json
from .regtest_release import verify_contract


MEMBER_LIMITS = {
    "authorization.json": 16_384,
    "pending.json": 8_192,
    "proposal.json": 49_152,
    "statement.json": 2_048,
    "target.hex": 225,
    "capture.sha256": 1_024,
}


def verify_archive(stream, byte_count, expected_digest):
    with checked_archive(stream, byte_count, expected_digest, MEMBER_LIMITS) as root:
        manifest = verify_manifest(root, "capture.sha256", MEMBER_LIMITS)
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
            "authorizationCommitment": authorization.hex(), "contract": pending["contract"]}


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
