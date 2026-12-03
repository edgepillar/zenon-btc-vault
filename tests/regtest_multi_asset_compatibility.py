"""Replay the pinned multi-asset Bitcoin caller against this release helper."""

import argparse
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path

from regtest import require
from vault_evidence.proofs import read_json, write_private


def run(work, bitcoind, fixture_path):
    spec = spec_from_file_location("vault_evidence.multi_asset_regtest", fixture_path)
    require(spec is not None and spec.loader is not None, "Expected the pinned multi-asset regtest module")
    fixture = module_from_spec(spec)
    spec.loader.exec_module(fixture)
    fixture.prepare(work, bitcoind)

    # Only the Bitcoin handoff is exercised here. The multi-asset
    # workflow qualifies the source-chain proofs separately.
    targets = read_json(work / "targets.json", 2_048)
    claims = [
        {"target": target, "owner": f"{index:042x}", "asset": f"{index:064x}", "input": index}
        for index, target in enumerate(targets, 1)
    ]
    approvals = {"schema": 1, "chainId": 69, "domain": 1, "claims": claims}
    write_private(work / "verified-authorizations.json", json.dumps(approvals).encode("ascii"))
    fixture.confirm(work, bitcoind)

    registrations = read_json(work / "registrations.json", 8_192)
    payouts = read_json(work / "multi-asset-release.json", 8_192)["payouts"]
    require(len(registrations) == 2 and [payout["target"]["sats"] for payout in payouts] == [1_000_000, 1_250_000],
            "Expected the two fixed multi-asset payout amounts")
    for payout, registration in zip(payouts, registrations):
        require(payout["signedBytesSha256"] == sha256(bytes.fromhex(registration["signed"])).hexdigest()
                and payout["height"] < payout["refundHeight"],
                "The payout must confirm the registered bytes before the CSV refund")
    print("PASS: the pinned multi-asset caller confirmed both registered payouts with the shared helper")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path)
    parser.add_argument("bitcoind", type=Path)
    parser.add_argument("fixture", type=Path)
    args = parser.parse_args()
    run(args.work, args.bitcoind, args.fixture)


if __name__ == "__main__":
    main()
