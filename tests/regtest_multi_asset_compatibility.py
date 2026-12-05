"""Replay the pinned multi-asset Bitcoin caller against this release helper."""

import argparse
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path

from regtest import RegtestError, require
from vault_evidence.proofs import read_json, write_private


def run(work, bitcoind, fixture_path):
    spec = spec_from_file_location("vault_evidence.multi_asset_regtest", fixture_path)
    require(spec is not None and spec.loader is not None, "Expected the pinned multi-asset regtest module")
    fixture = module_from_spec(spec)
    spec.loader.exec_module(fixture)
    scope = {"schema": 1, "chainId": 69, "domain": 1, "contract": "11" * 32, "module": "22" * 32}
    authorizers = [
        {"owner": "33" * 32, "asset": "00" * 22 + "14e66318c6318c6318c6"},
        {"owner": "44" * 32, "asset": "00" * 22 + "04066318c6318c6318c6"},
        {"owner": "33" * 32, "asset": "00" * 22 + "14e66318c6318c6318c6"},
    ]
    write_private(work / "registration-policy.json",
                  json.dumps({**scope, "authorizers": authorizers}).encode("ascii"))
    fixture.prepare(work, bitcoind)

    # Only the Bitcoin handoff is exercised here. The multi-asset
    # workflow qualifies the source-chain proofs separately.
    targets = read_json(work / "targets.json", 2_048)
    claims = [
        {**pair, "target": target, "input": index}
        for index, (target, pair) in enumerate(zip(targets, authorizers), 1)
    ]
    approvals = {**scope, "claims": claims}
    approval_path = work / "verified-authorizations.json"
    write_private(approval_path, json.dumps(approvals).encode("ascii"))
    for changed in (
        {**approvals, "claims": [claims[0], {**claims[1], "owner": "55" * 32}, claims[2]]},
        {**approvals, "claims": [claims[0], {**claims[1], "asset": "00" * 22 + "77" * 10}, claims[2]]},
        {**approvals, "contract": "66" * 32},
    ):
        approval_path.write_bytes(json.dumps(changed).encode("ascii"))
        try:
            fixture.confirm(work, bitcoind)
        except RegtestError as error:
            require(str(error) == "The refund key did not authorize these release terms",
                    "Unexpected refusal of the changed funding authorization")
        else:
            raise RegtestError("A changed claim passed the refund-key check")
    print("PASS: refund-key authorization refused a changed second caller, asset and contract")
    approval_path.write_bytes(json.dumps(approvals).encode("ascii"))
    fixture.confirm(work, bitcoind)

    registrations = read_json(work / "registrations.json", 16_384)
    receipt = read_json(work / "multi-asset-bitcoin.json", 16_384)
    payouts = receipt["payouts"]
    require(len(registrations) == 3 and [payout["target"]["sats"] for payout in payouts] == [1_000_000, 1_250_000],
            "Expected the two fixed multi-asset payout amounts")
    for payout, registration in zip(payouts, registrations):
        require(payout["signedBytesSha256"] == sha256(bytes.fromhex(registration["signed"])).hexdigest()
                and payout["fundingAuthorization"] == registration["fundingAuthorization"]
                and payout["height"] < payout["refundHeight"],
                "The payout must confirm the registered bytes before the CSV refund")
    refund = receipt["bitcoinRefund"]
    require(refund["target"] == targets[2] and refund["descendants"] == 6 and
            refund["height"] == registrations[2]["refundHeight"] and
            refund["sats"] == targets[2]["sats"] - 1_500,
            "The third vault must return its signed CSV refund at maturity")
    print("PASS: both registered payouts confirmed and the third vault confirmed its CSV refund")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path)
    parser.add_argument("bitcoind", type=Path)
    parser.add_argument("fixture", type=Path)
    args = parser.parse_args()
    run(args.work, args.bitcoind, args.fixture)


if __name__ == "__main__":
    main()
