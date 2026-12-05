"""Replay the pinned multi-asset Bitcoin caller against this release helper."""

import argparse
from base64 import b64decode
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import subprocess

from regtest import RegtestError, require, start_regtest
from vault_evidence.bitcoin_regtest_views import capture_headers, require_primary_tip, select_tip
from vault_evidence.proofs import read_json, write_private


def check_funding_gate(work, verifier, fixture, registrations, targets):
    funding = read_json(work / "verified-funding.json", 64 * 1024)
    require(funding["profile"] == fixture.FUNDING_PROFILE and funding["targets"] == targets
            and len(funding["proofs"]) == len(registrations),
            "The gate must account for every registered outpoint")
    root = work / "bitcoin-funding-proof"
    headers = root / "chain.headers"
    require(b64decode(funding["headersBase64"], validate=True) == headers.read_bytes(),
            "The funding receipt must retain the selected headers")
    observer_headers = (root / "observer.headers").read_bytes()
    selection = funding["selection"]
    require(b64decode(selection["observerHeadersBase64"], validate=True) == observer_headers
            and selection["observerTip"] != funding["tip"], "Expected the distinct observed funding branch")
    require(select_tip(verifier, headers, funding["tip"], root / "observer.headers", selection["observerTip"])
            == [funding["tip"], selection["work"]], "The funded branch must have the most observed work")
    expect_selection_refusal(verifier, root, funding["tip"], funding["tip"],
                             "headers do not end at the selected Bitcoin tip")
    for index, proof in enumerate(funding["proofs"]):
        for name in ("funding.tx", "funding.proof"):
            require(b64decode(proof["filesBase64"][name], validate=True) == (root / str(index) / name).read_bytes(),
                    f"The funding receipt omitted the verified {name}")

    first, second, _ = registrations
    unburied = work / "unburied.headers"
    write_private(unburied, headers.read_bytes()[:-80])
    for registration, chain, tip, reason in (
        (second, headers, funding["tip"], "funding proof does not match the registered outpoint"),
        ({**first, "withdrawal": {**first["withdrawal"], "amount_sats": 1}}, headers, funding["tip"],
         "funding output must match the registered amount"),
        ({**first, "vaultScript": "5120" + "00" * 32}, headers, funding["tip"],
         "funding output differs from the registered Taproot script"),
        (first, unburied, first["tip"], "insufficient Bitcoin burial"),
    ):
        checked = subprocess.run(
            fixture.funding_proof_command(verifier, root / "0", chain, tip, registration),
            capture_output=True, text=True, timeout=30, check=False,
        )
        require(checked.returncode != 0 and reason in checked.stderr, "Unexpected funding gate result")
    print("PASS: funding proof refused a different outpoint, amount, Taproot script, and unburied block")
    return funding


def expect_selection_refusal(verifier, directory, primary_tip, observer_tip, reason):
    try:
        require_primary_tip(verifier, directory, primary_tip, observer_tip)
    except RegtestError as error:
        require(reason in str(error), "Unexpected refusal during Bitcoin chain selection")
    else:
        raise RegtestError("Bitcoin chain selection accepted a conflicting view")


def check_replacement_branch(work, bitcoind, verifier, fixture, registration, refund):
    directory = work / "bitcoin-refund-proof"
    proof = refund["proof"]
    require(proof["profile"] == "regtest-csv-refund-v1", "Expected the verified refund profile")
    for name in ("funding.tx", "funding.proof", "refund.block", "chain.headers"):
        require(b64decode(proof["filesBase64"][name], validate=True) == (directory / name).read_bytes(),
                f"Receipt omitted the verified {name}")
    selection = proof["selection"]
    primary = directory / "chain.headers"
    observed_path = directory / "observer.headers"
    require(b64decode(selection["observerHeadersBase64"], validate=True) == observed_path.read_bytes(),
            "The refund receipt omitted the observer headers")
    require(select_tip(verifier, primary, proof["tip"], observed_path, selection["observerTip"])
            == [proof["tip"], selection["work"]], "The refund branch must have the most observed work")
    record = fixture.recheck_refund(work, bitcoind, verifier, "record", work / "record-views")
    require(record["tip"] == proof["tip"] and record["txid"] == refund["txid"]
            and not record["newHeaders"], "The unchanged refund view must replay without duplicate headers")
    with start_regtest(bitcoind, work / "bitcoin", resume_tip=record["tip"]) as node:
        extended_tip = node.call("generateblock", "raw(51)", [])["hash"]
    claim_views = work / "claim-views"
    claim = fixture.recheck_refund(work, bitcoind, verifier, "claim", claim_views)
    primary = claim_views / "chain.headers"
    digest = sha256(primary.read_bytes()).hexdigest()
    require(claim["tip"] == extended_tip and claim["block"] == refund["block"]
            and claim["headersSha256"]["primary"] == digest
            and b64decode(claim["newHeaders"][digest], validate=True) == primary.read_bytes(),
            "The live recheck must accept an extension and retain its new headers")
    print("PASS: live Bitcoin refund rechecks accepted the original branch and its extension")

    original_height = len(primary.read_bytes()) // 80 - 1
    with start_regtest(bitcoind, work / "bitcoin-observer", resume_tip=selection["observerTip"]) as observer:
        require(observer.call("getblockhash", refund["height"]) != refund["block"],
                "Expected the observer branch to exclude the refund")
        for extra, reason in (
            (0, "different Bitcoin tips have equal accumulated work"),
            (1, "the observer has a higher-work branch"),
        ):
            for _ in range(original_height + extra - observer.call("getblockcount")):
                observer.call("generateblock", "raw(51)", [])
            branch = work / f"competing-view-{extra}"
            branch.mkdir(mode=0o700)
            write_private(branch / "chain.headers", primary.read_bytes())
            replacement = branch / "observer.headers"
            tip = capture_headers(observer, replacement)
            require(observer.call("getblockcount") == original_height + extra, "Unexpected branch height")
            expect_selection_refusal(verifier, branch, extended_tip, tip, reason)

    selected, _ = select_tip(verifier, primary, extended_tip, replacement, tip)
    require(selected == tip, "The independent selector must prefer the higher-work observer")
    print("PASS: equal-work disagreement and a higher-work observer both stopped the primary operation")

    rejected = subprocess.run(
        fixture.refund_proof_command(verifier, directory, replacement, tip, registration),
        capture_output=True, text=True, timeout=30, check=False,
    )
    require(rejected.returncode != 0 and "refund block is outside the selected Bitcoin branch" in rejected.stderr,
            "The verifier must reject the old refund on a replacement branch")
    try:
        fixture.recheck_refund(work, bitcoind, verifier, "claim", work / "claim-after-branch-change")
    except RegtestError as error:
        require("observer has a higher-work branch" in str(error), "The live refund recheck refused for the wrong reason")
    else:
        raise RegtestError("The live refund recheck accepted a stale receipt")
    print("PASS: the verifier refused the original CSV refund on the higher-work replacement branch")
    recovered = fixture.reconfirm_refund(work, bitcoind, verifier)
    require(recovered["txid"] == refund["txid"] and recovered["signedBytesSha256"] == refund["signedBytesSha256"]
            and recovered["block"] != refund["block"] and recovered["height"] > original_height
            and recovered["descendants"] == refund["descendants"],
            "The replacement block must reconfirm the original signed refund")
    recheck = fixture.recheck_refund(
        work, bitcoind, verifier, "reanchor", work / "reanchor-views", view="reconfirmed",
    )
    require(recheck["block"] == recovered["block"], "The replacement refund must pass the live recheck")
    print("PASS: the original signed Bitcoin refund reconfirmed on the higher-work replacement branch")

    fixture.extend_refund_observer(work, bitcoind, "reconfirmed")
    try:
        fixture.recheck_refund(
            work, bitcoind, verifier, "defer-release", work / "defer-release-views", view="reconfirmed",
        )
    except RegtestError as error:
        require("observer has a higher-work branch" in str(error), "Delivery was deferred for the wrong reason")
    else:
        raise RegtestError("The delivery check accepted displaced refund evidence")
    delivery = fixture.reconfirm_refund(work, bitcoind, verifier, "reconfirmed")
    require(delivery["txid"] == recovered["txid"] and delivery["signedBytesSha256"] == recovered["signedBytesSha256"]
            and delivery["block"] != recovered["block"] and delivery["height"] > recovered["height"],
            "The delivery proof must bind the original signed refund in a fresh block")
    for stage in ("relay", "release"):
        checked = fixture.recheck_refund(work, bitcoind, verifier, stage, work / f"{stage}-views", view="delivery")
        require(checked["block"] == delivery["block"], "The delivery recheck must use the latest refund block")
    print("PASS: relay and release checks required fresh evidence after the second branch change")


def run(work, bitcoind, fixture_path, verifier):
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
    fixture.prepare(work, bitcoind, verifier)

    # Only the Bitcoin handoff is exercised here. The multi-asset
    # workflow qualifies the source-chain proofs separately.
    targets = read_json(work / "targets.json", 2_048)
    registrations = read_json(work / "registrations.json", 16_384)
    funding = check_funding_gate(work, verifier, fixture, registrations, targets)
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
            fixture.confirm(work, bitcoind, verifier)
        except RegtestError as error:
            require(str(error) == "The refund key did not authorize these release terms",
                    "Unexpected refusal of the changed funding authorization")
        else:
            raise RegtestError("A changed claim passed the refund-key check")
    print("PASS: refund-key authorization refused a changed second caller, asset and contract")
    approval_path.write_bytes(json.dumps(approvals).encode("ascii"))
    fixture.confirm(work, bitcoind, verifier)

    receipt = read_json(work / "multi-asset-bitcoin.json", 128 * 1024)
    require(receipt["bitcoinFunding"] == funding, "The handoff must retain the evidence used for admission")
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
    check_replacement_branch(work, bitcoind, verifier, fixture, registrations[2], refund)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path)
    parser.add_argument("bitcoind", type=Path)
    parser.add_argument("fixture", type=Path)
    parser.add_argument("verifier", type=Path)
    args = parser.parse_args()
    run(args.work, args.bitcoind, args.fixture, args.verifier)


if __name__ == "__main__":
    main()
