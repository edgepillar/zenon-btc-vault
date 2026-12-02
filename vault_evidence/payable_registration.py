"""Record the original signed Bitcoin packages from the paired regtest capture."""

from hashlib import sha256
import json
from pathlib import Path
import sys

from mock_release import Withdrawal
from regtest import require
from regtest_taproot import REFUND_DELAY
from withdrawal_authorization import REGTEST_GENESIS, encode_bitcoin_target

from .proofs import digest32, read_json, write_private


def signed_digest(encoded):
    raw = bytes.fromhex(encoded)
    require(bool(raw) and raw.hex() == encoded, "Expected original signed transaction bytes")
    return sha256(raw).hexdigest()


def registration_record(chain, registrations, authorization, capture_digest):
    require(chain["schema"] == 1 and chain["genesis"] == REGTEST_GENESIS,
            "Expected the captured Bitcoin regtest chain")
    require((authorization["schema"], authorization["chainId"], authorization["domain"],
             authorization["batch"]) == (1, 69, 1, 4), "Unexpected payable authorization profile")
    height, tip = chain["height"], digest32(chain["tip"]).hex()
    require(type(height) is int and height > 0, "Invalid Bitcoin funding height")
    claims = authorization["claims"]
    require(len(claims) == len(registrations) == 2, "Expected two captured Bitcoin packages")
    payouts = []
    for registered, claim in zip(registrations, claims):
        target = claim["target"]
        withdrawal = Withdrawal(**registered["withdrawal"])
        require((withdrawal.source_network, withdrawal.domain_id) == ("zenon:69", "1") and
                (withdrawal.txid, withdrawal.vout, withdrawal.amount_sats, withdrawal.recipient_script_pubkey) ==
                (target["txid"], target["vout"], target["sats"], "5120" + target["recipient"]),
                "The captured Bitcoin registration differs from the verified target")
        require((registered["height"], registered["tip"], registered["refundHeight"]) ==
                (height, tip, height + REFUND_DELAY), "The Bitcoin funding tip or refund height differs")
        payouts.append({
            "target": target,
            "targetBytes": encode_bitcoin_target(withdrawal, REGTEST_GENESIS).hex(),
            "asset": digest32(claim["asset"]).hex(),
            "input": claim["input"],
            "signedBytesSha256": signed_digest(registered["signed"]),
            "signedChildSha256": signed_digest(registered["signedChild"]),
        })
    return {
        "schema": "paired-regtest-capture-v1",
        "releaseCaptureSha256": digest32(capture_digest).hex(),
        "journal": digest32(authorization["journal"]).hex(),
        "contract": digest32(authorization["contract"]).hex(),
        "postStateRoot": digest32(authorization["postStateRoot"]).hex(),
        "genesis": REGTEST_GENESIS,
        "fundingHeight": height,
        "fundingBlock": tip,
        "refundHeight": height + REFUND_DELAY,
        "packages": payouts,
    }


def main(work):
    bitcoin = work / "bitcoin"
    with (bitcoin / "release-capture.sha256").open("rb") as source:
        link = source.read(257)
    require(0 < len(link) <= 256, "Unexpected paired capture manifest size")
    result = registration_record(
        read_json(bitcoin / "bitcoin-blocks.json", 2 * 256 * 1024 + 4096),
        read_json(bitcoin / "registrations.json", 8192),
        read_json(work / "recorded" / "payable-authorizations.json", 49_152),
        sha256(link).hexdigest(),
    )
    payload = (json.dumps(result, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
    write_private(work / "recorded" / "bitcoin-registration.json", payload)
    print(f"BITCOIN_CAPTURE_REGISTRATION packages={len(result['packages'])} sha256={sha256(payload).hexdigest()}")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
