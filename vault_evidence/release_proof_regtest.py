"""Confirm a registered Taproot regtest payout after verifying its BN254 proof."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess

from mock_release import RegisteredRelease, Withdrawal
from regtest import COIN, RegtestError, require, start_regtest
from regtest_taproot import require_open_window
from withdrawal_authorization import REGTEST_GENESIS, encode_bitcoin_target

from .proofs import digest32, read_json, write_private
from .regtest_release import TAPROOT_PROFILE, confirm_taproot_release, taproot_funding_block


POLICY = "synthetic-checkpoint-taproot"
MISSING_PROOF = "The registered Taproot release requires a proof bundle"
REJECTED_SELECTION = "Release proof command failed: the bundle differs from the verifier-selected instance or key"


def proof_command(tool, *args):
    return subprocess.run([str(tool), *map(str, args)], capture_output=True, text=True, timeout=30)


def select_instance(tool, fixture, target, signed_digest):
    result = proof_command(tool, "select-taproot", fixture, target, signed_digest)
    require(result.returncode == 0, "Could not derive the registered Taproot release instance")
    return digest32(result.stdout.strip()).hex()


def selected_registration(work, tool, fixture):
    directory = work / "registration"
    registration = read_json(directory / "registration.json", 16_384)
    require(registration["profile"] == TAPROOT_PROFILE and registration["genesis"] == REGTEST_GENESIS,
            "Expected the sponsored Bitcoin regtest registration")
    withdrawal = Withdrawal(**registration["withdrawal"])
    require((withdrawal.source_network, withdrawal.domain_id, withdrawal.outbox_id) ==
            ("zenon:69", "1", "single-contract-slot"), "The registered source context differs")
    registered = RegisteredRelease(withdrawal, registration["signed"])
    target = encode_bitcoin_target(withdrawal, REGTEST_GENESIS).hex()
    with (directory / "target.hex").open("rb") as source:
        require(source.read(226) == (target + "\n").encode("ascii"), "The registered Bitcoin target differs")
    signed_digest = sha256(bytes.fromhex(registered.release_signed_transaction(withdrawal))).hexdigest()
    selection = {
        "policy": POLICY,
        "target": target,
        "signedBytesSha256": signed_digest,
        "instance": select_instance(tool, fixture, target, signed_digest),
        "fundingBlock": taproot_funding_block(registration).block_hash,
    }
    return registration, withdrawal, selection


def register(work, bitcoind, tool, fixture):
    intent = work / "release-intent.json"
    require(not intent.exists() and not (work / "release-proof.json").exists(),
            "The proof release workspace already contains evidence")
    registration, withdrawal, selection = selected_registration(work, tool, fixture)
    funding = taproot_funding_block(registration)
    with start_regtest(bitcoind, work / "registration" / "bitcoin", resume=True) as rpc:
        require(require_open_window(rpc, withdrawal, funding) == funding.height and not rpc.call("getrawmempool"),
                "Expected the original unspent regtest registration")
        tip, = rpc.call("generatetoaddress", 1, registration["miner"])
        height = require_open_window(rpc, withdrawal, funding)
        require(height == funding.height + 1 and rpc.call("getbestblockhash") == tip,
                "The pre-proof regtest checkpoint differs")
    selection.update(preProofHeight=height, preProofBlock=tip)
    write_private(intent, (json.dumps(selection, separators=(",", ":")) + "\n").encode("ascii"))
    print(f"TAPROOT_PROOF_REGISTERED {selection['instance']} {selection['signedBytesSha256']} height={height}")


def artifact_digest(path, maximum):
    with path.open("rb") as source:
        data = source.read(maximum + 1)
    require(0 < len(data) <= maximum, "The release proof artifact size differs")
    return sha256(data).hexdigest()


def verify_selected_proof(tool, bundle, bundle_sha, key_sha, instance):
    result = proof_command(tool, "verify", bundle, bundle_sha, key_sha, instance)
    verified = f"RELEASE_PROOF_VERIFIED instance={instance} bundle_sha256={bundle_sha}"
    require(result.returncode == 0 and verified in result.stdout.splitlines(),
            "The exact registered Taproot proof did not verify")


def verify_registered_proof(work, tool, fixture, selection):
    bundle = work / "release-proof.json"
    require(bundle.is_file(), MISSING_PROOF)
    bundle_sha = artifact_digest(bundle, 16_384)
    key_sha = artifact_digest(work / "release-key.bin", 4096)
    instance = selection["instance"]
    altered_target = bytearray.fromhex(selection["target"])
    altered_target[-1] ^= 1
    altered_digest = bytearray.fromhex(selection["signedBytesSha256"])
    altered_digest[0] ^= 1
    altered_key = bytearray.fromhex(key_sha)
    altered_key[0] ^= 1
    controls = (
        ("different_target", key_sha, select_instance(tool, fixture, altered_target.hex(), selection["signedBytesSha256"])),
        ("different_signed_bytes", key_sha, select_instance(tool, fixture, selection["target"], altered_digest.hex())),
        ("different_verifying_key", altered_key.hex(), instance),
    )
    for name, expected_key, expected_instance in controls:
        result = proof_command(tool, "verify", bundle, bundle_sha, expected_key, expected_instance)
        require(result.returncode == 1 and result.stderr.strip() == REJECTED_SELECTION,
                f"The release verifier did not refuse the {name} control")
        print(f"TAPROOT_PROOF_RELEASE_REFUSED {name}")
    verify_selected_proof(tool, bundle, bundle_sha, key_sha, instance)
    return {"bundleSha256": bundle_sha, "verifyingKeySha256": key_sha, "instance": instance}


def confirm(work, bitcoind, tool, fixture):
    receipt = work / "taproot-proof-release.json"
    require(not receipt.exists(), "The regtest release already has a receipt")
    registration, withdrawal, selection = selected_registration(work, tool, fixture)
    intent = read_json(work / "release-intent.json", 4096)
    require(all(intent.get(key) == value for key, value in selection.items()), "The persisted release registration differs")
    proof = verify_registered_proof(work, tool, fixture, selection)

    funding = taproot_funding_block(registration)
    with start_regtest(bitcoind, work / "registration" / "bitcoin", resume=True) as rpc:
        height = require_open_window(rpc, withdrawal, funding)
        require(height >= intent["preProofHeight"] == funding.height + 1 and
                rpc.call("getblockhash", intent["preProofHeight"]) == intent["preProofBlock"] and
                not rpc.call("getrawmempool"), "The regtest chain differs from its pre-proof checkpoint")
        txid, block, details = confirm_taproot_release(rpc, withdrawal, registration, registration["signed"])
        confirmed = rpc.call("getrawtransaction", txid, False, block)
        payout = rpc.call("gettxout", txid, 0, False)
        require(confirmed == registration["signed"] and payout["confirmations"] == 1 and
                payout["value"] * COIN == withdrawal.amount_sats, "The confirmed Taproot release differs from registration")
        result = {
            "schema": 1,
            "registration": intent,
            "proof": proof,
            "bitcoin": {"txid": txid, "block": block, "height": rpc.call("getblockcount"),
                        "payoutSats": withdrawal.amount_sats, "confirmations": payout["confirmations"],
                        "signedBytesSha256": sha256(bytes.fromhex(confirmed)).hexdigest(), **details},
        }
    write_private(receipt, (json.dumps(result, separators=(",", ":")) + "\n").encode("ascii"))
    print(f"TAPROOT_PROOF_RELEASE_CONFIRMED txid={txid} height={result['bitcoin']['height']} sats={withdrawal.amount_sats}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("register", "confirm"))
    parser.add_argument("work", type=Path)
    parser.add_argument("bitcoind", type=Path)
    parser.add_argument("release_proof", type=Path)
    parser.add_argument("fixture", type=Path)
    args = parser.parse_args()
    try:
        operation = register if args.mode == "register" else confirm
        operation(args.work, args.bitcoind, args.release_proof, args.fixture)
    except (RegtestError, OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        details = str(exc) if isinstance(exc, RegtestError) else type(exc).__name__
        parser.exit(1, f"Taproot proof release refused: {details}\n")


if __name__ == "__main__":
    main()
