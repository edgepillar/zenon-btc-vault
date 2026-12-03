"""Exercise the staged Taproot release against Bitcoin Core with synthetic Zeno inputs."""

import argparse
from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path
from unittest.mock import Mock, patch

from mock_release import Withdrawal
from regtest import RegtestError, require, start_regtest
from vault_evidence.bitcoin_witness import verify_witness_block
from vault_evidence.native_release import ARCHIVES, verify_receipt_target
from vault_evidence.proofs import read_json
from vault_evidence import regtest_release
from withdrawal_authorization import REGTEST_GENESIS, encode_bitcoin_target


def require_refusal(action, reason):
    try:
        action()
    except RegtestError as exc:
        require(str(exc) == reason, f"Expected refusal with reason '{reason}'")
    else:
        raise RegtestError(f"Expected refusal with reason '{reason}'")


def run_release_control(work, bitcoind, *, cutoff_stage=None):
    work.mkdir(mode=0o700)
    regtest_release.prepare(work, bitcoind, taproot=True)
    registration = read_json(work / "registration.json")
    withdrawal = Withdrawal(**registration["withdrawal"])
    target = encode_bitcoin_target(withdrawal, REGTEST_GENESIS)
    require(len(target) == 112 and target[76:80] == b"\x00\x22\x51\x20", "Expected a Taproot target")
    require((work / "target.hex").read_text() == target.hex() + "\n", "The staged target differs from registration")
    require_refusal(lambda: regtest_release.release(work, bitcoind, registration),
                    "The Taproot release requires a native checkpoint gate")

    accepted = {"height": 20, "send": "21" * 32}
    eligible = {"height": 50, "hash": "51" * 32, "root": "52" * 32}
    guard = Mock(return_value={"fixture": "synthetic-checkpoint"})
    pending = {"contract": "53" * 32}
    with patch.multiple(
        regtest_release,
        verify_contract=Mock(return_value=(withdrawal, target, bytes(32), bytes(307), pending)),
        verify_eligible_batch=Mock(return_value=(accepted, eligible)),
    ):
        regtest_release.check_pending(work, bitcoind, registration)
        funding_height = registration["height"]
        with start_regtest(bitcoind, work / "bitcoin", resume=True) as rpc:
            require(rpc.call("getblockcount") == funding_height + 1, "The pending stage did not advance Bitcoin")
            cutoff = registration["refundHeight"] - 1
            blocks = cutoff - rpc.call("getblockcount") if cutoff_stage == "before-checkpoint" else 1
            rpc.call("generatetoaddress", blocks, registration["miner"])

        def select_proof(rpc, view):
            require(view == eligible, "The synthetic proof must use the selected view")
            return {"preProofHeight": rpc.call("getblockcount"), "preProofBlock": rpc.call("getbestblockhash")}

        def release():
            regtest_release.release(work, bitcoind, registration, checkpoint_guard=guard,
                                    proof_guard=select_proof if cutoff_stage is None else None)

        register = regtest_release.register_taproot_release

        def advance_after_package_check(rpc, withdrawal, raw, funding, child):
            registered = register(rpc, withdrawal, raw, funding, child)
            blocks = cutoff - rpc.call("getblockcount") if cutoff_stage == "after-package-check" else 1
            rpc.call("generatetoaddress", blocks, registration["miner"])
            return registered

        if cutoff_stage == "before-checkpoint":
            require_refusal(release, "The release window has closed")
            guard.assert_not_called()
        elif cutoff_stage == "during-checkpoint":
            @contextmanager
            def stage_checkpoint(*args, **kwargs):
                with start_regtest(*args, **kwargs) as rpc:
                    def advance_during_checkpoint(_):
                        rpc.call("generatetoaddress", cutoff - rpc.call("getblockcount"), registration["miner"])
                        return {"fixture": "synthetic-checkpoint"}

                    guard.side_effect = advance_during_checkpoint
                    yield rpc

            with patch.object(regtest_release, "start_regtest", stage_checkpoint):
                require_refusal(release, "The release window has closed")
            guard.assert_called_once_with(eligible)
        elif cutoff_stage == "after-package-check":
            with patch.object(regtest_release, "register_taproot_release", side_effect=advance_after_package_check):
                require_refusal(release, "The release window has closed")
            guard.assert_called_once_with(eligible)
        else:
            guard.side_effect = RegtestError("The synthetic checkpoint was refused")
            require_refusal(release, "The synthetic checkpoint was refused")
            require(not (work / "release.json").exists(), "A rejected checkpoint produced a release receipt")
            with start_regtest(bitcoind, work / "bitcoin", resume=True) as rpc:
                require(not rpc.call("getrawmempool") and rpc.call("gettxout", withdrawal.txid, withdrawal.vout, True),
                        "A rejected checkpoint changed the mempool or spent the vault")
            print("PASS: the staged Taproot payout remains unspent after the checkpoint gate refuses release")
            guard.reset_mock(side_effect=True)
            with patch.object(regtest_release, "register_taproot_release", side_effect=advance_after_package_check):
                release()
            guard.assert_called_once_with(eligible)

    if cutoff_stage is not None:
        require(not (work / "release.json").exists(), "A release receipt was created past the cutoff")
        with start_regtest(bitcoind, work / "bitcoin", resume=True) as rpc:
            require(not rpc.call("getrawmempool") and rpc.call("gettxout", withdrawal.txid, withdrawal.vout, True),
                    "The closed window changed the mempool or spent the vault")
        print(f"PASS: staged Taproot release stopped at the cutoff {cutoff_stage}")
    else:
        receipt = read_json(work / "release.json", ARCHIVES["result"]["release.json"])
        bitcoin = receipt["bitcoin"]
        require(receipt["schema"] == 2 and bitcoin["profile"] == regtest_release.TAPROOT_PROFILE and
                bitcoin["fundingHeight"] == funding_height and bitcoin["releaseTipHeight"] == funding_height + 3 and
                bitcoin["height"] == bitcoin["releaseTipHeight"] + 1 and bitcoin["height"] < bitcoin["refundHeight"],
                "The release receipt did not record the Bitcoin tip after package validation")
        require(bitcoin["payoutSats"] == withdrawal.amount_sats and bitcoin["sponsorFeeSats"] == 5_000 and
                bitcoin["signedBytesSha256"] == sha256(bytes.fromhex(registration["signed"])).hexdigest(),
                "The release receipt does not bind the registered payout and sponsor")
        proof = receipt["releaseProof"]
        checkpoint = {"pre_proof_height": proof["preProofHeight"], "pre_proof_block": proof["preProofBlock"]}
        require(verify_receipt_target(receipt, "signed") == target, "The receipt did not verify the registered target")
        require_refusal(lambda: verify_witness_block({**bitcoin, "signedBytesSha256": "00" * 32}, **checkpoint),
                        "The confirmed witness ID differs from the signed payout commitment")
        changed_witness = {**bitcoin["witnessBlock"], "sponsorWtxid": "00" * 32}
        require_refusal(lambda: verify_witness_block({**bitcoin, "witnessBlock": changed_witness}, **checkpoint),
                        "The witness commitment differs from the block transaction root")
        require_refusal(lambda: verify_witness_block({**bitcoin, "vaultTxid": "00" * 32}, **checkpoint),
                        "The funding block does not commit to the registered vault transaction")
        print("PASS: the staged Taproot receipt verifies the confirmed payout and funding inclusion offline")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path)
    parser.add_argument("bitcoind", type=Path)
    args = parser.parse_args()
    run_release_control(args.work / "open", args.bitcoind)
    run_release_control(args.work / "closed-before-checkpoint", args.bitcoind, cutoff_stage="before-checkpoint")
    run_release_control(args.work / "closed-during-checkpoint", args.bitcoind, cutoff_stage="during-checkpoint")
    run_release_control(args.work / "closed-after-package-check", args.bitcoind, cutoff_stage="after-package-check")


if __name__ == "__main__":
    main()
