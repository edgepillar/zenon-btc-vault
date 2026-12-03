"""Check Lane A timing against a private Bitcoin chain and captured Zenon state."""

import argparse
from pathlib import Path

from mock_release import Withdrawal
from regtest import VAULT_SATS, RegtestError, fund_vault, mempool_result, require, start_regtest
from regtest_taproot import (
    REFUND_DELAY,
    FundingBlock,
    create_vault_wallets,
    fund_depositor_vault,
    install_vault_descriptor,
    sign_refund,
)
from vault_evidence.lane_a_timing import DisclosureBudget, require_disclosure_window
from vault_evidence.proofs import digest32, read_json


def require_refusal(action, reason):
    try:
        action()
    except RegtestError as exc:
        require(str(exc) == reason, f"Expected timing refusal: {reason}")
    else:
        raise RegtestError(f"Expected timing refusal: {reason}")


def run_controls(rpc, zenon_observations):
    early, cutoff = zenon_observations
    for observation in (early, cutoff):
        require(observation["chain_id"] == 1777, "Expected the isolated Zenon chain")
        digest32(observation["momentum_hash"])
        digest32(observation["ptlc_id"])
    require((early["ptlc_id"], early["expiry"]) == (cutoff["ptlc_id"], cutoff["expiry"]) and
            early["height"] < cutoff["height"] and early["momentum_hash"] != cutoff["momentum_hash"] and
            early["timestamp"] < cutoff["timestamp"] < cutoff["expiry"],
            "Expected two confirmed observations of the same open PTLC")
    budget = DisclosureBudget(bitcoin_inclusion_blocks=2, payout_confirmations=2,
                              bitcoin_wait_seconds=40, zenon_claim_seconds=20)
    require(cutoff["expiry"] - cutoff["timestamp"] == budget.bitcoin_wait_seconds + budget.zenon_claim_seconds,
            "The Zenon cutoff fixture must land on the exact budget boundary")

    create_vault_wallets(rpc)
    miner = rpc.call("getnewaddress", "", "bech32", wallet="miner")
    depositor = rpc.call("getnewaddress", "", "bech32", wallet="depositor")
    recipient = rpc.call("getnewaddress", "", "bech32m", wallet="recipient")
    vault = install_vault_descriptor(rpc)
    rpc.call("generatetoaddress", 103, miner)
    coin = fund_vault(rpc, depositor, amount_sats=VAULT_SATS + 25_000, wallet="miner")
    rpc.call("generatetoaddress", 1, miner)
    outpoint = fund_depositor_vault(rpc, coin, vault, VAULT_SATS)
    funding_hash, = rpc.call("generatetoaddress", 1, miner)
    funding = FundingBlock(rpc.call("getblockcount"), funding_hash, rpc.call("validateaddress", vault)["scriptPubKey"])
    withdrawal = Withdrawal("zenon:1777", "lane-a", early["ptlc_id"], **outpoint, amount_sats=VAULT_SATS,
                            recipient_script_pubkey=rpc.call("validateaddress", recipient)["scriptPubKey"])
    refund = sign_refund(rpc, outpoint, depositor, VAULT_SATS - 1_500)

    def check_window(observation):
        return require_disclosure_window(rpc, withdrawal, funding, momentum_time=observation["timestamp"],
                                         ptlc_expiry=observation["expiry"], budget=budget)

    rpc.call("generatetoaddress", 2, miner)
    require(check_window(early) == funding.height + 2, "Expected an open window on both chains")
    require_refusal(lambda: check_window(cutoff), "Zenon claim budget reaches PTLC expiration")
    print(f"PASS: Zenon refused at {cutoff['expiry'] - cutoff['timestamp']} seconds remaining", flush=True)

    rpc.call("generatetoaddress", 1, miner)
    require_refusal(lambda: check_window(early), "Bitcoin payout confirmation budget reaches CSV maturity")
    early_refund = mempool_result(rpc, refund)
    require(not early_refund["allowed"] and early_refund.get("reject-reason") == "non-BIP68-final",
            "Bitcoin Core must still refuse the refund when the pilot window closes")
    refund_height = funding.height + REFUND_DELAY
    rpc.call("generatetoaddress", refund_height - rpc.call("getblockcount") - 1, miner)
    require(mempool_result(rpc, refund)["allowed"], "Bitcoin Core must admit the refund at CSV maturity")
    require(rpc.call("gettxout", withdrawal.txid, withdrawal.vout, True) is not None and not rpc.call("getrawmempool"),
            "Timing controls must leave the funding output unspent")
    print(f"PASS: Bitcoin window closed at tip {funding.height + 3}, before first refund block {refund_height}", flush=True)

    funding_raw = rpc.call("getrawtransaction", withdrawal.txid, False, funding_hash)
    rpc.call("invalidateblock", funding_hash)
    require_refusal(lambda: check_window(early), "Expected an unspent confirmed vault")
    replacement = rpc.call("generateblock", miner, [funding_raw])["hash"]
    require(replacement != funding_hash and rpc.call("getblockcount") == funding.height,
            "Expected the same output confirmed in a different block at the original height")
    require_refusal(lambda: check_window(early), "The confirmed vault block changed")
    print("PASS: Bitcoin refused the old funding reference after same-height reconfirmation", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bitcoind", type=Path)
    parser.add_argument("datadir", type=Path)
    parser.add_argument("zenon_observations", type=Path)
    args = parser.parse_args()
    with start_regtest(args.bitcoind, args.datadir) as rpc:
        run_controls(rpc, read_json(args.zenon_observations, 2_048))


if __name__ == "__main__":
    main()
