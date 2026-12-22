"""Check on a real node how a counterparty could shut the depositor's refund out, and what stands against it.

The counterparty holds the signed payout back until the refund opens. Then it gives a miner's node the payout with the
largest child that nodes relay. That child pays as much as the refund may, so the node refuses the refund, although it
offers more than eight times as much per vB. If no block takes the payout until the Zenon lock has expired, the
counterparty has both sides. So the depositor signs only while such a payout pays enough for a place in the next
blocks. And shortly before the lock expires its refund offers all but the least output, which the node takes.
"""

import argparse
from dataclasses import replace
from pathlib import Path
import subprocess

from lane_a.swap import LARGEST_CHILD_VSIZE, PAYOUT_VSIZE, REFUND_VSIZE
from regtest import RegtestError, bitcoin_amount, fund_vault, require, start_regtest
from regtest_fee_paths import submit_release_package
from regtest_taproot import (
    REFUND_DELAY, create_vault_wallets, fund_depositor_vault, install_vault_descriptor, sign_key_path, sign_refund,
)
from tests.lane_a_operators import agreed_terms
from withdrawal_authorization import REGTEST_GENESIS

# The vault of docs/lane-a-two-machines.md. That of the pilots is so small that half of it leaves little more than the
# least output.
TERMS = replace(agreed_terms(REGTEST_GENESIS), vault_sats=5_000, feerate=1)


def sign_large_child(rpc, payout, recipient, vsize, fee):
    """The counterparty's spend of the payout, padded to `vsize`."""
    parent = rpc.call("decoderawtransaction", payout)
    coin = {"txid": parent["txid"], "vout": 0, "scriptPubKey": parent["vout"][0]["scriptPubKey"]["hex"],
            "amount": bitcoin_amount(TERMS.vault_sats)}

    def sign(padding):
        raw = rpc.call("createrawtransaction", [{"txid": coin["txid"], "vout": 0}], [
            {recipient: bitcoin_amount(TERMS.vault_sats - fee)}, {"data": "00" * padding}], 0, True, 3)
        child = rpc.call("signrawtransactionwithwallet", raw, [coin], "DEFAULT", wallet="recipient")
        require(child["complete"], "The counterparty could not sign the child")
        return child["hex"], rpc.call("decoderawtransaction", child["hex"])["vsize"]
    padding = 500
    child, size = sign(padding + vsize - sign(padding)[1])
    require(size == vsize, "The child has another size")
    return child


def is_refused(rpc, raw):
    answer, = rpc.call("testmempoolaccept", [raw], 0)
    return not answer["allowed"] and answer["reject-reason"].startswith("insufficient fee")


def run(rpc):
    create_vault_wallets(rpc)
    miner, depositor, recipient = (rpc.call("getnewaddress", "", kind, wallet=wallet) for wallet, kind in (
        ("miner", "bech32"), ("depositor", "bech32m"), ("recipient", "bech32m")))
    vault = install_vault_descriptor(rpc)
    rpc.call("generatetoaddress", 101, miner, timeout=60)
    coin = fund_vault(rpc, depositor, amount_sats=2 * TERMS.vault_sats, wallet="miner")
    rpc.call("generatetoaddress", 1, miner)
    outpoint = fund_depositor_vault(rpc, coin, vault, TERMS.vault_sats)
    rpc.call("generatetoaddress", REFUND_DELAY, miner)
    payout = sign_key_path(rpc, outpoint, [{recipient: bitcoin_amount(TERMS.vault_sats)}])
    limit, last = (sign_refund(rpc, outpoint, depositor, TERMS.vault_sats - fee)
                   for fee in (TERMS.fee_limit, TERMS.last_fee))

    for vsize in (LARGEST_CHILD_VSIZE + 1, LARGEST_CHILD_VSIZE):
        child = sign_large_child(rpc, payout, recipient, vsize, TERMS.fee_limit)
        try:
            submit_release_package(rpc, payout, child, TERMS.fee_limit)
        except RegtestError:
            require(vsize > LARGEST_CHILD_VSIZE, "The node refused the largest child")
        else:
            require(vsize == LARGEST_CHILD_VSIZE, "The node took a larger child")
    print(f"PASS: the node took the payout with a child of {LARGEST_CHILD_VSIZE:,} vB and none of a larger one")
    require(is_refused(rpc, limit), "The node took the refund beside a payout that pays as much")
    rates = [f"{TERMS.fee_limit / vsize:.1f}" for vsize in (REFUND_VSIZE, PAYOUT_VSIZE + LARGEST_CHILD_VSIZE)]
    print(f"PASS: it refused a refund of {rates[0]} sat/vB for that payout of {rates[1]} sat/vB")

    refund = rpc.call("sendrawtransaction", last, 0)
    block, = rpc.call("generatetoaddress", 1, miner)
    require(refund in rpc.call("getblock", block)["tx"], "The last refund did not win")
    print("PASS: a refund of all but the least output took the payout's place")


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("bitcoind", type=Path)
    parser.add_argument("directory", type=Path, help="an empty directory")
    args = parser.parse_args()
    try:
        with start_regtest(args.bitcoind, args.directory) as rpc:
            run(rpc)
    except (RegtestError, OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Lane A refund check failed: {error}\n")


if __name__ == "__main__":
    main()
