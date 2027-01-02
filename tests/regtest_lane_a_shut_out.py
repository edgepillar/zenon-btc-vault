"""Check on real nodes how each party could shut the other's transaction out, and what stands against it.

The counterparty holds the signed payout back until the refund opens. Then it gives a miner's node the payout with the
largest child that nodes relay. That child pays as much as the refund may, so the node refuses the refund, although it
offers more than eight times as much per vB. If no block takes the payout until the Zenon lock has expired, the
counterparty has both sides.

A node that has the refund first refuses that payout in turn. So would the depositor's own node, and its program would
not see that the secret is public. Therefore the program has its node count the refund as one that pays nothing. The
node then takes the payout from a peer, and still tells its peers of the refund. And shortly before the lock expires the
refund offers all but the least output, which the miner's node takes in the payout's place.

A payout that is still unconfirmed when the refund opens has no such remedy. The depositor signs the refund alone and
can give it a child that is large, cheap and never mined. No payout can pay more than both. So the payout has to be in a
block before that.
"""

import argparse
from contextlib import ExitStack
from dataclasses import replace
from functools import partial
from pathlib import Path
import subprocess
import time
from types import SimpleNamespace

from lane_a.depositor import Depositor
from lane_a.swap import LARGEST_CHILD_VSIZE, PAYOUT_VSIZE, REFUND_VSIZE, ChainWatch, SwapRecord
from lane_a.timing import NotYet
from regtest import BitcoinRPC, RegtestError, bitcoin_amount, fund_vault, require, synthetic_wif
from regtest_fee_paths import sign_fee_child, submit_release_package
from regtest_taproot import (
    REFUND_DELAY, create_vault_wallets, fund_depositor_vault, install_vault_descriptor, sign_key_path, sign_refund,
)
from tests.lane_a_counterparty import Operator
from tests.lane_a_operators import Bitcoind, agreed_terms, wait_until
from tests.regtest_lane_a_operators import Regtest
from withdrawal_authorization import REGTEST_GENESIS

TERMS = replace(agreed_terms(REGTEST_GENESIS), vault_sats=5_000, feerate=1)
# A place in the next blocks costs ten sats per vB. These nodes cannot know that.
REFUND_FEE = 10 * REFUND_VSIZE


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


def takes(rpc, payout, child, fee):
    try:
        submit_release_package(rpc, payout, child, fee)
    except RegtestError:
        return False
    return True


def check_the_miners_view(rpc, outpoint, payout, miner, depositor, recipient):
    limit, last = (sign_refund(rpc, outpoint, depositor, TERMS.vault_sats - fee)
                   for fee in (TERMS.fee_limit, TERMS.last_fee))
    for vsize in (LARGEST_CHILD_VSIZE + 1, LARGEST_CHILD_VSIZE):
        child = sign_large_child(rpc, payout, recipient, vsize, TERMS.fee_limit)
        require(takes(rpc, payout, child, TERMS.fee_limit) == (vsize == LARGEST_CHILD_VSIZE),
                f"Unexpected answer to a child of {vsize} vB")
    print(f"PASS: the node took the payout with a child of {LARGEST_CHILD_VSIZE:,} vB and none of a larger one")
    require(is_refused(rpc, limit), "The node took the refund beside a payout that pays as much")
    rates = [f"{TERMS.fee_limit / vsize:.1f}" for vsize in (REFUND_VSIZE, PAYOUT_VSIZE + LARGEST_CHILD_VSIZE)]
    print(f"PASS: it refused a refund of {rates[0]} sat/vB for that payout of {rates[1]} sat/vB")
    refund = rpc.call("sendrawtransaction", last, 0)
    block, = rpc.call("generatetoaddress", 1, miner)
    require(refund in rpc.call("getblock", block)["tx"], "The last refund did not win")
    print("PASS: a refund of all but the least output took the payout's place")


def check_the_payouts_view(rpc, outpoint, payout, miner, depositor, recipient):
    fee = 1_000
    psbt = rpc.call("createpsbt", [{**outpoint, "sequence": REFUND_DELAY}],
                    [{depositor: bitcoin_amount(TERMS.vault_sats - fee)}], 0, True, 2, 0)
    refund = rpc.call("walletprocesspsbt", psbt, True, "DEFAULT", True, True, wallet="depositor-refund")["hex"]
    decoded = rpc.call("decoderawtransaction", refund)
    coin = {"txid": decoded["txid"], "vout": 0, "scriptPubKey": decoded["vout"][0]["scriptPubKey"]["hex"],
            "amount": bitcoin_amount(TERMS.vault_sats - fee)}
    # Its output is all that the child pays with.
    raw = rpc.call("createrawtransaction", [{"txid": coin["txid"], "vout": 0}], [{"data": "00" * 37_800}], 0, True, 2)
    child = rpc.call("signrawtransactionwithwallet", raw, [coin], "DEFAULT", wallet="depositor")["hex"]
    vsize = rpc.call("decoderawtransaction", child)["vsize"]
    require(rpc.call("submitpackage", [refund, child], 0, TERMS.vault_sats)["package_msg"] == "success",
            "The node refused the refund with its child")
    offer = sign_fee_child(rpc, payout, recipient, TERMS.last_fee, wallet="recipient", version=3)
    require(not takes(rpc, payout, offer, TERMS.last_fee), "The payout outbid the refund and its child")
    block = rpc.call("generateblock", miner, [coin["txid"]])["hash"]
    require(coin["txid"] in rpc.call("getblock", block)["tx"], "The refund has no block")
    print(f"PASS: a refund of {fee:,} sats with a child of {vsize:,} vB kept out every payout, and a block took it alone")


def refunding(rpc, outpoint, vault, state):
    """The depositor's program once its refund is open."""
    program = Depositor.__new__(Depositor)
    state.mkdir(mode=0o700)
    program.terms, program.rpc, program.outpoint = TERMS, rpc, outpoint
    program.record, program.watch = SwapRecord(state, resume=False), ChainWatch(rpc, rpc.call("getblockcount"))
    program.record.update(vault_address=vault)
    program.watch.find(outpoint["txid"])
    program.first_fee, program.logged_refund = lambda: REFUND_FEE, None
    return program


def check_the_depositors_view(own, others, directory, outpoints, vault, payout, recipient):
    child = sign_large_child(others, payout, recipient, LARGEST_CHILD_VSIZE, TERMS.last_fee)
    payout_txid = others.call("decoderawtransaction", payout)["txid"]
    own.call("setnetworkactive", False)
    wait_until(lambda: not own.call("getpeerinfo"), time.monotonic() + 20, 0.1, "The depositor's node kept its peer")

    first = refunding(own, outpoints[0], vault, directory / "first")
    first.payout_txid = payout_txid
    own.call("sendrawtransaction", first.sign_refund(REFUND_FEE - 100), 0)
    require(not takes(own, payout, child, TERMS.last_fee), "The node took the payout in the refund's place")
    print(f"PASS: a node with a refund of {REFUND_FEE - 100:,} sats refused a payout that pays {TERMS.last_fee:,}")
    first.send_refund(shown=False)
    submit_release_package(others, payout, child, TERMS.last_fee)

    own.call("setnetworkactive", True)

    def arrives():
        # A new peer hears only of what comes in later, or once more.
        others.call("sendrawtransaction", child, 0)
        return payout_txid in own.call("getrawmempool")
    wait_until(arrives, time.monotonic() + 40, 0.5, "The payout did not reach the depositor's node")
    print("PASS: beside the program's refund the depositor's node took that payout from its peer")
    # It has come after the program has looked for it, and before the refund goes out.
    try:
        first.send_refund(shown=False)
    except NotYet:
        require(payout_txid in own.call("getrawmempool"), "The node has lost the payout")
    else:
        raise RegtestError("The program sent its refund in the place of a payout that it had not seen")
    print("PASS: the program left a payout alone that had just come")
    # While the ZNN are out of reach, the refund is all that the depositor has.
    first.send_refund(shown=True)
    require(payout_txid not in own.call("getrawmempool"), "The node kept the payout")
    print("PASS: its node took the refund back when the program sent it again")

    second = refunding(own, outpoints[1], vault, directory / "second")
    second.payout_txid = payout_txid
    second.send_refund(shown=False)
    txid = second.record["refunds"][-1]["txid"]
    require(own.call("getmempoolentry", txid)["fees"]["modified"] == 0, "The node counts the refund's fee")
    wait_until(lambda: txid in others.call("getrawmempool"), time.monotonic() + 40, 0.1, "The refund did not go out")
    print("PASS: the refund that counts for nothing in its own node reached the peer")


def answers(rpc):
    try:
        return rpc.call("getblockchaininfo")
    except (OSError, RegtestError):
        return None


def run(bitcoind, directory):
    network, here = Regtest(), SimpleNamespace(address="127.0.0.1", runner="127.0.0.1")
    with ExitStack() as stack:
        def start(options):
            node = Bitcoind(Operator(directory), (), bitcoind, network, [*options, "-fallbackfee=0.0002"])
            node.start()
            stack.callback(node.stop)
            rpc = BitcoinRPC(node.rpc_port, node.cookie)
            wait_until(partial(answers, rpc), time.monotonic() + 40, 0.1, "A node is not ready")
            return rpc
        others, own = start(network.outsider_options(here)), start(network.party_options("127.0.0.1"))
        keys = [synthetic_wif() for _ in range(3)]
        for rpc in (others, own):
            create_vault_wallets(rpc)
            vault = install_vault_descriptor(rpc, keys)
        miner, depositor, recipient = (
            others.call("getnewaddress", "", kind, wallet=wallet) for wallet, kind in (
                ("miner", "bech32"), ("depositor", "bech32m"), ("recipient", "bech32m")))
        others.call("generatetoaddress", 101, miner, timeout=60)
        coins = [fund_vault(others, depositor, amount_sats=2 * TERMS.vault_sats, wallet="miner") for _ in range(4)]
        others.call("generatetoaddress", 1, miner)
        outpoints = [fund_depositor_vault(others, coin, vault, TERMS.vault_sats) for coin in coins]
        tip = others.call("generatetoaddress", REFUND_DELAY, miner)[-1]
        payouts = [sign_key_path(others, outpoint, [{recipient: bitcoin_amount(TERMS.vault_sats)}])
                   for outpoint in outpoints[:3]]
        check_the_miners_view(others, outpoints[0], payouts[0], miner, depositor, recipient)
        check_the_payouts_view(others, outpoints[1], payouts[1], miner, depositor, recipient)
        wait_until(lambda: own.call("getbestblockhash") == others.call("getbestblockhash") != tip,
                   time.monotonic() + 40, 0.1, "The depositor's node did not follow")
        check_the_depositors_view(own, others, directory, outpoints[2:], vault, payouts[2], recipient)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("bitcoind", type=Path)
    parser.add_argument("directory", type=Path, help="an empty directory")
    args = parser.parse_args()
    try:
        run(args.bitcoind, args.directory)
    except (RegtestError, OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Lane A refund check failed: {error}\n")


if __name__ == "__main__":
    main()
