"""Check on a real node that the payout follows a jump of the price into the next block.

A hostile depositor can hold its signature back until the price of a place in a block jumps. That costs it nothing: if
no jump comes, it swaps like an honest one. The counterparty then has only three blocks for its payout before the refund
opens. The node's own estimate of the price is the lower one of two, and the one that looks at past blocks learns of the
jump too late. A payout that starts at that rate and doubles with each block stays out of all three, and the depositor,
which has opened the Zenon lock by then, gets the vault as well.

The blocks here are really full, so the node's estimators have what they need. The Zenon side is a stand-in.
"""

import argparse
import base64
from dataclasses import replace
from http.client import HTTPConnection
import json
from pathlib import Path
from random import Random
import subprocess
import time
from types import SimpleNamespace

from lane_a.counterparty import WALLET, Counterparty
from lane_a.depositor import Depositor
from lane_a.swap import FEE_CHILD_VSIZE, PAYOUT_VSIZE, ChainWatch, SwapRecord
from lane_a.timing import NotYet, ZenonLockObservation
from regtest import COIN, RegtestError, bitcoin_amount, fund_vault, require, start_regtest
from regtest_taproot import (
    REFUND_DELAY, create_vault_wallets, fund_depositor_vault, install_vault_descriptor, sign_key_path,
)
from tests.lane_a_operators import agreed_terms, wait_until
from withdrawal_authorization import REGTEST_GENESIS

# What a place in a block costs at first and after the jump, in sats per vB, and after another one that the depositor's
# rule for its signature has to notice.
CALM, JUMP, HIGH = 2, 12, 40
TERMS = replace(agreed_terms(REGTEST_GENESIS), vault_sats=100_000, feerate=CALM)
LOCK = {"lock_sha256": "1c" * 32, "amount": TERMS.znn_amount, "token": TERMS.znn_token, "recipient": "z1",
        "point_type": 1, "point": "7a" * 32, "lock_height": 1}
# The node gives an answer about its mempool again for some seconds.
ESTIMATE_SECONDS = 20


class Market:
    """Others who pay for places in the blocks. In a rush they fill a block and a third of the next one."""

    SMALL = 40
    # How many payments with how much data, so that small ones fill what large ones leave.
    LARGE = ((40, 28_000), (60, 3_000), (150, 0))

    def __init__(self, rpc, calm, rushes):
        self.rpc, self.random, self.coins = rpc, Random(1), {}
        for wallet in "crowd", "crowd-miner":
            rpc.call("createwallet", wallet)
        self.address = rpc.call("getnewaddress", "", "bech32m", wallet="crowd-miner")
        rpc.call("generatetoaddress", 120, self.address, timeout=60)
        for data, count, sats in ((False, (calm + rushes) * self.SMALL, 1_000_000),
                                  (True, rushes * sum(count for count, _ in self.LARGE), 5_000_000)):
            self.coins[data] = self.prepare(count, sats)

    def batch(self, wallet, calls):
        """The results of many calls, which take one request."""
        connection = HTTPConnection("127.0.0.1", self.rpc.port, timeout=60)
        cookie = base64.b64encode(self.rpc.cookie.read_bytes().strip()).decode("ascii")
        try:
            connection.request("POST", f"/wallet/{wallet}", json.dumps([
                {"jsonrpc": "2.0", "id": number, "method": method, "params": params}
                for number, (method, *params) in enumerate(calls)]),
                {"Authorization": "Basic " + cookie, "Content-Type": "application/json"})
            answers = json.loads(connection.getresponse().read())
        finally:
            connection.close()
        require(all(answer.get("error") is None for answer in answers), f"The node refused a call of {calls[0][0]}")
        return [answer["result"] for answer in answers]

    def prepare(self, count, sats):
        coins = []
        while len(coins) < count:
            addresses = self.batch("crowd", [("getnewaddress", "", "bech32m")] * 400)
            txid = self.rpc.call("sendmany", "", {address: bitcoin_amount(sats) for address in addresses},
                                 wallet="crowd-miner", timeout=60)
            self.rpc.call("generatetoaddress", 1, self.address)
            raw = self.rpc.call("gettransaction", txid, wallet="crowd-miner")["hex"]
            coins += [(txid, output["n"], sats) for output in self.rpc.call("decoderawtransaction", raw)["vout"]
                      if output["value"] * COIN == sats]
        return coins

    def pay(self, rate, count, data=0, large=False):
        drafts, vsize = [], 111 + (data + 14 if data else 0)
        for _ in range(count):
            txid, vout, sats = self.coins[large].pop()
            fee = round(vsize * self.random.uniform(0.8 * rate, 1.2 * rate))
            drafts.append(("createrawtransaction", [{"txid": txid, "vout": vout}],
                           [{self.address: bitcoin_amount(sats - fee)}, *([{"data": "00" * data}] if data else [])]))
        signed = self.batch("crowd", [("signrawtransactionwithwallet", raw) for raw in self.batch("crowd", drafts)])
        self.batch("crowd", [("sendrawtransaction", transaction["hex"], 0) for transaction in signed])

    def calm(self):
        self.pay(CALM, self.SMALL)

    def rush(self, rate):
        for count, data in self.LARGE:
            self.pay(rate, count, data, large=True)
        self.calm()

    def mine(self):
        block, = self.rpc.call("generatetoaddress", 1, self.address, timeout=60)
        return self.rpc.call("getblock", block)

    def place(self):
        """The lowest rate in the block that the node would make now."""
        block = self.rpc.call("getblocktemplate", {"rules": ["segwit"]}, limit=20_000_000)
        require(sum(entry["weight"] for entry in block["transactions"]) > 3_600_000, "The next block is not full")
        return min(4 * entry["fee"] / entry["weight"] for entry in block["transactions"])


class Lock:
    """The Zenon lock, as the counterparty's wallet shows it."""

    opened, expiry = False, int(time.time()) + TERMS.lock_seconds

    def observe(self, ptlc_id):
        now = int(time.time())
        return ZenonLockObservation(TERMS.zenon_chain_id, f"{now // 10:064x}", now // 10, now, ptlc_id,
                                    **({} if self.opened else {"expiry": self.expiry, **LOCK}))


def paying_out(rpc, outpoint, height, vault, recipient, state):
    """The counterparty's program once both have signed."""
    state.mkdir(mode=0o700)
    program = Counterparty.__new__(Counterparty)
    program.terms, program.rpc, program.zenon, program.outpoint = TERMS, rpc, Lock(), outpoint
    program.bitcoin_peers, program.zenon_lag, program.dropped, program.spent_at = 0, 120, False, None
    payout = sign_key_path(rpc, outpoint, [{recipient: bitcoin_amount(TERMS.vault_sats)}])
    program.payout_txid = rpc.call("decoderawtransaction", payout)["txid"]
    program.vault = SimpleNamespace(script=rpc.call("validateaddress", vault)["scriptPubKey"])
    program.record, program.watch = SwapRecord(state, resume=False), ChainWatch(rpc, height)
    program.record.update(payout=payout, payout_script=rpc.call("validateaddress", recipient)["scriptPubKey"],
                          outpoint=outpoint, funded_at=height, ptlc_id="ce" * 32, expiry=program.zenon.expiry)
    return program


def look(program):
    """One look of the program, which can fail when a Momentum comes in between, and the fee that its node has taken."""
    try:
        program.push()
    except (NotYet, OSError, RegtestError):
        pass
    return program.record.get("fee")


def check_the_payout(rpc, market, program, height):
    market.rush(JUMP)
    price = market.place()
    expected = float(rpc.call("estimatesmartfee", TERMS.disclosure.bitcoin_inclusion_blocks)["feerate"]) * COIN / 1_000
    require(expected < price / 3, "The node's own estimate has followed the jump, so this check proves nothing")
    print(f"PASS: a place costs {price:.1f} sats per vB, and the node's own estimate is still {expected:.1f}")
    wait_until(lambda: look(program) is not None, time.monotonic() + 5, 0.5, "The program did not send the payout")
    program.zenon.opened = True
    # A program looks every few seconds, and a block takes minutes.
    size = PAYOUT_VSIZE + FEE_CHILD_VSIZE
    wait_until(lambda: look(program) >= size * price, time.monotonic() + ESTIMATE_SECONDS, 1,
               "The payout did not follow the price before the next block")
    block = market.mine()
    require(program.payout_txid in block["tx"], "The payout is not in the next block")
    print(f"PASS: the payout offered {program.record.get('fee') / size:.1f} sats per vB without waiting for a block, "
          f"and was in the next one, {height + REFUND_DELAY - block['height']} blocks before the refund")


def check_the_signature(rpc, market):
    def signs():
        try:
            Depositor.require_way_for_the_refund(SimpleNamespace(rpc=rpc, terms=TERMS))
            return True
        except NotYet:
            return False
    require(signs(), f"The depositor would not sign at {JUMP} sats per vB")
    market.rush(HIGH)
    wait_until(lambda: not signs(), time.monotonic() + ESTIMATE_SECONDS, 1, "The depositor would still sign")
    print(f"PASS: at {market.place():.1f} sats per vB the depositor would not sign any more, for "
          f"{TERMS.signing_limit:,} sats do not pay for the payout with the largest child")


def run(bitcoind, directory):
    (directory / "node").mkdir()
    with start_regtest(bitcoind, directory / "node") as rpc:
        market = Market(rpc, 32, 3)
        create_vault_wallets(rpc)
        rpc.call("createwallet", WALLET)
        vault = install_vault_descriptor(rpc)
        for _ in range(24):
            market.calm()
            market.mine()
        depositor, recipient = (rpc.call("getnewaddress", "", "bech32m", wallet=wallet)
                                for wallet in ("depositor", WALLET))
        coin = fund_vault(rpc, depositor, amount_sats=2 * TERMS.vault_sats, wallet="crowd-miner")
        market.mine()
        outpoint = fund_depositor_vault(rpc, coin, vault, TERMS.vault_sats)
        funded = market.mine()
        require(outpoint["txid"] in funded["tx"], "The funding is in no block")
        # The depositor signs at the last moment at which the counterparty still sends the payout.
        for _ in range(TERMS.payout_blocks - 1):
            market.calm()
            market.mine()
        program = paying_out(rpc, outpoint, funded["height"], vault, recipient, directory / "state")
        check_the_payout(rpc, market, program, funded["height"])
        check_the_signature(rpc, market)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("bitcoind", type=Path)
    parser.add_argument("directory", type=Path, help="an empty directory")
    args = parser.parse_args()
    try:
        run(args.bitcoind, args.directory)
    except (RegtestError, OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Lane A fee check failed: {error}\n")


if __name__ == "__main__":
    main()
