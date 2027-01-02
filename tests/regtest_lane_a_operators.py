"""Run a Lane A swap between the two operators' own programs on a private regtest network.

Three nodes form the network over real connections. The one that belongs to
neither party mines at its own pace, more than a hundred times faster than a
public network. The amounts are those of the Signet pilot, which this rehearses.

With `--zenon-daemon` each party also has a real Zenon node, on a network that
keeps the pace of the public one. A swap then takes about twelve minutes, since
the lock and the unlock each wait for 31 Momentums.
"""

import argparse
from dataclasses import replace
from pathlib import Path
import subprocess
import time

from lane_a.swap import FEE_CHILD_VSIZE, PAYOUT_VSIZE
from regtest import COIN, RegtestError, bitcoin_amount, require, synthetic_wif
from tests.lane_a_operators import (
    RECLAIMED, SCENARIOS, Network, Purse, agreed_terms, free_port, note, payout_offers, rising, run_swap, wait_until,
)
from tests.lane_a_zenon_daemons import zenon_network
from withdrawal_authorization import REGTEST_GENESIS

BLOCK_SECONDS = 5
# What the seventh Signet pilot left, and a coin as large as the first one from a faucet.
PURSE_SATS = (446, 10_000)
# In a crowd others pay for places in the blocks, each for 196 vB. They offer more than the payout does at first, and
# less than it does with twice the fee. Six of them fill a block, whose limit leaves 1,000 vB for transactions. Anyone
# can spend their coins, without a signature.
CROWD, CROWD_COINS, CROWD_SATS, CROWD_FEE, CROWD_FEERATE = 6, 24, 10_000, 79, 0.4
CROWD_ADDRESS, CROWD_DATA = "bcrt1pfeesnyr2tx", "00" * 120
CROWDED_BLOCKS = ["-blockmaxweight=6000", "-blockreservedweight=2000"]


def with_short_lock(terms):
    """The terms of a network whose blocks come every five seconds. Even with real Momentums the lock expires soon
    after the depositor has its refund."""
    return replace(terms, lock_seconds=600,
                   refund=replace(terms.refund, zenon_claim_seconds=60, bitcoin_block_seconds=5, tolerance=1e-3),
                   disclosure=replace(terms.disclosure, bitcoin_wait_seconds=15, zenon_claim_seconds=60,
                                      bitcoin_block_seconds=5))


def without_delay(direction, address):
    """Bitcoin Core announces a transaction some seconds late, which would be a whole block here."""
    return f"-whitelist=noban,{direction}@{address}"


class Regtest(Network):
    chain, poll_seconds, timeout_seconds, wallet_options = "regtest", 0.2, 130, ("-poll", "50ms")
    # The mining node alone.
    bitcoin_peers = 1
    terms = agreed_terms(REGTEST_GENESIS)

    def __init__(self, *, crowded=False, real_momentums=False, short_lock=False):
        """In a `crowded` network the payout finds no place in a block until its fee has been raised, and the
        counterparty's node loses its power before that. With `real_momentums` the lock needs over five minutes for its
        confirmations, and the refund must not open in that time. With a `short_lock` a run can wait for its expiry."""
        super().__init__()
        if short_lock:
            self.terms = with_short_lock(self.terms)
        self.crowded, self.real_momentums = crowded, real_momentums
        self.port, self.sender = free_port(), None
        if real_momentums:
            self.poll_seconds, self.timeout_seconds, self.wallet_options = 1, 20 * 60, ()
        else:
            # The Go test makes its Momentums as quickly as it can, so their times run ahead of every clock.
            self.program_settings = {"zenon_lag_seconds": None}

    def outsider_options(self, host):
        binds = [f"-bind={address}:{self.port}" for address in sorted({"127.0.0.1", host.runner})]
        peers = [without_delay("in", address) for address in sorted({"127.0.0.1", host.address})]
        return ["-listen=1", "-dnsseed=0", "-fixedseeds=0", *binds, *peers, *(CROWDED_BLOCKS if self.crowded else ())]

    def party_options(self, address):
        """The party's node knows the network by the mining node alone."""
        return ["-listen=0", f"-connect={address}:{self.port}", without_delay("out", address)]

    def open(self, rpc):
        def answers():
            try:
                return rpc.call("getblockchaininfo")
            except (OSError, RegtestError):
                return None
        wait_until(answers, time.monotonic() + 30, 0.1, "The mining node is not ready")
        self.rpc, self.purse = rpc, Purse(rpc, f"tr({synthetic_wif()})", self.feerate)
        coins = [(self.purse.address, sats) for sats in PURSE_SATS] + [(CROWD_ADDRESS, CROWD_SATS)] * CROWD_COINS
        blocks = rpc.call("generatetodescriptor", 100 + len(coins), "raw(51)", timeout=60)
        # Anyone can spend these blocks' rewards. The purse and the crowd get some sats of each, the miner the rest.
        paid = rpc.call("generateblock", "raw(51)", [
            rpc.call("createrawtransaction", [{"txid": rpc.call("getblock", block, 1)["tx"][0], "vout": 0}],
                     [{address: bitcoin_amount(sats)}])
            for block, (address, sats) in zip(blocks, coins)])["hash"]
        self._crowd = rpc.call("getblock", paid, 1)["tx"][-CROWD_COINS:]

    def join(self, party):
        if self.crowded and party.name == "counterparty":
            self.sender = party.bitcoin

    def possible_fees(self, first):
        """These nodes never expect more than the agreed rate."""
        return rising(first, self.terms.fee_limit)

    def possible_payouts(self):
        """In a crowd the payout has to offer more than the others."""
        least = CROWD_FEERATE * (PAYOUT_VSIZE + FEE_CHILD_VSIZE) if self.crowded else 0
        return [fee for fee in payout_offers(self.terms) if fee > least]

    def waiting(self):
        """The fees of the transactions that wait for a block."""
        return [round(entry["fees"]["base"] * COIN) for entry in self.rpc.call("getrawmempool", True).values()]

    def crowd(self):
        """Others ask for places in the next block."""
        for _ in range(CROWD):
            coin = {"txid": self._crowd.pop(), "vout": 0}
            self.rpc.call("sendrawtransaction", self.rpc.call("createrawtransaction", [coin], [
                {CROWD_ADDRESS: bitcoin_amount(CROWD_SATS - CROWD_FEE)}, {"data": CROWD_DATA}]))

    def mine(self):
        # The payout pays nothing itself.
        if self.crowded and 0 in self.waiting():
            self.crowd()
            if self.sender:
                self.sender.cut_power()
                self.sender = None
        fees = self.waiting()
        self.rpc.call("generatetodescriptor", 1, "raw(51)")
        note("NETWORK_BLOCK", height=self.rpc.call("getblockcount"), fees_before=fees)

    def run(self):
        wanted = True
        while not self.stopped.wait(1 if self.hurried else BLOCK_SECONDS):
            if self.real_momentums and not self.hurried:
                # A block comes for each transaction, and one more to confirm it twice.
                before, wanted = wanted, bool(self.rpc.call("getrawmempool"))
                if not (before or wanted):
                    continue
            self.mine()


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--zenon-wallet", type=Path, required=True, help="the parties' wallet program")
    parser.add_argument("--zenon-daemon", type=Path, help="run znnd in place of the Go test's nodes")
    parser.add_argument("signer", type=Path)
    parser.add_argument("bitcoind", type=Path)
    parser.add_argument("scenario", choices=SCENARIOS)
    args = parser.parse_args()
    try:
        network = Regtest(crowded=args.scenario == "payout", real_momentums=bool(args.zenon_daemon),
                          short_lock=bool(args.zenon_daemon) and args.scenario in RECLAIMED)
        zenon = zenon_network(args.zenon_wallet, args.zenon_daemon, args.scenario, network.terms)
        run_swap(network, args.signer, args.bitcoind, zenon, args.scenario)
    except (RegtestError, OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        detail = str(error) if isinstance(error, RegtestError) else type(error).__name__
        parser.exit(1, f"Lane A operators failed: {detail}\n")


if __name__ == "__main__":
    main()
