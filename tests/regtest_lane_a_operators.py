"""Run a Lane A swap between the two operators' own programs on a private regtest network.

Three nodes form the network over real connections. The one that belongs to
neither party mines at its own pace, more than a hundred times faster than a
public network. The amounts are those of the Signet pilot, which this rehearses.

With `--zenon-daemon` each party also has a real Zenon node, on a network that
keeps the pace of the public one. A swap then takes about twelve minutes, since
the lock and the unlock each wait for 31 Momentums.
"""

import argparse
from pathlib import Path
import subprocess
import time

from regtest import COIN, RegtestError, bitcoin_amount, require, synthetic_wif
from tests.lane_a_operators import (
    RECLAIMED, SCENARIOS, Network, Purse, Zenon, agreed_terms, free_port, note, rising, run_swap, wait_until,
)
from tests.lane_a_zenon_daemons import ZenonDaemons
from withdrawal_authorization import REGTEST_GENESIS

BLOCK_SECONDS = 5
# What the fifth Signet pilot left. It pays for a swap and leaves a coin.
PURSE_SATS = (503, 665)


def without_delay(direction, address):
    """Bitcoin Core announces a transaction some seconds late, which would be a whole block here."""
    return f"-whitelist=noban,{direction}@{address}"


class Regtest(Network):
    chain, poll_seconds, timeout_seconds, wallet_options = "regtest", 0.2, 130, ("-poll", "50ms")
    # The mining node alone.
    bitcoin_peers = 1
    terms = agreed_terms(REGTEST_GENESIS)

    def __init__(self, *, delay_first_fee, real_momentums=False):
        """`delay_first_fee` leaves the payout unmined until its fee has been raised, and cuts the power of the
        counterparty's node before that. With `real_momentums` the lock needs over five minutes for its confirmations,
        and the refund must not open in that time."""
        super().__init__()
        self.delay_first_fee, self.real_momentums = delay_first_fee, real_momentums
        self.port, self.sender = free_port(), None
        if real_momentums:
            self.poll_seconds, self.timeout_seconds, self.wallet_options = 1, 20 * 60, ()

    def outsider_options(self, host):
        binds = [f"-bind={address}:{self.port}" for address in sorted({"127.0.0.1", host.runner})]
        peers = [without_delay("in", address) for address in sorted({"127.0.0.1", host.address})]
        return ["-listen=1", "-dnsseed=0", "-fixedseeds=0", *binds, *peers]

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
        blocks = rpc.call("generatetodescriptor", 100 + len(PURSE_SATS), "raw(51)", timeout=60)
        # Anyone can spend these blocks' rewards. The purse gets a few sats of each, and the miner the rest.
        rpc.call("generateblock", "raw(51)", [
            rpc.call("createrawtransaction", [{"txid": rpc.call("getblock", block, 1)["tx"][0], "vout": 0}],
                     [{self.purse.address: bitcoin_amount(sats)}])
            for block, sats in zip(blocks, PURSE_SATS)])

    def join(self, party):
        if self.delay_first_fee and party.name == "counterparty":
            self.sender = party.bitcoin

    def possible_fees(self, first):
        """These nodes never expect more than the agreed rate."""
        return rising(first, self.terms.fee_limit)[self.delay_first_fee:]

    def mine(self):
        fees = [round(entry["fees"]["base"] * COIN) for entry in self.rpc.call("getrawmempool", True).values()]
        if self.delay_first_fee and self.terms.first_payout_fee in fees:
            self.rpc.call("generateblock", "raw(51)", [])
            if self.sender:
                self.sender.cut_power()
                self.sender = None
        else:
            self.rpc.call("generatetodescriptor", 1, "raw(51)")
        note("NETWORK_BLOCK", height=self.rpc.call("getblockcount"), fees_before=fees)

    def run(self):
        wanted = True
        while not self.stopped.wait(1 if self.hurried else BLOCK_SECONDS):
            if self.real_momentums:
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
        require(not args.zenon_daemon or args.scenario not in RECLAIMED, "No lock can expire on a network of daemons")
        run_swap(Regtest(delay_first_fee=args.scenario == "payout", real_momentums=bool(args.zenon_daemon)),
                 args.signer, args.bitcoind, ZenonDaemons(args.zenon_wallet, args.zenon_daemon) if args.zenon_daemon
                 else Zenon(args.zenon_wallet), args.scenario)
    except (RegtestError, OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        detail = str(error) if isinstance(error, RegtestError) else type(error).__name__
        parser.exit(1, f"Lane A operators failed: {detail}\n")


if __name__ == "__main__":
    main()
