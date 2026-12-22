"""Run a Lane A swap between the two operators' own programs on a private regtest network.

Three nodes form the network over real connections. The one that belongs to
neither party mines at its own pace, more than a hundred times faster than a
public network. The amounts are those of the Signet pilot, which this rehearses.
"""

import argparse
from pathlib import Path
import subprocess
import time

from regtest import COIN, RegtestError, bitcoin_amount, synthetic_wif
from tests.lane_a_operators import (
    SCENARIOS, Network, Purse, Zenon, agreed_terms, free_port, note, run_swap, wait_until,
)
from withdrawal_authorization import REGTEST_GENESIS

BLOCK_SECONDS = 5
# What the third Signet pilot left. It pays for one swap to the sat.
PURSE_SATS = (476, 900, 976)


def without_delay(direction, address):
    """Bitcoin Core announces a transaction some seconds late, which would be a whole block here."""
    return f"-whitelist=noban,{direction}@{address}"


class Regtest(Network):
    chain, poll_seconds, timeout_seconds, wallet_options = "regtest", 0.2, 130, ("-poll", "50ms")
    terms = agreed_terms(REGTEST_GENESIS)

    def __init__(self, *, delay_first_fee):
        """`delay_first_fee` leaves the payout unmined until its fee has been raised."""
        super().__init__()
        self.delay_first_fee = delay_first_fee
        self.port = free_port()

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

    def payout_fees(self, first, full):
        return (full,) if self.delay_first_fee else (first, full)

    def mine(self):
        fees = [round(entry["fees"]["base"] * COIN) for entry in self.rpc.call("getrawmempool", True).values()]
        if self.delay_first_fee and self.terms.first_payout_fee in fees:
            self.rpc.call("generateblock", "raw(51)", [])
        else:
            self.rpc.call("generatetodescriptor", 1, "raw(51)")
        note("NETWORK_BLOCK", height=self.rpc.call("getblockcount"), fees_before=fees)

    def run(self):
        while not self.stopped.wait(1 if self.hurried else BLOCK_SECONDS):
            self.mine()


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--zenon-wallet", type=Path, required=True, help="the parties' wallet program")
    parser.add_argument("--zenon-rpc", required=True, help="the URL of the isolated Zenon node")
    parser.add_argument("signer", type=Path)
    parser.add_argument("bitcoind", type=Path)
    parser.add_argument("scenario", choices=SCENARIOS)
    args = parser.parse_args()
    try:
        run_swap(Regtest(delay_first_fee=args.scenario == "payout"), args.signer, args.bitcoind,
                 Zenon(args.zenon_wallet, args.zenon_rpc), args.scenario)
    except (RegtestError, OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        detail = str(error) if isinstance(error, RegtestError) else type(error).__name__
        parser.exit(1, f"Lane A operators failed: {detail}\n")


if __name__ == "__main__":
    main()
