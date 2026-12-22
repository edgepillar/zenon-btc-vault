"""Run a Lane A swap between the two operators' own programs with its Bitcoin side on the public Signet.

Each of the three nodes starts from a copy of the data directory that
`signet_node sync` leaves behind, and finds peers of its own. So the public
network alone carries one party's transactions to the other. The swap is paid
from the coins whose key is in the environment variable LANE_A_SIGNET_FUNDING,
and what is left of them goes back to the same address.

With `--zenon-daemon` the Zenon side is a private network of real nodes, as in
`docs/lane-a-two-machines.md`, and otherwise that of the Go test. `check` in place
of a scenario starts the Bitcoin nodes, waits until each has caught up through
its peers, and stops before it spends anything.
"""

import argparse
from contextlib import suppress
import os
from pathlib import Path
import subprocess
import time

from regtest import RegtestError, require
from signet_node import SIGNET_GENESIS, wait_synced
from tests.lane_a_operators import (
    COINS, SCENARIOS, Network, Purse, agreed_terms, note, operators, run_swap, wait_until,
)
from tests.lane_a_zenon_daemons import zenon_network

SYNC_SECONDS = 30 * 60
# Not "offline", as a node has peers all over the world here.
MODES = ["check", *(scenario for scenario in SCENARIOS if scenario != "offline")]


class Signet(Network):
    # A swap takes four blocks if it pays out and nine if not. They come every ten minutes on average. The Go test ends
    # after 320 minutes, and by then the parties' coins have to be back.
    chain, poll_seconds, timeout_seconds = "signet", 15, 300 * 60
    terms = agreed_terms(SIGNET_GENESIS)

    def __init__(self, synced, key):
        super().__init__()
        self._synced, self._key = synced, key

    def prepare(self, operator, datadir):
        """The harness reads the synced directory, since a party's user may not."""
        with subprocess.Popen(["tar", "-C", str(self._synced), "-cf", "-", "."], stdout=subprocess.PIPE) as source:
            subprocess.run([*operator.prefix, "tar", "-C", str(datadir), "-xf", "-"], stdin=source.stdout, cwd="/",
                           timeout=900, check=True)
        require(source.returncode == 0, "The synced data directory could not be copied")

    def outsider_options(self, host):
        return self.party_options(host.runner)

    def party_options(self, address):
        """A node that only connects out, to peers that it finds for itself."""
        return ["-listen=0", "-prune=1"]

    def open(self, rpc):
        def answers():
            with suppress(OSError, RegtestError):
                return rpc.call("getblockchaininfo")
        wait_until(answers, time.monotonic() + 600, 1, "The Signet node is not ready")
        self.rpc, self.purse = rpc, Purse(rpc, self._key, self.feerate)
        self._wait_synced("outsider", rpc)

    def join(self, party):
        self._wait_synced(party.name, party)

    def _wait_synced(self, name, rpc):
        info, peers, seconds, done = wait_synced(rpc, SYNC_SECONDS)
        require(done, f"The {name}'s node did not catch up with Signet")
        note("SYNCED", node=name, height=info["blocks"], tip=info["bestblockhash"], peers=peers,
             seconds=round(seconds), version=rpc.call("getnetworkinfo")["subversion"])

    def run(self):
        """Logs each block that the third operator's node sees."""
        height = self.rpc.call("getblockcount")
        while not self.stopped.wait(self.poll_seconds):
            # A busy node can answer late, and a block can leave the chain between two calls.
            with suppress(OSError, RegtestError):
                while height < self.rpc.call("getblockcount"):
                    block = self.rpc.call("getblockheader", self.rpc.call("getblockhash", height + 1))
                    height += 1
                    note("NETWORK_BLOCK", height=height, hash=block["hash"], time=block["time"], seen=int(time.time()))


def check(network, signer, bitcoind):
    with operators(network, signer, bitcoind):
        note("CHECKED", missing_sats=max(0, -network.purse.rest(network.purse.coins(), COINS)))


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--zenon-wallet", type=Path, help="the parties' wallet program, for a swap")
    parser.add_argument("--zenon-daemon", type=Path, help="run znnd in place of the Go test's nodes")
    parser.add_argument("signer", type=Path)
    parser.add_argument("bitcoind", type=Path)
    parser.add_argument("synced", type=Path, help="the data directory of a stopped Signet node that has caught up")
    parser.add_argument("scenario", choices=MODES)
    args = parser.parse_args()
    # The programs and nodes do not inherit the key.
    key = os.environ.pop("LANE_A_SIGNET_FUNDING", "")
    try:
        require(key, "Set LANE_A_SIGNET_FUNDING to the descriptor of the coins that pay for the swap")
        network = Signet(args.synced, key)
        if args.scenario == "check":
            check(network, args.signer, args.bitcoind)
        else:
            require(args.zenon_wallet, "A swap needs --zenon-wallet")
            run_swap(network, args.signer, args.bitcoind,
                     zenon_network(args.zenon_wallet, args.zenon_daemon, args.scenario, network.terms), args.scenario)
    except (RegtestError, OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        detail = str(error) if isinstance(error, RegtestError) else type(error).__name__
        parser.exit(1, f"Lane A Signet swap failed: {detail}\n")


if __name__ == "__main__":
    main()
