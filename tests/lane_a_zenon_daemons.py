"""A private Zenon network of go-zenon-v1's daemons for the Lane A swap harness.

One `znnd` makes a Momentum every ten seconds, as the public network does, and
each party runs another as its own user. The genesis file activates the PTLC
contract, holds the counterparty's ZNN, and fuses QSR for the plasma of both
parties' blocks. Nobody can skip the time until a lock expires, so a swap that
does not pay out needs a short one. A node that has been offline finds the
network again by itself.
"""

from contextlib import ExitStack, contextmanager
import json
import secrets
import subprocess
import sys
import time

from lane_a.private_zenon import PTLC_CONTRACT, ZNN, genesis
from regtest import RegtestError, require
from tests.lane_a_operators import RECLAIMED, Service, Zenon, free_port, note, wait_until

# How long a run can wait for a lock's expiry, in seconds.
LONGEST_WAIT = 900
# Calls a node, as its operator's user and in that user's network.
ASK = """
import sys, urllib.request
request = urllib.request.Request(sys.argv[1], sys.argv[2].encode(), {"Content-Type": "application/json"})
print(urllib.request.urlopen(request, timeout=15).read().decode())
"""


class Daemon(Service):
    """One `znnd`, with the files and the user of the operator that it belongs to."""

    def __init__(self, name, operator, enter, program, start, *, address="127.0.0.1", seeders=(), **settings):
        self._name, self._enter, self.port, rpc_port = name, enter, free_port(), free_port()
        self.address, self.url = f"{address}:{self.port}", f"http://127.0.0.1:{rpc_port}"
        config = operator.write("znnd.json", json.dumps({
            "DataPath": str(operator.home / "znnd"), "Name": f"lane-a-{name}", "LogLevel": "warn",
            "GenesisFile": str(operator.write("genesis.json", json.dumps(start))),
            "RPC": {"EnableWS": False, "HTTPHost": "127.0.0.1", "HTTPPort": rpc_port},
            # The default seeders are those of the public network.
            "Net": {"ListenHost": address, "ListenPort": self.port, "Seeders": list(seeders), "BootstrapPeers": [],
                    "MinPeers": len(seeders)}, **settings}))
        super().__init__("znnd", operator, enter, [str(program), "--config", str(config)])

    def ask(self, method, *params):
        request = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
        done = subprocess.run([*self._enter, sys.executable, "-B", "-c", ASK, self.url, request], cwd="/",
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=30)
        answer = json.loads(done.stdout) if done.returncode == 0 else {}
        require("result" in answer, f"The {self._name}'s Zenon node did not answer {method}")
        return answer["result"]

    def height(self):
        return self.ask("ledger.getFrontierMomentum")["height"]

    def wait_for(self, height):
        """Waits until the node answers, and has that many Momentums. The first is in its genesis file."""
        def reached():
            require(self.process.poll() is None, f"The {self._name}'s Zenon node has ended")
            try:
                return self.height() >= height
            except (RegtestError, subprocess.TimeoutExpired):
                return False
        wait_until(reached, time.monotonic() + 90, 0.5, f"The {self._name}'s Zenon node is not at height {height}")


def zenon_network(wallet, daemon, scenario, terms):
    """The private network if there is a `daemon`, or else that of the Go test."""
    if not daemon:
        require(scenario != "offline", "The Go test's nodes share one process, so none can be offline")
        return Zenon(wallet)
    require(scenario not in RECLAIMED or terms.lock_seconds <= LONGEST_WAIT, "No run lasts until this lock expires")
    return ZenonDaemons(wallet, daemon)


class ZenonDaemons:
    """The private network, and the parties' wallet program."""

    def __init__(self, wallet, daemon):
        self.wallet, self.daemon = wallet, daemon

    @contextmanager
    def nodes(self, network, operator, host, funds):
        """Starts the network, whose pillar belongs to `operator`, and a node for each party. Yields the URL of each
        node. The parties' accounts have their funds from the start."""
        key, password = operator.home / "pillar.key", secrets.token_hex(16)
        pillar = operator.run(str(self.wallet), "-create", "-keyfile", str(key), "-password-file",
                              str(operator.write("pillar.password", password))).strip()
        start = genesis(network.terms.zenon_chain_id, pillar, {party.account: amount for party, amount in funds})
        self._funds = {party.name: (party.account, amount) for party, amount in funds}
        self._network = Daemon("network", operator, (), self.daemon, start, address=host.runner, Producer={
            "Address": pillar, "Index": 0, "KeyFilePath": str(key), "Password": password})
        with ExitStack() as stack:
            def run(node):
                node.start()
                stack.callback(node.stop)
                node.wait_for(1)
                return node
            run(self._network)
            seeder = f"enode://{self._network.ask('stats.networkInfo')['self']['publicKey']}@{self._network.address}"
            self._parties = {party.name: run(Daemon(
                party.name, party.operator, party.enter, host.daemon if party.enter else self.daemon, start,
                seeders=[seeder])) for party, _ in funds}
            for node in self._parties.values():
                # It can have this one only from the network.
                node.wait_for(2)
            note("ZENON_DAEMONS", peer=seeder, **self._network.ask("stats.processInfo"))
            yield [{"rpc": node.url, "payment": None} for node in self._parties.values()]

    def cut_power(self, party):
        self._parties[party.name].cut_power()

    def ports(self, party):
        """The ports of the connections between the party's node and the network's, whichever of them opened one."""
        return [self._network.port, self._parties[party.name].port]

    def missed(self, party):
        """How many Momentums the party's node lacks."""
        return self._network.height() - self._parties[party.name].height()

    def skip(self, seconds):
        return False

    def finish(self, outcomes):
        """Checks the ZNN by the node that belongs to neither party: the party that closed the lock has it, and the
        contract nothing."""
        (depositor, _), (counterparty, amount) = self._funds["depositor"], self._funds["counterparty"]
        holder, closed = depositor, outcomes["depositor"].get("zenon_unlock")
        if outcomes["counterparty"]["status"] == "reclaimed":
            holder, closed = counterparty, outcomes["counterparty"]["zenon_reclaim"]
        block = self._network.ask("ledger.getAccountBlockByHash", closed)
        require(block["address"] == PTLC_CONTRACT and block["confirmationDetail"], "The network has the lock open")
        for address in (depositor, counterparty, PTLC_CONTRACT):
            held = self._network.ask("ledger.getAccountInfoByAddress", address)["balanceInfoMap"].get(ZNN)
            require((int(held["balance"]) if held else 0) == (amount if address == holder else 0),
                    "An account's ZNN is not where the outcome says")
        note("ZNN_MOVED" if holder == depositor else "ZNN_RETURNED", amount=amount,
             momentum=block["confirmationDetail"]["momentumHeight"])
