"""Run a Lane A swap between the two operators' own programs, each with its own Bitcoin node.

Three nodes form a private regtest network over real connections: one mines
at its own pace, and each party has one. Nothing but the network joins the
parties' nodes, so a program learns of the other's transactions as it would
on a public chain. On a runner that `.github/scripts/lane-a-peer-host.sh`
prepared, the counterparty's program, signer, node and files belong to
another user in another network namespace.

The Go test runs the isolated Zenon node and starts this module. It plays
both parties' Zenon wallets, and this module hands each program's requests on
to it. A scenario can kill a program at one of its requests, after the Zenon
side has carried it out and before the program has the answer, and start it
again with `--resume`.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor, wait
from contextlib import ExitStack, contextmanager
from decimal import Decimal
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time

from lane_a.swap import FEE_CHILD_VSIZE, PAYOUT_VSIZE
from lane_a.timing import ZENON_REORG_MOMENTUMS, unpinnable_fee
from regtest import COIN, BitcoinRPC, RegtestError, bitcoin_amount, require
from tests.lane_a_counterparty import ROOT, Operator, PeerHost, require_apart
from tests.regtest_lane_a_adaptor import AGREED_AMOUNT, DEPOSITOR_ADDRESS, ZNN
from withdrawal_authorization import REGTEST_GENESIS

VAULT_SATS = 1_000_000
FEERATE = 5
# What the operators agreed on. The budgets are those of a public network, where a block comes every ten minutes and
# the parties plan for twenty. Here both chains run more than a hundred times faster.
TERMS = {
    "bitcoin_genesis": REGTEST_GENESIS, "zenon_chain_id": 1777, "vault_sats": VAULT_SATS,
    "znn_amount": AGREED_AMOUNT, "znn_token": ZNN, "lock_seconds": 12 * 60 * 60, "feerate": FEERATE,
    "refund": {"lock_confirmations": ZENON_REORG_MOMENTUMS + 1, "refund_inclusion_blocks": 3,
               "refund_confirmations": 1, "zenon_claim_seconds": 900, "bitcoin_block_seconds": 1_200,
               "tolerance": 1e-6},
    "disclosure": {"funding_confirmations": 2, "bitcoin_inclusion_blocks": 3, "payout_confirmations": 1,
                   "bitcoin_wait_seconds": 4_800, "zenon_claim_seconds": 900, "bitcoin_block_seconds": 1_200},
}
FIRST_FEE = (PAYOUT_VSIZE + FEE_CHILD_VSIZE) * FEERATE
FULL_FEE = unpinnable_fee(PAYOUT_VSIZE, FEE_CHILD_VSIZE, FEERATE)
# What the faucet pays each party, and the most that the depositor's own transactions may cost it.
COINS = {"depositor": VAULT_SATS + 50_000, "counterparty": 20_000}
DEPOSITOR_FEES = 5_000
BLOCK_SECONDS, POLL_SECONDS = 5, 0.2
TIMEOUT_SECONDS = 120

# Where a scenario kills each program: at its first request of this kind. The counterparty locks once, and it first
# observes the lock when both have signed and before it sends the payout. The depositor unlocks with the secret.
# In "refund" the counterparty comes back only after the depositor has its BTC again.
SCENARIOS = {
    "payout": {},
    "restarts": {"counterparty": "observe", "depositor": "unlock"},
    "refund": {"counterparty": "observe"},
    "lost_lock": {"counterparty": "lock"},
}
# The scenarios without a payout, each with the counterparty's reason for taking its ZNN back. In "refund" both have
# signed, and in "lost_lock" nobody has.
RECLAIMED = {
    "refund": "The depositor's refund has taken the vault",
    "lost_lock": "The secret was lost in a restart",
}


def free_port():
    with socket.create_server(("127.0.0.1", 0)) as probe:
        return probe.getsockname()[1]


def note(event, **fields):
    print(event, json.dumps(fields, sort_keys=True), file=sys.stderr, flush=True)


def kill(operator, pid_file, name):
    """Sends a signal to an operator's process, which only its own user can do."""
    operator.run("sh", "-c", 'kill -s "$1" "$(cat "$2")"', "sh", name, str(pid_file))


def without_delay(direction, address):
    """Bitcoin Core announces a transaction some seconds late, which would be a whole block here."""
    return f"-whitelist=noban,{direction}@{address}"


@contextmanager
def bitcoin_node(operator, enter, bitcoind, *options):
    """One operator's regtest node. It yields the node's RPC port and cookie."""
    datadir, port = operator.home / "bitcoin", free_port()
    operator.run("mkdir", "-m", "700", str(datadir))
    command = [*enter, str(bitcoind), "-regtest", f"-datadir={datadir}", "-server", "-dnsseed=0", "-fixedseeds=0",
               "-listenonion=0", "-rpcbind=127.0.0.1", "-rpcallowip=127.0.0.1", f"-rpcport={port}",
               "-fallbackfee=0.0002", "-printtoconsole=0", *options]
    with subprocess.Popen(command, cwd="/", stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as process:
        try:
            yield port, datadir / "regtest" / ".cookie"
        finally:
            if process.poll() is None:
                kill(operator, datadir / "regtest" / "bitcoind.pid", "TERM")
            process.wait(timeout=30)


class Network:
    """The rest of the network: a node that belongs to neither party and mines a block every few seconds."""

    def __init__(self, port, cookie, listen, *, delay_first_fee):
        self.rpc, self.listen = BitcoinRPC(port, cookie), listen
        self.delay_first_fee = delay_first_fee
        self.seconds = BLOCK_SECONDS
        self.stopped = threading.Event()
        deadline = time.monotonic() + 30
        while True:
            try:
                self.rpc.call("createwallet", "faucet")
                break
            except (OSError, RegtestError):
                require(time.monotonic() < deadline, "The mining node is not ready")
                time.sleep(0.1)
        self.rpc.call("generatetoaddress", 1, self.rpc.call("getnewaddress", wallet="faucet"))
        self.rpc.call("generatetodescriptor", 100, "raw(51)")

    def pay(self, parties):
        for party in parties:
            self.rpc.call("sendtoaddress", party.address(), bitcoin_amount(COINS[party.name]), wallet="faucet")
        self.rpc.call("generatetodescriptor", 1, "raw(51)")

    def mine(self):
        fees = [round(entry["fees"]["base"] * COIN) for entry in self.rpc.call("getrawmempool", True).values()]
        # A scenario can leave the payout unmined until its fee has been raised.
        if self.delay_first_fee and FIRST_FEE in fees:
            self.rpc.call("generateblock", "raw(51)", [])
        else:
            self.rpc.call("generatetodescriptor", 1, "raw(51)")
        note("NETWORK_BLOCK", height=self.rpc.call("getblockcount"), fees_before=fees)

    def run(self):
        while not self.stopped.wait(self.seconds):
            self.mine()


@contextmanager
def network(operator, bitcoind, host, **options):
    port = free_port()
    binds = [f"-bind={address}:{port}" for address in sorted({"127.0.0.1", host.runner})]
    peers = [without_delay("in", address) for address in sorted({"127.0.0.1", host.address})]
    with bitcoin_node(operator, (), bitcoind, "-listen=1", *binds, *peers) as (rpc_port, cookie):
        yield Network(rpc_port, cookie, port, **options)


class Party:
    """One operator: its files, its node and its program."""

    def __init__(self, name, operator, enter, install, signer):
        self.name, self.operator, self.enter, self.install, self.signer = name, operator, enter, install, signer
        self.state = operator.home / "state"
        operator.run("mkdir", "-m", "700", str(self.state))
        self.certificate, self.key = operator.make_identity(name)

    def node(self, bitcoind, address, port):
        """The party's node, which knows the network by the mining node alone."""
        return bitcoin_node(self.operator, self.enter, bitcoind, "-listen=0", f"-connect={address}:{port}",
                            without_delay("out", address))

    def configure(self, node, other, **settings):
        """The operator's files. From the other operator come only its certificate and the terms."""
        self.rpc_port, self.cookie = node
        write = self.operator.write
        self.config = write("config.json", json.dumps({
            "terms": str(write("terms.json", json.dumps(TERMS))), "state": str(self.state),
            "signer": str(self.signer), "rpc_port": self.rpc_port, "cookie": str(self.cookie),
            "poll_seconds": POLL_SECONDS, "tls": {
                "certificate": str(self.certificate), "key": str(self.key),
                "peer": str(write("peer.pem", other.operator.read(other.certificate.name)))}, **settings}))

    def python(self, *arguments):
        return [*self.enter, sys.executable, "-B", *arguments]

    def program(self, *options):
        return self.python("-m", f"lane_a.{self.name}", "--config", str(self.config), *options)

    def _output(self, command):
        done = subprocess.run(command, cwd=self.install, stdout=subprocess.PIPE, text=True, timeout=60)
        require(done.returncode == 0, f"The {self.name}'s wallet did not answer")
        return done.stdout.strip()

    def address(self):
        return self._output(self.program("--address"))

    def balance(self):
        """The confirmed sats in the party's wallet, by its own node."""
        script = ("import pathlib, regtest, sys; rpc = regtest.BitcoinRPC(int(sys.argv[1]), pathlib.Path(sys.argv[2]));"
                  "print(rpc.call('getbalances', wallet=sys.argv[3])['mine']['trusted'])")
        return int(Decimal(self._output(self.python("-c", script, str(self.rpc_port), str(self.cookie), self.name)))
                   * COIN)


class ZenonSide:
    """The Go test, which takes one request at a time on standard output and answers on standard input."""

    def __init__(self):
        self._lock = threading.Lock()

    def ask(self, party, request):
        with self._lock:
            print(json.dumps({"party": party, **request}), flush=True)
            line = sys.stdin.readline(16_385)
        require(line.endswith("\n"), "The Zenon side has ended")
        return line


def run_program(party, zenon, deadline, *options, kill_at=None):
    """Runs a party's program and hands its wallet requests on. Returns its outcome, or None if it was killed."""
    def end_program():
        kill(party.operator, party.state / "swap.pid", "KILL")

    outcome, killed = None, False
    alarm = threading.Timer(max(1, deadline - time.monotonic()), end_program)
    with subprocess.Popen(party.program(*options), cwd=party.install, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          text=True) as process:
        alarm.start()
        for line in process.stdout:
            request = json.loads(line)
            if request["op"] == "outcome":
                outcome = request
                break
            answer = zenon.ask(party.name, request)
            if request["op"] == kill_at:
                end_program()
                note("PROGRAM_KILLED", party=party.name, at=kill_at)
                killed = True
                break
            process.stdin.write(answer)
            process.stdin.flush()
        status = process.wait(timeout=30)
        alarm.cancel()
    require(killed or (status == 0 and outcome is not None), f"The {party.name}'s program failed")
    return outcome


def run_scenario(shared, depositor, counterparty, zenon, scenario):
    """Both programs until each has its outcome, with the scenario's restarts."""
    kills, deadline = SCENARIOS[scenario], time.monotonic() + TIMEOUT_SECONDS

    def play(party):
        outcome = run_program(party, zenon, deadline, kill_at=kills.get(party.name))
        if outcome is None:
            if scenario in RECLAIMED:
                # Nobody can complete the payout now. What is left is to wait for blocks.
                shared.seconds = 1
            if scenario == "refund":
                wait([deposit])
            outcome = run_program(party, zenon, deadline, "--resume")
        return outcome

    with ThreadPoolExecutor() as pool:
        miner = pool.submit(shared.run)
        deposit = pool.submit(play, depositor)
        payout = pool.submit(play, counterparty)
        try:
            outcomes = {"depositor": deposit.result()}
            if scenario in RECLAIMED:
                # The counterparty waits half a day for the lock to expire.
                zenon.ask("network", {"op": "skip", "seconds": TERMS["lock_seconds"]})
            outcomes["counterparty"] = payout.result()
        finally:
            shared.stopped.set()
        miner.result()
    return outcomes


def check_bitcoin(rpc, scenario, depositor, counterparty, gains):
    """Every sat is where the two outcomes say, by the mining node's chain and by both parties' own wallets."""
    paid_out = scenario not in RECLAIMED
    require((depositor["status"], counterparty["status"]) ==
            (("claimed", "paid") if paid_out else ("refunded", "reclaimed")), "The swap ended in another way")
    require(counterparty.get("reason") == RECLAIMED.get(scenario), "The counterparty gave up for another reason")
    last = counterparty if paid_out else depositor
    block = rpc.call("getblock", last["block"], 1)
    require(block["confirmations"] > 0 and last["txid"] in block["tx"], "The network's chain lacks the last payment")
    spent = VAULT_SATS if paid_out else 0
    require(0 < -gains["depositor"] - spent <= DEPOSITOR_FEES, "The depositor's wallet holds another amount")
    require(gains["counterparty"] == (VAULT_SATS - counterparty["fee"] if paid_out else 0),
            "The counterparty's wallet holds another amount")
    if paid_out:
        require(depositor["txid"] == counterparty["txid"], "The parties saw different payouts")
        require(counterparty["fee"] in ((FULL_FEE,) if scenario == "payout" else (FIRST_FEE, FULL_FEE)),
                "The payout confirmed with another fee")


def serve(signer, bitcoind, scenario):
    zenon = ZenonSide()
    with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
        host = PeerHost.find(signer, directory, bitcoind)
        operators = [Operator(directory), Operator(directory), Operator(host.home, host.prefix)]
        for operator in operators:
            stack.callback(operator.close)
        depositor = Party("depositor", operators[1], (), ROOT, signer)
        counterparty = Party("counterparty", operators[2], host.enter, host.install, host.signer)
        if host.user:
            require_apart(depositor.operator, counterparty.operator, depositor.state)
        shared = stack.enter_context(network(operators[0], bitcoind, host, delay_first_fee=scenario == "payout"))
        nodes = [stack.enter_context(depositor.node(bitcoind, "127.0.0.1", shared.listen)),
                 stack.enter_context(counterparty.node(host.bitcoind, host.runner, shared.listen))]
        address = [host.address, free_port()]
        depositor.configure(nodes[0], counterparty, zenon_address=DEPOSITOR_ADDRESS, peer=address)
        counterparty.configure(nodes[1], depositor, listen=address)
        parties = (depositor, counterparty)
        shared.pay(parties)
        deadline = time.monotonic() + 30
        while any(party.balance() != COINS[party.name] for party in parties):
            require(time.monotonic() < deadline, "A party's node did not see the faucet's payment")
        note("OPERATORS", counterparty=host.address, user=host.user, scenario=scenario)
        outcomes = run_scenario(shared, depositor, counterparty, zenon, scenario)
        gains = {party.name: party.balance() - COINS[party.name] for party in parties}
        check_bitcoin(shared.rpc, scenario, gains=gains, **outcomes)
        note("SATS_GAINED", **gains)
        print(json.dumps({"party": "network", "op": "result", **outcomes}), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("signer", type=Path)
    parser.add_argument("bitcoind", type=Path)
    parser.add_argument("scenario", choices=SCENARIOS)
    args = parser.parse_args()
    try:
        serve(args.signer, args.bitcoind, args.scenario)
    except (RegtestError, OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        detail = str(error) if isinstance(error, RegtestError) else type(error).__name__
        parser.exit(1, f"Lane A operators failed: {detail}\n")


if __name__ == "__main__":
    main()
