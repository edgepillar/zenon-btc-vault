"""Run a Lane A swap between the two operators' own programs, each with its own Bitcoin node and Zenon wallet.

`tests.regtest_lane_a_operators` runs one on a private regtest network and
`tests.signet_lane_a_operators` on the public Signet. Three Bitcoin nodes take
part. One belongs to neither party: it pays both, and it has the last word on
what the chain holds. Nothing but the network joins the parties' nodes, so a
program learns of the other's transactions as it would on a public chain. On a
runner that `.github/scripts/lane-a-peer-host.sh` prepared, the counterparty's
programs, node and files belong to another user in another network namespace.

The Go test runs an isolated Zenon network and starts one of the two modules.
It gives each party a Zenon node of its own, and each new Zenon account what
the swap needs. `tests.lane_a_zenon_daemons` can do the same without the test. A
scenario can end everything that a party runs when its wallet has carried out a
request and before the party's program has the answer, as a power cut does. The
program then starts again with `--resume`. Or it takes the party's network away
for a while, just before the wallet gets the request.
"""

from concurrent.futures import ThreadPoolExecutor, wait
from contextlib import ExitStack, contextmanager, nullcontext, suppress
from dataclasses import asdict
from decimal import Decimal
import json
from math import ceil
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time

from lane_a.swap import BITCOIN_PEERS, Terms
from lane_a.timing import TAPROOT_DUST_SATS, ZENON_REORG_MOMENTUMS, DisclosureBudget, RefundBudget
from regtest import COIN, BitcoinRPC, bitcoin_amount, require
from regtest_taproot import REFUND_DELAY
from tests.lane_a_counterparty import ROOT, Operator, PeerHost, require_apart
from tests.regtest_lane_a_adaptor import AGREED_AMOUNT, ZNN

# What a scenario does to a party, and at its wallet's first request of which kind. The counterparty locks once, and it
# first observes the lock when both have signed and before it sends the payout. The depositor unlocks with the secret.
# In "refund" the counterparty comes back only after the depositor has its BTC again. In "offline" nobody hears of the
# block that the wallet signs.
SCENARIOS = {
    "payout": {},
    "restarts": {"counterparty": ("kill", "observe"), "depositor": ("kill", "unlock")},
    "refund": {"counterparty": ("kill", "observe")},
    "lost_lock": {"counterparty": ("kill", "lock")},
    "offline": {"counterparty": ("unplug", "lock"), "depositor": ("unplug", "unlock")},
}
# For how long a party is offline, in seconds. A Zenon node gives its peers up after half a minute of silence.
OFFLINE_SECONDS = 60
# The scenarios without a payout, each with the counterparty's reason for taking its ZNN back. In "refund" both have
# signed, and in "lost_lock" nobody has.
RECLAIMED = {
    "refund": "The depositor's refund has taken the vault",
    "lost_lock": "The secret was lost in a restart",
}
# Runs between a program and its wallet, as the program's user. It leaves a mark before it kills the program, so it does
# that once. Before the harness unplugs the party, the mark tells that the wallet's request is held back, and a second
# one lets it go.
TAP = """
import json, os, pathlib, signal, subprocess, sys, time
action, kind, mark, *command = sys.argv[1:]
mark, unplugged = pathlib.Path(mark), pathlib.Path(mark + ".done")
with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as wallet:
    answer = wallet.stdout.readline()
    while answer:
        print(answer, end="", flush=True)
        request = sys.stdin.readline()
        if not request:
            break
        chosen = json.loads(request)["op"] == kind and not mark.exists()
        if chosen and action == "unplug":
            mark.touch()
            while not unplugged.exists():
                time.sleep(0.1)
        print(request, end="", file=wallet.stdin, flush=True)
        answer = wallet.stdout.readline()
        if chosen and action == "kill" and "unavailable" not in json.loads(answer):
            mark.touch()
            os.kill(os.getppid(), signal.SIGKILL)
            break
"""
# What the purse pays: the vault with the fee of its funding. The counterparty needs no bitcoin, since its fees come out
# of the payout.
COINS = {"depositor": 5_058}


def agreed_terms(genesis):
    """What the operators agreed on. The budgets are those of a public network, where a block comes every ten minutes
    and the parties plan for twenty. Most of Signet's blocks take payments of 0.1 sat/vB. The fullest seldom take any
    below 1 sat/vB, but the payout's fee doubles whenever a block leaves it out. For this vault the depositor signs
    while a place costs up to 1.1 sat/vB."""
    return Terms(
        bitcoin_genesis=genesis, zenon_chain_id=1777, vault_sats=5_000, znn_amount=AGREED_AMOUNT, znn_token=ZNN,
        lock_seconds=12 * 60 * 60, feerate=0.25,
        refund=RefundBudget(
            lock_confirmations=ZENON_REORG_MOMENTUMS + 1, refund_inclusion_blocks=3, refund_confirmations=1,
            zenon_claim_seconds=900, bitcoin_block_seconds=1_200, tolerance=1e-6),
        disclosure=DisclosureBudget(
            funding_confirmations=2, bitcoin_inclusion_blocks=3, payout_confirmations=1, bitcoin_wait_seconds=4_800,
            zenon_claim_seconds=900, bitcoin_block_seconds=1_200))


def claim_ports():
    """Free ports that no other process gets from here. Swaps run side by side, also in the counterparty's network
    namespace, where this process cannot look. So it keeps the first port of a block bound, and the others belong to it.
    The blocks lie below the ports that systems use for outgoing connections."""
    for block in range(20_000, 30_000, 16):
        with suppress(OSError), socket.socket() as claim:
            claim.bind(("127.0.0.1", block))
            for port in range(block + 1, block + 16):
                if is_free(port):
                    yield port


def is_free(port):
    with suppress(OSError), socket.create_server(("127.0.0.1", port)):
        return True
    return False


PORTS = claim_ports()


def free_port():
    return next(PORTS)


def note(event, **fields):
    print(event, json.dumps(fields, sort_keys=True), file=sys.stderr, flush=True)


def wait_until(condition, deadline, seconds, reason):
    while not condition():
        require(time.monotonic() < deadline, reason)
        time.sleep(seconds)


def kill(operator, pid_file, name):
    """Sends a signal to an operator's process, which only its own user can do."""
    operator.run("sh", "-c", 'kill -s "$1" "$(cat "$2")"', "sh", name, str(pid_file))


class Network:
    """A Bitcoin network as a run needs it.

    A subclass names the `chain`, the agreed `terms`, how often to look at the chain and how long a run may take.
    `open` gets the RPC of the node that belongs to neither party and sets `rpc` and `purse`.
    """

    # Nobody races against the next blocks, so a network that makes its own can hurry.
    hurried = True
    # How many peers have to confirm a party's chain.
    bitcoin_peers = BITCOIN_PEERS
    # How the Zenon wallets look at the chain, if its Momentums come faster than usual.
    wallet_options = ()
    # What the programs' configuration has besides what the guide names.
    program_settings = {}

    def __init__(self):
        self.stopped = threading.Event()

    def prepare(self, operator, datadir):
        """Fills the data directory of an operator's node before it starts."""

    def join(self, party):
        """Waits until a party's node follows the network."""

    @property
    def feerate(self):
        """What the run's own transactions pay, and the depositor's funding too."""
        return 2 * self.terms.feerate

    def possible_fees(self, first):
        """What a refund may pay that starts with `first` or, if the party's node expects it, with more."""
        return range(first, self.terms.fee_limit + 1)

    def possible_payouts(self):
        """What the payout may pay with its child. Only its offer for the last block can exceed half the vault."""
        return range(self.terms.first_payout_fee, self.terms.last_fee + 1)


class Service:
    """A node that an operator runs until the swap is over."""

    def __init__(self, name, operator, enter, command, stderr=None):
        self._operator, self._pid_file, self._stderr = operator, operator.home / f"{name}.pid", stderr
        self._command = [*enter, "sh", "-c", 'echo $$ > "$1"; shift; exec "$@"', "sh", str(self._pid_file), *command]

    def start(self):
        self.process = subprocess.Popen(self._command, cwd="/", stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                        stderr=self._stderr)

    def stop(self, signal="TERM"):
        if self.process.poll() is None:
            kill(self._operator, self._pid_file, signal)
        self.process.wait(timeout=300)

    def cut_power(self):
        """Ends the node at once, and starts it again on what its disk holds."""
        self.stop("KILL")
        self.start()


class Cable:
    """What joins a party to everybody else. While it is pulled, the runner's firewall drops what either side sends, so
    their connections go silent and nobody gets an error."""

    def __init__(self, ports):
        """`ports` are those of the party's connections, by the interface of the runner that they use."""
        self._rules = [
            [chain, way, interface, "-p", protocol, "-m", "multiport", "--ports", ",".join(map(str, numbers)), "-j",
             "DROP"]
            for interface, numbers in ports.items() for chain, way in (("INPUT", "-i"), ("OUTPUT", "-o"))
            for protocol in ("tcp", "udp")]

    def _change(self, action):
        for rule in self._rules:
            # The swaps beside this one change the rules too, so it may have to wait.
            subprocess.run(["sudo", "-n", "iptables", "-w", action, *rule], check=True)

    @contextmanager
    def pulled(self):
        self._change("-I")
        try:
            yield
        finally:
            self._change("-D")


class Bitcoind(Service):
    """One operator's Bitcoin node, with the port and the cookie of its RPC."""

    def __init__(self, operator, enter, bitcoind, network, options):
        datadir, self.rpc_port = operator.home / "bitcoin", free_port()
        self.cookie = datadir / network.chain / ".cookie"
        operator.run("mkdir", "-m", "700", str(datadir))
        network.prepare(operator, datadir)
        super().__init__("bitcoind", operator, enter, [
            str(bitcoind), f"-{network.chain}", f"-datadir={datadir}", "-server", "-listenonion=0",
            "-rpcbind=127.0.0.1", "-rpcallowip=127.0.0.1", f"-rpcport={self.rpc_port}", "-printtoconsole=0", *options],
            subprocess.DEVNULL)


class Purse:
    """The coins that pay for a swap, on one Taproot key. No wallet holds that key: each payment hands it to the node
    once more."""

    def __init__(self, rpc, key, feerate):
        info = rpc.call("getdescriptorinfo", key)
        require(info["hasprivatekeys"] and info["descriptor"].startswith("tr("), "Expected a private Taproot key")
        self.address, = rpc.call("deriveaddresses", info["descriptor"])
        self._rpc, self._key, self._feerate = rpc, f"{key}#{info['checksum']}", feerate

    def coins(self):
        """The confirmed coins, each with its sats."""
        scan = self._rpc.call("scantxoutset", "start", [f"addr({self.address})"], timeout=1_800)
        require(scan["success"], "Bitcoin Core could not scan the UTXO set")
        coins = [({"txid": coin["txid"], "vout": coin["vout"]}, int(coin["amount"] * COIN))
                 for coin in scan["unspents"]]
        note("PURSE", address=self.address, coins=len(coins), sats=sum(sats for _, sats in coins))
        return coins

    def rest(self, coins, amounts, *, change=False):
        """The sats that are left once all `coins` have paid the amounts and the fee, of Taproot inputs and outputs
        alone."""
        vsize = ceil(10.5 + 57.5 * len(coins) + 43 * (len(amounts) + change))
        return sum(sats for _, sats in coins) - sum(amounts.values()) - ceil(vsize * self._feerate)

    def pay(self, amounts):
        """Pays the amounts to their addresses out of all its coins. What is left comes back, if it is worth an
        output."""
        coins = self.coins()
        require(self.rest(coins, amounts) >= 0, f"The purse lacks {-self.rest(coins, amounts)} sats")
        change = self.rest(coins, amounts, change=True)
        outputs = {**amounts, **({self.address: change} if change >= TAPROOT_DUST_SATS else {})}
        psbt = self._rpc.call("createpsbt", [coin for coin, _ in coins],
                              [{address: bitcoin_amount(sats)} for address, sats in outputs.items()])
        signed = self._rpc.call("descriptorprocesspsbt", psbt, [self._key])
        require(signed["complete"], "The purse could not sign its payment")
        note("PURSE_PAID", txid=self._rpc.call("sendrawtransaction", signed["hex"]), outputs=list(outputs.values()))


class Party:
    """One operator: its files, its node, its Zenon wallet and its program."""

    def __init__(self, name, operator, enter, install, signer, wallet):
        self.name, self.operator, self.enter, self.install = name, operator, enter, install
        self.signer, self.wallet = signer, wallet
        self.state, self.mark, self.held = (operator.home / name for name in ("state", "killed", "held"))
        operator.run("mkdir", "-m", "700", str(self.state))
        self.certificate, self.key = operator.make_identity(name)

    def make_account(self):
        """Makes the party's Zenon key."""
        self._zenon_key = ["-keyfile", str(self.operator.home / "zenon.key"),
                           "-password-file", str(self.operator.write("zenon.password", secrets.token_hex(16)))]
        self.account = self._output([*self.enter, str(self.wallet), "-create", *self._zenon_key], "Zenon wallet")

    def open_wallet(self, network, node, tap):
        """Receives what the party's Zenon node says is still to come. Returns the command that starts the wallet for
        the party's program."""
        journal = self.operator.home / "zenon"
        self.operator.run("mkdir", "-m", "700", str(journal))
        command = [str(self.wallet), "-rpc", node["rpc"], "-chain", str(network.terms.zenon_chain_id),
                   *self._zenon_key, "-state", str(journal), *network.wallet_options]
        if node.get("plasma_owner"):
            # Otherwise the party's own account has fused the QSR.
            command += ["-plasma-owner", node["plasma_owner"]]
        if node["payment"] is not None:
            self._output([*self.enter, *command, "-receive", node["payment"]], "Zenon wallet")
        if tap is None:
            return command
        return self.python("-c", TAP, *tap, str(self.mark if tap[0] == "kill" else self.held), *command)

    def configure(self, network, other, **settings):
        """The operator's files. From the other operator come only its certificate and the terms."""
        write = self.operator.write
        self.config = write("config.json", json.dumps({
            "terms": str(write("terms.json", json.dumps(asdict(network.terms)))), "state": str(self.state),
            "signer": str(self.signer), "rpc_port": self.bitcoin.rpc_port, "cookie": str(self.bitcoin.cookie),
            "poll_seconds": network.poll_seconds, "bitcoin_peers": network.bitcoin_peers, "tls": {
                "certificate": str(self.certificate), "key": str(self.key),
                "peer": str(write("peer.pem", other.operator.read(other.certificate.name)))},
            **network.program_settings, **settings}))

    def python(self, *arguments):
        return [sys.executable, "-B", *arguments]

    def program(self, *options):
        return [*self.enter, *self.python("-m", f"lane_a.{self.name}", "--config", str(self.config), *options)]

    def end_program(self):
        kill(self.operator, self.state / "swap.pid", "KILL")

    def was_killed(self):
        """Whether the scenario has killed the party's program."""
        return self.operator.reads(self.mark)

    def is_held(self):
        """Whether the wallet's request waits until the party is unplugged."""
        return self.operator.reads(self.held)

    def let_go(self):
        self.operator.write(f"{self.held.name}.done", "")

    def _output(self, command, what):
        done = subprocess.run(command, cwd=self.install, stdout=subprocess.PIPE, text=True, timeout=180)
        require(done.returncode == 0, f"The {self.name}'s {what} did not answer")
        return done.stdout.strip()

    def address(self):
        """An address of the wallet that the depositor's program pays from."""
        return self._output(self.program("--address"), "wallet")

    def call(self, method, *params, **options):
        """An RPC of the party's own node, which waits for the node and opens the wallet as the program does. Nobody
        else reaches the node, so the call runs as the party's user and in its network."""
        script = ("import json, pathlib, sys; from lane_a.swap import Terms, connect;"
                  "config = json.loads(pathlib.Path(sys.argv[1]).read_text());"
                  "method, params, options = json.loads(sys.argv[2]);"
                  "result = connect(config, Terms.load(config['terms'])).call(method, *params, **options);"
                  "print(json.dumps(result, default=str))")
        request = json.dumps([method, params, {"timeout": 60, **options}])
        return json.loads(self._output([*self.enter, *self.python("-c", script, str(self.config), request)], "node"))

    def balance(self):
        """The confirmed sats in the party's wallet, by its own node."""
        return int(Decimal(self.call("getbalances", wallet=self.name)["mine"]["trusted"]) * COIN)


class Zenon:
    """The isolated Zenon network, and the parties' wallet program. The network's operator is the Go test, which takes
    one request at a time on standard output and answers on standard input."""

    daemon = None

    def __init__(self, wallet):
        self.wallet = wallet

    def _ask(self, op, **fields):
        print(json.dumps({"op": op, **fields}), flush=True)
        line = sys.stdin.readline(16_385)
        require(line.endswith("\n"), "The Zenon side has ended")
        return json.loads(line)

    @contextmanager
    def nodes(self, network, operator, host, funds):
        """Gives each party a node, and its account what the swap needs. Yields each node's URL with the payment that
        the account still has to receive."""
        yield [self._ask("fund", party=party.name, address=party.account, amount=amount) for party, amount in funds]

    def cut_power(self, party):
        """The party's node stays up. The Go tests of the wallet take it away."""

    def skip(self, seconds):
        """Lets time pass at once, if it can. Returns whether it did."""
        self._ask("skip", seconds=seconds)
        return True

    def finish(self, outcomes):
        """The Go test checks the outcomes against the network."""
        print(json.dumps({"op": "result", **outcomes}), flush=True)


@contextmanager
def operators(network, signer, bitcoind, zenon=None, taps=None):
    """The depositor and the counterparty, each ready to run its program, or without a Zenon network only its Bitcoin
    wallet. Their Bitcoin nodes and that of the third operator follow the network."""
    with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
        host = PeerHost.find(signer, directory, bitcoind, zenon and zenon.wallet, zenon and zenon.daemon)
        owners = [Operator(directory), Operator(directory), Operator(host.home, host.prefix)]
        for owner in owners:
            stack.callback(owner.close)
        depositor = Party("depositor", owners[1], (), ROOT, signer, zenon and zenon.wallet)
        counterparty = Party("counterparty", owners[2], host.enter, host.install, host.signer, host.wallet)
        if host.user:
            require_apart(depositor.operator, counterparty.operator, depositor.state)

        def bitcoin(owner, enter, program, options):
            node = Bitcoind(owner, enter, program, network, options)
            node.start()
            stack.callback(node.stop)
            return node
        outsider = bitcoin(owners[0], (), bitcoind, ["-disablewallet=1", *network.outsider_options(host)])
        network.open(BitcoinRPC(outsider.rpc_port, outsider.cookie))
        depositor.bitcoin = bitcoin(owners[1], (), bitcoind, network.party_options("127.0.0.1"))
        counterparty.bitcoin = bitcoin(owners[2], host.enter, host.bitcoind, network.party_options(host.runner))
        address = [host.address, free_port()]
        wallets = [None, None]
        if zenon:
            for party in (depositor, counterparty):
                party.make_account()
            funds = [(depositor, 0), (counterparty, int(network.terms.znn_amount))]
            zenon_nodes = stack.enter_context(zenon.nodes(network, owners[0], host, funds))
            wallets = [party.open_wallet(network, zenon_node, taps.get(party.name))
                       for (party, _), zenon_node in zip(funds, zenon_nodes)]
            if ("unplug", "unlock") in taps.values():
                require(host.link, "A party that shares the other's network cannot lose its own")
                for party, interface in ((depositor, "lo"), (counterparty, host.link)):
                    ports = {interface: [network.port, *zenon.ports(party)]}
                    ports.setdefault(host.link, []).append(address[1])
                    party.cable = Cable(ports)
        depositor.configure(network, counterparty, peer=address, zenon_wallet=wallets[0])
        counterparty.configure(network, depositor, listen=address, zenon_wallet=wallets[1])
        for party in (depositor, counterparty):
            network.join(party)
        note("OPERATORS", counterparty=host.address, user=host.user)
        yield depositor, counterparty


def run_program(party, deadline, *options):
    """Runs a party's program to its end. Returns the outcome, or None if the scenario has killed it."""
    alarm = threading.Timer(max(1, deadline - time.monotonic()), party.end_program)
    alarm.start()
    try:
        done = subprocess.run(party.program(*options), cwd=party.install, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, text=True)
    finally:
        alarm.cancel()
    if done.returncode == 0:
        return json.loads(done.stdout)
    # A scenario kills a program in its first run alone.
    require(not options and party.was_killed(), f"The {party.name}'s program failed")
    return None


@contextmanager
def unplugged(party, zenon):
    """While the party's program runs, pulls the party's cable for a time once the wallet is about to sign."""
    over = threading.Event()

    def pull():
        while not party.is_held():
            if over.wait(1):
                return 0
        with party.cable.pulled():
            party.let_go()
            over.wait(OFFLINE_SECONDS)
            missed = zenon.missed(party)
        note("PARTY_WAS_OFFLINE", party=party.name, seconds=OFFLINE_SECONDS, momentums_missed=missed)
        return missed
    with ThreadPoolExecutor(1) as pool:
        missed = pool.submit(pull)
        try:
            yield
        finally:
            over.set()
    # Up to six can come in a minute.
    require(missed.result() >= 4, f"The {party.name} did not lose its network")


def run_programs(network, pool, zenon, scenario, deadline, depositor, counterparty):
    """Both programs until each has its outcome, with the scenario's restarts."""
    network.hurried = False

    def play(party):
        action, kind = SCENARIOS[scenario].get(party.name, (None, None))
        with unplugged(party, zenon) if action == "unplug" else nullcontext():
            outcome = run_program(party, deadline)
        require((outcome is None) == (action == "kill"), f"The {party.name}'s program outlived the scenario's kill")
        if outcome is None:
            note("PROGRAM_KILLED", party=party.name, at=kind)
            party.bitcoin.cut_power()
            zenon.cut_power(party)
            if scenario in RECLAIMED:
                # Nobody can complete the payout now. What is left is to wait for blocks.
                network.hurried = True
            if scenario == "refund":
                # The depositor's program goes on while its node is away.
                depositor.bitcoin.cut_power()
                wait([deposit])
            outcome = run_program(party, deadline, "--resume")
        return outcome

    deposit, payout = pool.submit(play, depositor), pool.submit(play, counterparty)
    wait([deposit])
    if deposit.exception() or deposit.result()["status"] != "claimed":
        # The counterparty waits half a day for the lock to expire. That can happen in any scenario, if blocks come
        # too fast for the payout or the depositor's program fails.
        skipped, seconds = zenon.skip(network.terms.lock_seconds), 240 * network.poll_seconds
        if scenario in RECLAIMED and not skipped:
            # The scenario has a lock that expires while the run goes on.
            seconds += network.terms.lock_seconds
        if (deposit.exception() or not skipped) and wait([payout], timeout=seconds).not_done:
            # It waits for that half a day, or for something that only the depositor can do.
            counterparty.end_program()
            wait([payout])
    outcomes = {"depositor": deposit.result(), "counterparty": payout.result()}
    network.hurried = True
    return outcomes


def rising(fee, limit):
    """The fees that a transaction pays one after the other, for as long as blocks leave it out."""
    fees = [fee]
    while fees[-1] < limit:
        fees.append(min(2 * fees[-1], limit))
    return fees


def payout_offers(terms):
    """The fees that the payout can offer while its node expects no more than the agreed rate: twice the last one with
    each block that leaves it out, and with so many blocks left before one that can hold the refund at least its share
    of the vault. A program can send it for the first time with any number of blocks left after a restart."""
    offers = set()
    for start in range(1, REFUND_DELAY):
        fee = 0
        for left in range(start, 0, -1):
            limit = terms.fee_limit if left > 1 else terms.last_fee
            fee = min(max(2 * fee, terms.first_payout_fee, terms.payout_floor(left)), limit)
            offers.add(fee)
    return sorted(offers)


def check_bitcoin(network, until, scenario, gains, depositor, counterparty):
    """Every sat is where the two outcomes say, by the third operator's chain and by both parties' own wallets."""
    paid_out, terms = scenario not in RECLAIMED, network.terms
    require((depositor["status"], counterparty["status"]) ==
            (("claimed", "paid") if paid_out else ("refunded", "reclaimed")), "The swap ended in another way")
    require(counterparty.get("reason") == RECLAIMED.get(scenario), "The counterparty gave up for another reason")
    last = counterparty if paid_out else depositor
    # The third operator's node may hear of the block later than the party's own.
    until(lambda: network.rpc.call("getblockcount") >= last["height"], "The network's chain lacks the last payment")
    require(network.rpc.call("getblockhash", last["height"]) == last["block"] and
            last["txid"] in network.rpc.call("getblock", last["block"], 1)["tx"],
            "The network has the last payment in another block")
    # The funding takes the rest of the depositor's coin as its fee.
    paid = -gains["depositor"] - (terms.vault_sats if paid_out else 0) - (COINS["depositor"] - terms.vault_sats)
    require(paid in ((0,) if paid_out else network.possible_fees(terms.first_refund_fee)),
            "The depositor's wallet holds another amount")
    require(gains["counterparty"] == (terms.vault_sats - counterparty["fee"] if paid_out else 0),
            "The counterparty's wallet holds another amount")
    if paid_out:
        require(depositor["txid"] == counterparty["txid"], "The parties saw different payouts")
        require(counterparty["fee"] in network.possible_payouts(), "The payout confirmed with another fee")


def give_back(network, party):
    """Sends all that is left in the party's wallet to the purse, and sees it reach the third operator's node. That
    includes a coin that no block holds yet: Signet can stand still for longer than a run, and the wallet ends with
    the run. Returns the payment, if there is one."""
    # A run can fail before the counterparty's program has made its wallet.
    wallets = {wallet["name"] for wallet in party.call("listwalletdir")["wallets"]}
    coins = party.call("listunspent", 0, wallet=party.name) if party.name in wallets else []
    if coins:
        # Bitcoin Core's wallet refuses `sendall` below 1 sat/vB, and it leaves out such a coin unless told otherwise.
        txid = party.call("sendall", [network.purse.address], None, "unset", max(1, network.feerate),
                          {"inputs": [{"txid": coin["txid"], "vout": coin["vout"]} for coin in coins]},
                          wallet=party.name)["txid"]
        wait_until(lambda: network.rpc.call("gettxout", txid, 0, True), time.monotonic() + 300, network.poll_seconds,
                   f"The {party.name}'s coins did not come back")
        note("RETURNED", party=party.name, txid=txid)
        return txid
    return None


def run_swap(network, signer, bitcoind, zenon, scenario):
    """One swap, from the parties' empty wallets to the return of the BTC that is left in them."""
    deadline = time.monotonic() + network.timeout_seconds

    def until(condition, reason):
        wait_until(condition, deadline, network.poll_seconds, reason)

    with operators(network, signer, bitcoind, zenon, SCENARIOS[scenario]) as parties, ThreadPoolExecutor() as pool:
        blocks = pool.submit(network.run)
        try:
            depositor = parties[0]
            network.purse.pay({depositor.address(): COINS["depositor"]})
            until(lambda: depositor.balance() == COINS["depositor"], "The depositor's node did not see its coin")
            outcomes = run_programs(network, pool, zenon, scenario, deadline, *parties)
            gains = {party.name: party.balance() - COINS.get(party.name, 0) for party in parties}
            check_bitcoin(network, until, scenario, gains, **outcomes)
            note("SATS_GAINED", **gains)
        except Exception as error:
            note("SWAP_FAILED", reason=str(error) or type(error).__name__)
            raise
        finally:
            network.stopped.set()
            # After a failure too: on Signet the next run needs these coins.
            returns = [pool.submit(give_back, network, party) for party in parties]
        for task in (blocks, *returns):
            task.result()
        zenon.finish(outcomes)
