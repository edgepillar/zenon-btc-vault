"""Takes one operator's part in the swap of `docs/lane-a-two-machines.md`, on a machine of its own.

The commands and files come out of the guide, in its order. What it leaves to the operators happens here: they save the
files, fill in the addresses and hand each other what the other needs. `prepare` goes as far as one machine gets alone.
`swap` does the rest, when `tests.tunnel` has joined the machines.

The amounts are those of the Signet pilots. The depositor's machine also has what belongs to neither party: the purse
that pays for the swap and, on regtest, the mining node. Once a party has signed, its program and its nodes end without
notice, and some time later the operator starts them again as the guide says.
"""

import argparse
from contextlib import ExitStack, suppress
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import threading
import time
from types import SimpleNamespace
from urllib.request import Request, urlopen

from lane_a.private_zenon import ZNN
from regtest import COIN, BitcoinRPC, RegtestError, require
from tests.lane_a_counterparty import ROOT
from tests.lane_a_operators import COINS, give_back, note
from tests.regtest_lane_a_operators import Regtest
from tests.signet_lane_a_operators import Signet
from tests.tunnel import ADDRESSES

GUIDE = (ROOT / "docs/lane-a-two-machines.md").read_text(encoding="utf-8")
BUILD, _, OWN_FILES, PILLAR_KEY, GENESIS, PUBLIC_KEY, ADDRESS, *RUN = re.findall(r"```sh\n(.*?)```", GUIDE, re.S)
RUN = dict(zip(("counterparty", "depositor"), RUN))
TERMS, PILLAR_NODE, PARTY_NODE, CONFIG = re.findall(r"```json\n(.*?)```", GUIDE, re.S)
FINGERPRINT, LISTEN = re.findall(r"`(openssl x509 .*?|\"listen\": \[.*?\])`", GUIDE)
REPOSITORY = "https://github.com/edgepillar/zenon-btc-vault"
HOME, COUNTERPARTY_ADDRESS = "/home/operator", "203.0.113.7"

MAIL_PORTS = {"depositor": 9_738, "counterparty": 9_739}
RPC_PORTS = {"signet": 38_332, "regtest": 18_443}
MINER_PORT, MINER_RPC_PORT = 18_500, 18_501
# How long a party's machine is off. The counterparty's comes back first and sends the payout, which the depositor's
# has to find when it is back.
SECONDS_OFF = {"depositor": 90, "counterparty": 30}


def run(block, directory):
    """Runs a block of the guide and returns what it prints."""
    note("COMMAND", block=block)
    done = subprocess.run(["bash", "-euo", "pipefail", "-c", block], cwd=directory, stdout=subprocess.PIPE, text=True)
    require(done.returncode == 0, "A command of the guide failed")
    return done.stdout.strip()


def fill(text, *changes):
    """A file or a block of the guide with an operator's own values, each of which has its one place there."""
    for place, value in changes:
        require(text.count(place) == 1, f"The guide has {place} {text.count(place)} times")
        text = text.replace(place, value)
    return text.replace(HOME, str(Path.home()))


def terms_of(network):
    """The guide's terms, with the amounts and the fee of the Signet pilots."""
    agreed = {name: getattr(network.terms, name) for name in ("bitcoin_genesis", "vault_sats", "feerate")}
    return json.dumps({**json.loads(TERMS), **agreed}, indent=2)


def genesis_command(accounts):
    return fill(GENESIS, *((f"--{name} z1…", f"--{name} {account}") for name, account in accounts.items()))


def pillar_node(account, password):
    return fill(PILLAR_NODE, ("z1…", account), ("the content of pillar.password", password))


def party_node(party, seeder):
    host = "127.0.0.1" if party == "counterparty" else ADDRESSES["counterparty"]
    return fill(PARTY_NODE, ("PUBLIC_KEY", seeder), (COUNTERPARTY_ADDRESS, host))


def configuration(party, network):
    peer = f'"peer": ["{COUNTERPARTY_ADDRESS}", 9737]'
    own = LISTEN if party == "counterparty" else peer.replace(COUNTERPARTY_ADDRESS, ADDRESSES["counterparty"])
    return fill(CONFIG, (peer, own), ("38332", str(RPC_PORTS[network.chain])),
                ("signet/.cookie", f"{network.chain}/.cookie"),
                ('"tls": {', f'"bitcoin_peers": {network.bitcoin_peers},\n  "tls": {{'))


def until(look, seconds, reason):
    """What `look` finds. An error means that it is not there yet."""
    deadline = time.monotonic() + seconds
    while True:
        with suppress(OSError, RegtestError):
            found = look()
            if found:
                return found
        require(time.monotonic() < deadline, reason)
        time.sleep(1)


def prepare(party, work, card):
    """Builds the programs and makes the operator's own files. What the other operator needs of them goes on `card`."""
    run(BUILD.replace(REPOSITORY, shlex.quote(str(ROOT))), work)
    clone = work / "zenon-btc-vault"
    accounts = {party: run(OWN_FILES, clone)}
    if party == "counterparty":
        accounts["pillar"] = run(PILLAR_KEY, clone)
    (card / "accounts.json").write_text(json.dumps(accounts))
    shutil.copy(Path.home() / "lane-a/tls.pem", card)


class Machine:
    """One operator's machine: its files, and what runs on it."""

    def __init__(self, party, network, work):
        self.party, self.network, self.work, self.clone = party, network, work, work / "zenon-btc-vault"
        self.other, = set(ADDRESSES) - {party}
        self.files, self.running = Path.home() / "lane-a", {}
        self._deadline = time.monotonic() + network.timeout_seconds
        datadir, rpc_port = Path.home() / ".bitcoin", RPC_PORTS[network.chain]
        datadir.mkdir(exist_ok=True)
        self.rpc = BitcoinRPC(rpc_port, datadir / network.chain / ".cookie")
        self.rpc.name = party
        miner = "127.0.0.1" if party == "depositor" else ADDRESSES["depositor"]
        self.nodes = {
            "bitcoind": shlex.join(["bitcoind", f"-{network.chain}", f"-datadir={datadir}", f"-rpcport={rpc_port}",
                                    "-printtoconsole=0", *network.party_options(miner)]),
            **{name: re.search(rf"`(~/lane-a/bin/znnd\s--config\s~/lane-a/{name}\.json)`", GUIDE)[1].replace("\n", " ")
               for name in ("znnd", "pillar")}}
        self.mail = work / "mail"
        self.mail.mkdir()

    def time_left(self):
        return self._deadline - time.monotonic()

    def write(self, name, text):
        (self.files / name).write_text(text, encoding="utf-8")

    def start(self, name, command, output=None):
        """Starts a program that runs until the machine is done or loses its power."""
        note("START", command=command)
        with open(self.work / f"{name}.log", "ab") as log:
            self.running[name] = subprocess.Popen(["bash", "-c", f"exec {command}"], cwd=self.clone, text=True,
                                                  stdin=subprocess.DEVNULL, stdout=output or log, stderr=log)
        return self.running[name]

    def stop(self):
        for process in self.running.values():
            process.terminate()
        for process in self.running.values():
            with suppress(subprocess.TimeoutExpired):
                process.wait(60)

    def give(self, name, text):
        """Puts a file where the other operator can fetch it."""
        (self.mail / "part").write_text(text, encoding="utf-8")
        (self.mail / "part").rename(self.mail / name)

    def take(self, name, seconds=300):
        """Fetches a file that the other operator has put there."""
        url = f"http://{ADDRESSES[self.other]}:{MAIL_PORTS[self.other]}/{name}"
        return until(lambda: urlopen(url, timeout=10).read().decode("utf-8"), seconds,
                     f"The {self.other} did not give its {name}")

    def start_nodes(self):
        for name in ("znnd", "bitcoind"):
            self.start(name, self.nodes[name])
        until(lambda: self.rpc.call("getblockchaininfo"), 600, "The Bitcoin node is not ready")

    def sats(self):
        """The confirmed sats in the party's wallet."""
        return int(self.rpc.call("getbalances", wallet=self.party)["mine"]["trusted"] * COIN)

    def znn(self, account):
        """The ZNN of an account, by the party's own node."""
        request = {"jsonrpc": "2.0", "id": 1, "method": "ledger.getAccountInfoByAddress", "params": [account]}
        node = json.loads((self.files / "znnd.json").read_text(encoding="utf-8"))["RPC"]
        with urlopen(Request(f"http://127.0.0.1:{node['HTTPPort']}", json.dumps(request).encode(),
                             {"Content-Type": "application/json"}), timeout=10) as answer:
            held = json.load(answer)["result"]["balanceInfoMap"].get(ZNN)
        return held["balance"] if held else "0"

    def swap(self):
        """Runs the party's program to its outcome, through a loss of power after the party has signed."""
        log, command = self.files / "swap.log", RUN[self.party]
        log.touch()
        self.running["tail"] = subprocess.Popen(["tail", "-n", "+1", "-F", str(log)])

        def logged(event):
            return f" {event} " in log.read_text(encoding="utf-8")

        def play(command, *events):
            """Starts the program, and waits until it has ended or has logged one of the events."""
            program = self.start("program", command, subprocess.PIPE)
            until(lambda: program.poll() is not None or any(map(logged, events)), self.time_left(),
                  "The swap took too long")
            return program
        # Without a payout the counterparty would wait for half a day.
        program = play(command, "SIGNED", "WAITING_TO_RECLAIM")
        if program.poll() is None and logged("SIGNED"):
            for name in ("program", "znnd", "bitcoind"):
                self.running[name].kill()
                self.running[name].wait()
            note("MACHINE_OFF", party=self.party, seconds=SECONDS_OFF[self.party])
            time.sleep(SECONDS_OFF[self.party])
            self.start_nodes()
            program = play(fill(command, (" 2>>", " --resume 2>>")), "WAITING_TO_RECLAIM")
        require(program.poll() == 0, "The program has no outcome")
        outcome = json.loads(program.stdout.read())
        self.write("outcome.json", json.dumps(outcome))
        note("OUTCOME", party=self.party, **outcome)
        return outcome


def take_part(machine, own_card, card):
    """One operator's way through the guide, from the exchange of the certificates to the outcome."""
    party, network, files = machine.party, machine.network, machine.files
    accounts = {name: account for of in (own_card, card) for name, account in
                json.loads((of / "accounts.json").read_text(encoding="utf-8")).items()}
    shutil.copy(card / "tls.pem", files / "peer.pem")
    note("CERTIFICATES", own=run(FINGERPRINT.replace("peer.pem", "tls.pem"), machine.clone),
         peer=run(FINGERPRINT, machine.clone))
    machine.write("terms.json", terms_of(network))

    if party == "counterparty":
        run(genesis_command(accounts), machine.clone)
        password = (files / "pillar.password").read_text(encoding="ascii").strip()
        machine.write("pillar.json", pillar_node(accounts["pillar"], password))
        machine.start("pillar", machine.nodes["pillar"])
        seeder = until(lambda: run(PUBLIC_KEY, machine.clone), 60, "The pillar's node gives no public key")
        machine.give("genesis.json", (files / "genesis.json").read_text(encoding="utf-8"))
        machine.give("seeder", seeder)
    else:
        machine.write("genesis.json", machine.take("genesis.json"))
        seeder = machine.take("seeder")
        if network.chain == "regtest":
            (machine.work / "miner").mkdir()
            both = SimpleNamespace(runner=ADDRESSES[party], address=ADDRESSES[machine.other])
            machine.start("miner", shlex.join([
                "bitcoind", "-regtest", f"-datadir={machine.work}/miner", f"-rpcport={MINER_RPC_PORT}",
                "-printtoconsole=0", "-listenonion=0", "-disablewallet=1", *network.outsider_options(both)]))
    machine.write("znnd.json", party_node(party, seeder))
    machine.write("config.json", configuration(party, network))
    machine.start_nodes()

    if party == "depositor":
        miner = BitcoinRPC(MINER_RPC_PORT, machine.work / "miner/regtest/.cookie")
        network.open(miner if network.chain == "regtest" else machine.rpc)
        threading.Thread(target=network.run, daemon=True).start()
        machine.take("ready", machine.time_left())
        network.purse.pay({run(ADDRESS, machine.clone): COINS[party]})
        until(lambda: machine.sats() == COINS[party], machine.time_left(), "No block holds the depositor's coin")
        machine.give("purse", network.purse.address)
    else:
        network.join(machine.rpc)
        machine.give("ready", "yes")
        purse = machine.take("purse", machine.time_left())
        network.rpc, network.purse = machine.rpc, SimpleNamespace(address=purse)

    network.hurried = False
    try:
        outcome = machine.swap()
        require(outcome["status"] == ("claimed" if party == "depositor" else "paid"), "The swap ended in another way")
        expected = (0, network.terms.vault_sats - outcome.get("fee", 0))[party == "counterparty"]
        require(machine.sats() == expected, "The party's wallet holds another amount")
    finally:
        returned = give_back(network, machine.rpc)
    if party == "counterparty":
        require(outcome["fee"] in network.possible_fees(network.terms.first_payout_fee), "The payout has another fee")
        machine.give("paid", json.dumps({"txid": outcome["txid"], "returned": returned}))
        # The network needs the pillar until then.
        machine.take("claimed", 1_200)
    else:
        require(machine.znn(accounts[party]) == json.loads(TERMS)["znn_amount"], "The depositor lacks the ZNN")
        paid = json.loads(machine.take("paid"))
        require(paid["txid"] == outcome["txid"], "The parties saw different payouts")
        until(lambda: network.rpc.call("gettxout", paid["returned"], 0, True), 300,
              "The counterparty's coins did not come back")
        machine.give("claimed", outcome["zenon_unlock"])
        # The counterparty looks once a second.
        time.sleep(15)
    note("SWAPPED", party=party, sats=expected)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("step", choices=["prepare", "swap"])
    parser.add_argument("party", choices=sorted(ADDRESSES))
    parser.add_argument("work", type=Path, help="a directory for the clones and the logs")
    parser.add_argument("own_card", type=Path, help="the directory with what the other operator gets")
    parser.add_argument("card", type=Path, nargs="?", help="the directory with what the other operator gave")
    parser.add_argument("--network", choices=["regtest", "signet"], default="regtest", help="for the Bitcoin side")
    args = parser.parse_args()
    os.umask(0o077)
    # Nothing that starts from here inherits the key.
    key = os.environ.pop("LANE_A_SIGNET_FUNDING", "")
    if args.step == "prepare":
        prepare(args.party, args.work.resolve(), args.own_card)
        return
    network = Signet(None, key) if args.network == "signet" else Regtest(delay_first_fee=False, real_momentums=True)
    network.port = MINER_PORT
    with ExitStack() as stack:
        machine = Machine(args.party, network, args.work.resolve())
        stack.callback(machine.stop)
        machine.start("mail", shlex.join(["python3", "-m", "http.server", str(MAIL_PORTS[args.party]), "--bind",
                                          ADDRESSES[args.party], "--directory", str(machine.mail)]))
        take_part(machine, args.own_card, args.card)


if __name__ == "__main__":
    main()
