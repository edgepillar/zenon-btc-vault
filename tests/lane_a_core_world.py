"""The world of `tests.lane_a_world` with real Bitcoin Core nodes and real signers.

There the rules of a mempool and of a block are ours, and keys and signatures are invented. Here three nodes of Bitcoin
Core say what they take: each party's own, and one outside that makes the blocks. They have no connections. The world
carries transactions and blocks from one to the other, so that it can lose them, and it sets the nodes' clocks. Only
the price of a place is still the world's, since regtest has no market: a block takes what pays that much, and the
nodes' estimates follow it. The Zenon chain is the other world's too.
"""

from contextlib import ExitStack
from dataclasses import replace
from functools import partial
from http.client import HTTPConnection, HTTPException
import json
from random import Random
import shutil
import signal
import socket
import struct
import subprocess
import time
from unittest.mock import Mock, patch

from lane_a.counterparty import Counterparty
from lane_a.depositor import Depositor
from lane_a.signer import SignerProcess
from lane_a.swap import KeyMissing, OwnNode, SwapRecord, payout_transaction, transaction_id
from lane_a.timing import ZenonLockObservation
from regtest import COIN, RegtestError, require
from regtest_taproot import REFUND_DELAY
from tests.lane_a_fakes import PAYOUT_TXID, TERMS
from tests.lane_a_world import START, Account, BitcoinNode, Contract, Party, Process, Turns, World
from withdrawal_authorization import REGTEST_GENESIS

CORE_TERMS = replace(TERMS, bitcoin_genesis=REGTEST_GENESIS)
ANYONE = "raw(51)"
# The chain of the template: one reward for the depositor, and the blocks that let it be spent.
TEMPLATE_BLOCKS = 101
# The world's clock replaces that of the process, but what the world does itself takes real time.
real_sleep, real_monotonic = time.sleep, time.monotonic


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class FleetingConnection(HTTPConnection):
    """Takes its port back at once. A world makes hundreds of calls in a second, and after an ordinary end a port stays
    taken for half a minute or more, until this machine has none left."""

    def close(self):
        if self.sock is not None:
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        super().close()


class PatientNode(OwnNode):
    """The programs' view of a node, but for its time limit. Many nodes share a machine here."""

    def call(self, method, *params, **options):
        return super().call(method, *params, **{"timeout": 120, **options})

    def batch(self, *calls, **options):
        return super().batch(*calls, **{"timeout": 120, **options})


class Bitcoind:
    """A node of Bitcoin Core without connections."""

    def __init__(self, bitcoind, datadir):
        self._bitcoind, self.datadir, self.process = bitcoind, datadir, None

    def start(self, now):
        """Starts it, on another port if somebody else has taken the first one meanwhile."""
        for _ in range(5):
            port = free_port()
            self.process = subprocess.Popen(
                [str(self._bitcoind), "-regtest", f"-datadir={self.datadir}", "-server", "-networkactive=0",
                 "-listen=0", "-rpcbind=127.0.0.1", "-rpcallowip=127.0.0.1", f"-rpcport={port}", "-printtoconsole=0",
                 "-persistmempool=0", f"-mocktime={int(now)}"],
                cwd=self.datadir, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            self.rpc = PatientNode(port, self.datadir / "regtest" / ".cookie")
            deadline = real_monotonic() + 60
            while self.process.poll() is None and real_monotonic() < deadline:
                try:
                    return self.rpc.call("getblockcount")
                except (OSError, RegtestError, HTTPException):
                    real_sleep(0.05)
            self.stop(signal.SIGKILL)
        raise RegtestError("Bitcoin Core does not start")

    def stop(self, how=signal.SIGTERM):
        if self.process is not None and self.process.poll() is None:
            self.process.send_signal(how)
        if self.process is not None:
            self.process.wait()


def make_template(bitcoind, directory):
    """A data directory with a chain and the depositor's wallet, which has a mature coin."""
    directory.mkdir()
    node = Bitcoind(bitcoind, directory)
    node.start(START - 600 * TEMPLATE_BLOCKS)
    try:
        node.rpc.call("createwallet", "depositor", False, False, None, None, None, True)
        address = node.rpc.call("getnewaddress", "", "bech32m", wallet="depositor")
        node.rpc.call("generatetoaddress", 1, address)
        node.rpc.call("generatetodescriptor", TEMPLATE_BLOCKS - 1, ANYONE)
    finally:
        node.stop()
    return directory


class CoreNode:
    """A node of the world. A party's program finds it in the place of its own node."""

    # The estimates are the other world's.
    estimatesmartfee, learn = BitcoinNode.estimatesmartfee, BitcoinNode.learn
    cut_off, blocks, height = BitcoinNode.cut_off, BitcoinNode.blocks, BitcoinNode.height

    def __init__(self, world, name, bitcoind, template):
        self.world, self.name, self.up = world, name, True
        self.kept, self.cut_at = None, None
        self.tells_from = {"block_policy": 0, "mempool_policy": 0}
        self.template, self.copies = template, {}
        datadir = world.directory / f"node-{name}"
        shutil.copytree(template, datadir)
        self.core = Bitcoind(bitcoind, datadir)

    @property
    def rpc(self):
        return self.core.rpc

    def call(self, method, *params, wallet=False, **options):
        self.reach()
        if method == "estimatesmartfee":
            return self.estimatesmartfee(*params)
        if method == "getpeerinfo":
            silent = 0 if self.kept is None else self.world.now - self.cut_at
            return [{"inbound": False, "lastrecv": self.world.clock() - silent, "synced_headers": self.height}]
        answer = self.rpc.call(method, *params, wallet=wallet, **options)
        if method == "sendrawtransaction":
            self.world.announce(self, [params[0]])
        elif method == "submitpackage" and answer["package_msg"] == "success":
            self.world.announce(self, params[0])
        return answer

    def batch(self, *calls, **options):
        self.reach()
        answers = self.rpc.batch(*calls, **options)
        for (method, *params), answer in zip(calls, answers):
            if method == "sendrawtransaction" and not isinstance(answer, RegtestError):
                self.world.announce(self, [params[0]])
        return answers

    reach = BitcoinNode.reach

    def crash(self):
        """It stops at once, with its mempool."""
        self.core.stop(signal.SIGKILL)
        if self.up:
            # Only its mempool is lost, and it is back at once.
            self.recover()
        elif self.copies and self.world.random.random() < 0.3:
            # Its disk is gone too. Another node has to follow the chain from its start.
            self.world.notes.append((self.world.now, self.name, "loses its node's disk"))
            shutil.rmtree(self.core.datadir)
            shutil.copytree(self.template, self.core.datadir)
            shutil.rmtree(self.core.datadir / "regtest" / "wallets")
            self.learn(lost=True)
        else:
            self.learn(lost=self.world.random.random() < 0.3)

    def recover(self):
        self.core.start(self.world.now)
        self.learn()
        self.catch_up()
        later = False
        for name in self.missing():
            # The operator can also see from the program's log that one is missing.
            if name != "depositor" and self.world.random.random() < 0.5:
                later = True
            else:
                self.restore(name)
        self.up = True
        party = self.world.parties.get(self.name)
        if later or party is not None and party.lacks_key:
            self.world.at(self.world.random.uniform(0, 1_200), self.restore_later)

    def copy_wallets(self, *names):
        for name in names:
            self.copies[name] = self.world.directory / f"{name}.dat"
            self.rpc.call("backupwallet", str(self.copies[name]), wallet=name)

    def missing(self):
        known = {wallet["name"] for wallet in self.rpc.call("listwalletdir")["wallets"]}
        return [name for name in self.copies if name not in known]

    def restore(self, name):
        self.rpc.call("restorewallet", name, str(self.copies[name]))

    def restore_later(self):
        party = self.world.parties[self.name]
        if not self.up:
            # It gets them when it is back.
            return
        for name in self.missing():
            self.world.notes.append((self.world.now, self.name, "gets its wallet back:", name))
            self.restore(name)
        # The program may have just looked for it, and ends only after that.
        self.world.when(lambda: party.lacks_key, party.start)

    def catch_up(self):
        """Gets the blocks that it lacks. A node that is killed loses those that it has not written yet."""
        for block in self.blocks[TEMPLATE_BLOCKS + 1:]:
            self.rpc.call("submitblock", block["raw"])
        require(self.rpc.call("getbestblockhash") == self.blocks[-1]["hash"], "A node is on another chain")

    def rejoin(self):
        self.kept = None
        if self.up:
            self.rpc.call("setmocktime", int(self.world.now))
            self.catch_up()

    def knows(self, txid):
        try:
            self.rpc.call("getmempoolentry", txid)
        except RegtestError:
            return False
        return True


class CoreContract(Contract):
    """The other world's contract, which also remembers the point that the lock names."""

    point = recipient = None


class CoreAccount(Account):
    """The other world's account, whose locks name what the programs have asked for."""

    def observe(self, ptlc_id):
        seen = super().observe(ptlc_id)
        return seen if seen.expiry is None else ZenonLockObservation(
            **{**seen.__dict__, "point": self.contract.point, "recipient": self.contract.recipient})

    def lock(self, *, expiry, point, recipient, **_):
        self.world.contract.point, self.world.contract.recipient = point, recipient
        return super().lock(expiry=expiry)


class TrackedSigner(SignerProcess):
    """A real signer, which the world ends with the program that it belongs to."""

    def __init__(self, *arguments):
        super().__init__(*arguments)
        for party in CoreWorld.current.parties.values():
            if party.process is not None and party.process is Process.current:
                party.signers.append(self)

    def __call__(self, op, **fields):
        # Of its own, so that the world can have a program die around it.
        return super().__call__(op, **fields)


class CoreParty(Party):
    """The other world's party, with a real signer."""

    def __init__(self, world, name):
        self.signers = []
        super().__init__(world, name)
        # The signer takes no other.
        self.state.chmod(0o700)
        self.account = CoreAccount(world)

    @property
    def lacks_key(self):
        """Whether its program has ended since its node lacked a wallet, and its operator has to restore that."""
        return self.process is not None and isinstance(self.process.error, KeyMissing)

    @property
    def over(self):
        return super().over and not self.lacks_key

    def end_signers(self):
        """A program that is killed leaves no signer behind, and with the signer goes what it kept in memory."""
        for each in self.signers:
            each._process.kill()
            each._process.wait()
        self.signers.clear()

    def main(self):
        self.end_signers()
        while not self.node.up:
            Process.current.sleep(5)
        known = (self.state / "swap.json").exists()
        record = SwapRecord(self.state, resume=known)
        config = {"state": str(self.state), "signer": str(self.world.signer), "peer": ["host", 1],
                  "listen": ["host", 1], "bitcoin_peers": 1, "poll_seconds": self.world.poll_seconds,
                  "tls": {"certificate": "", "key": "", "peer": ""}}
        try:
            if self.name == "depositor":
                return Depositor(config, self.world.terms, self.account, record).run()
            program = Counterparty(config, self.world.terms, self.account, record)
            program.lock = Turns()
            if known:
                return program.recover()
            program.check_znn()
            self.listening = program
            return program.swap()
        finally:
            self.listening = None
            record.close()
            self.end_signers()

    def noted(self, name):
        """What the party's record holds, also while its program does not run."""
        notes = self.state / "swap.json"
        return json.loads(notes.read_text(encoding="ascii")).get(name) if notes.exists() else None


class CoreWorld(World):
    """Everything outside the two programs, with real nodes."""

    current = None

    def __init__(self, seed, directory, bitcoind, signer, template):
        self.random, self.directory, self.signer = Random(seed), directory, signer
        self.terms = self.agree(CORE_TERMS)
        self.now, self.queue, self.scheduled, self.watched = START, [], 0, []
        self.highest_price = 0.0
        self.price, self.floor, self.estimates = 1.0, 0.0, self.random.random() < 0.7
        self.poll_seconds, self.lost_answers, self.notes = 60, 0.0, []
        self.holds_back = lambda op: False
        self.mortals, self.last_moments, self.moments = [], set(), 0
        self.downtimes = [5, 60, 600, 1_800]
        self.past_prices, self.fewest_left, self.made = [], REFUND_DELAY, 0
        self.plan_changes(seed)
        # Each block since the template's chain: when it came, its name, its transactions and the whole block.
        self.blocks, self.nodes = [{"arrived": START, "tx": []}] * TEMPLATE_BLOCKS, {}
        self.stack = ExitStack()
        self.stack.enter_context(patch("regtest.HTTPConnection", FleetingConnection))
        for name in ("depositor", "counterparty", "outside"):
            self.nodes[name] = CoreNode(self, name, bitcoind, template)
            self.stack.callback(self.nodes[name].core.stop, signal.SIGKILL)
        try:
            for node in self.nodes.values():
                node.core.start(self.now)
        except BaseException:
            self.stack.close()
            raise
        self.outside = self.nodes["outside"]
        self.blocks.append({"arrived": START, "tx": [], "hash": self.outside.rpc.call("getbestblockhash")})
        self.contract = CoreContract(self)
        self.parties = {name: CoreParty(self, name) for name in ("depositor", "counterparty")}
        for party in self.parties.values():
            self.stack.callback(party.end_signers)
        # When and what the guide tells each operator to copy.
        for name, event, wallets in (("depositor", "FUNDING_SENT", ("depositor-refund", "depositor")),
                                     ("counterparty", "VAULT_ACCEPTED", ("counterparty",))):
            self.when(partial(self.can_copy, name, event), partial(self.nodes[name].copy_wallets, *wallets))
        self.at(self.random.expovariate(1 / 600), self.mine)

    def __enter__(self):
        CoreWorld.current = self
        return self

    def __exit__(self, *_):
        CoreWorld.current = None
        self.stack.close()

    # What the world carries between the nodes.

    def announce(self, source, transactions):
        """A node tells its peers what it has taken. Here it has one, the node outside, which tells the others."""
        targets = [self.outside] if source is not self.outside else [
            self.nodes["depositor"], self.nodes["counterparty"]]
        for target in targets:
            self.at(self.random.uniform(0.2, 6), partial(self.carry, source, target, list(transactions)))

    def carry(self, source, target, transactions):
        if not all(node.up and node.kept is None for node in (target, source)):
            return
        last = target.rpc.call("decoderawtransaction", transactions[-1])["txid"]
        known = target.knows(last)
        try:
            if len(transactions) == 1:
                target.rpc.call("sendrawtransaction", transactions[0], 0)
            else:
                said = target.rpc.call("submitpackage", transactions, 0)
                require(said["package_msg"] == "success", said["package_msg"])
        except RegtestError as error:
            self.notes.append((self.now, target.name, "refuses", last[:8], error))
            return
        if not known and target is self.outside:
            self.announce(target, transactions)

    # The chain.

    def find(self, txid):
        """The height of the block that holds a transaction. The tests name the payout as the other world does."""
        txid = self.payout_txid if txid == PAYOUT_TXID else txid
        return next((height for height, block in enumerate(self.blocks) if txid in block["tx"]), None)

    @property
    def outpoint(self):
        return self.parties["depositor"].noted("outpoint")

    @property
    def payout_txid(self):
        script = self.parties["depositor"].noted("payout_script")
        return None if self.outpoint is None else transaction_id(
            payout_transaction(self.outpoint, self.terms.vault_sats, script))

    def funded_at(self):
        return None if self.outpoint is None else self.find(self.outpoint["txid"])

    def spender(self):
        """The transaction of a block that has spent the vault, as Core shows it."""
        outpoint = self.outpoint
        if outpoint is None or self.funded_at() is None:
            return None
        for height in range(self.funded_at(), self.height + 1):
            if len(self.blocks[height]["tx"]) < 2:
                continue
            for transaction in self.outside.rpc.call("getblock", self.blocks[height]["hash"], 2)["tx"]:
                if any((spent.get("txid"), spent.get("vout")) == (outpoint["txid"], outpoint["vout"])
                       for spent in transaction["vin"]):
                    return transaction
        return None

    def fee(self):
        """What the transaction that has the vault pays, with its child, and the most that its places ever cost."""
        spender = self.spender()
        height = self.find(spender["txid"])
        block = self.outside.rpc.call("getblock", self.blocks[height]["hash"], 2)["tx"]
        paid = [spender, *(
            each for each in block if any(spent.get("txid") == spender["txid"] for spent in each["vin"]))]
        cost = self.highest_price * sum(each["vsize"] for each in paid)
        return round(sum(each["fee"] for each in paid) * COIN), cost

    def btc(self):
        spender = self.spender()
        return None if spender is None else "counterparty" if spender["txid"] == self.payout_txid else "depositor"

    def agree(self, terms):
        """In half of the swaps the vault is as small as in the guide's example, so that it can hardly pay for a
        place."""
        terms = super().agree(terms)
        return terms if self.random.random() < 0.5 else replace(terms, vault_sats=9_000, feerate=1)

    def can_copy(self, name, event):
        return self.nodes[name].up and self.parties[name].logged(event)

    def owns(self, name):
        """Whether this party's wallet has the key of what has spent the vault."""
        node = self.nodes[name]
        if not node.up:
            node.recover()
        if node.kept is not None:
            node.rejoin()
        for missing in node.missing():
            # The swap has ended before its operator got to that.
            node.restore(missing)
        address = self.spender()["vout"][0]["scriptPubKey"]["address"]
        return node.rpc.call("getaddressinfo", address, wallet=name)["ismine"]

    def set_price(self, price, full=False):
        self.price = price
        self.notes.append((self.now, "the price is", round(price, 1)))

    def template(self):
        """What a miner takes at the present price: each transaction that pays it, with those that it needs."""
        pool, chosen = self.outside.rpc.call("getrawmempool", True), []

        def with_ancestors(txid):
            return [*(each for parent in pool[txid]["depends"] for each in with_ancestors(parent)), txid]
        for txid in sorted(pool, key=lambda each: pool[each]["ancestorcount"]):
            needs = list(dict.fromkeys(with_ancestors(txid)))
            fee = sum(pool[each]["fees"]["base"] for each in needs) * COIN
            if fee / sum(pool[each]["vsize"] for each in needs) >= self.price:
                chosen.extend(each for each in needs if each not in chosen)
        return chosen

    def mine(self, again=True):
        self.past_prices.append(self.price)
        for node in self.nodes.values():
            if node.up:
                node.rpc.call("setmocktime", int(self.now))
        chosen = self.template()
        # Each pays another script: one like a block that a longer chain has replaced would be that refused block again.
        self.made += 1
        self.outside.rpc.call("setmocktime", int(self.now) + self.miners_clock())
        name = self.outside.rpc.call("generateblock", f"raw(04{self.made:08x})", chosen)["hash"]
        self.outside.rpc.call("setmocktime", int(self.now))
        raw = self.outside.rpc.call("getblock", name, 0)
        self.blocks.append({"arrived": self.now, "hash": name, "raw": raw,
                            "tx": self.outside.rpc.call("getblock", name, 1)["tx"]})
        for node in self.nodes.values():
            if node.up and node.kept is None and node is not self.outside:
                node.rpc.call("submitblock", raw)
        if self.find(PAYOUT_TXID) is None and self.funded_at() is not None:
            self.fewest_left = min(self.fewest_left, self.funded_at() + REFUND_DELAY - 1 - self.height)
        if again:
            self.at(self.random.expovariate(1 / 600), self.mine)

    def reorganize(self, depth=None):
        if self.height <= TEMPLATE_BLOCKS:
            return
        depth = min(depth or self.random.choice([1, 1, 2]), self.height - TEMPLATE_BLOCKS)
        self.notes.append((self.now, "a longer chain lacks the last blocks", depth))
        self.outside.rpc.call("invalidateblock", self.blocks[-depth]["hash"])
        funded = self.funded_at() is not None
        del self.blocks[-depth:]
        for _ in range(depth + 1):
            self.mine(again=False)
        if funded and self.funded_at() is None:
            # Once the depositor has the ZNN, nobody raises the fee of the funding. It waits for a cheaper time.
            self.at(self.random.uniform(600, 14_400), lambda: self.set_price(1.0))
        self.recall()

    def surroundings(self):
        stack = ExitStack()

        def log(party, event, **fields):
            self.parties[party].events.append((self.now, event, fields))
        for target, value in {
            "lane_a.depositor.connect": lambda *_: self.parties["depositor"].node,
            "lane_a.counterparty.connect": lambda *_: self.parties["counterparty"].node,
            "lane_a.depositor.PinnedTls": Mock(), "lane_a.counterparty.PinnedTls": Mock(),
            "lane_a.depositor.SignerProcess": TrackedSigner, "lane_a.counterparty.SignerProcess": TrackedSigner,
            "lane_a.depositor.log": log, "lane_a.counterparty.log": log, "lane_a.swap.log": log,
            "lane_a.depositor.request_peer": self.ask,
            "time.sleep": self.sleep, "time.time": self.clock, "time.monotonic": lambda: self.now,
            "lane_a.swap.replace_private": self.write, "os.fsync": Mock(),
        }.items():
            stack.enter_context(patch(target, value))
        if self.last_moments:
            for target, names in (
                (CoreNode, ["call", "batch"]), (SwapRecord, ["update"]), (TrackedSigner, ["__call__"]),
                (CoreAccount, ["timestamp", "balance", "plasma", "observe", "lock", "find_lock", "unlock", "reclaim"]),
            ):
                for name in names:
                    stack.enter_context(self.mortal(target, name))
        return stack

    def sleep(self, seconds):
        """Programs hand over when they sleep. What the world does itself waits in real time."""
        if Process.current is None:
            real_sleep(seconds)
        else:
            Process.current.sleep(seconds)

    def story(self):
        lines = [(when, party.name, event, fields)
                 for party in self.parties.values() for when, event, fields in party.events]
        lines += [(block["arrived"], "block", height, [txid[:8] for txid in block["tx"][1:]])
                  for height, block in enumerate(self.blocks) if len(block["tx"]) > 1]
        lines += [(when, "world", *what) for when, *what in self.notes]
        return "\n".join(f"{(when - START) / 60:7.1f} min " + " ".join(map(str, what))
                         for when, *what in sorted(lines, key=lambda line: line[0]))
