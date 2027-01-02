"""A small world for random swaps between the two operators' own programs.

It has a Bitcoin chain and a Zenon chain, Bitcoin nodes with mempools of their own, a price for a place in a block, and
a clock that moves only while every program waits. Each program runs in a thread, but never at the same time as
anything else, so a seed always leads to the same swap.

The world keeps the rules that a swap depends on: what a node takes into its mempool and tells its peers, what a miner
takes into a block, when the refund opens, and whom the PTLC contract pays. Keys, signatures and the texts of
transactions are invented. `tests/regtest_lane_a_shut_out.py` shows the same rules of the mempool on real nodes.
"""

from contextlib import ExitStack
from copy import copy
from dataclasses import dataclass, replace
from decimal import Decimal
from errno import ENOSPC
from functools import partial
from heapq import heapify, heappop, heappush
import json
from random import Random
import threading
from unittest.mock import Mock, patch

from lane_a.counterparty import Counterparty
from lane_a.depositor import Depositor
from lane_a.swap import (
    FEE_CHILD_VSIZE, PAYOUT_VSIZE, REFUND_VSIZE, SwapRecord, Vault, WalletUnavailable, ZenonRefusal, replace_private,
)
from lane_a.timing import ZenonLockObservation
from regtest import RegtestError
from regtest_taproot import REFUND_DELAY
from tests.lane_a_fakes import (
    DEPOSITOR_KEY, GENESIS, OUTPOINT, PAYOUT_SCRIPT, PAYOUT_TXID, POINT, PTLC_ID, REFUND_KEY, TERMS, VAULT_SCRIPT,
    ZENON_ADDRESS, FakeSigner,
)

START, FIRST_BLOCKS = 1_800_000_000, 101
# What nodes ask for at least, in sats per vB, and also for the relay of a replacement.
RELAY_FEERATE = 0.1


class Killed(BaseException):
    """The process of this program has ended."""


class Process:
    """A program in a thread of its own. It hands over when it sleeps, and nothing else happens before."""

    # The one that runs now, or None while the world acts by itself.
    current = None

    def __init__(self, world, main):
        self.world, self.main = world, main
        self.turn, self.rest = threading.Semaphore(0), threading.Semaphore(0)
        self.alive, self.killed, self.outcome, self.error = True, False, None, None
        # The process whose server answers in this thread, which its peer's request has come in with.
        self.server = None
        threading.Thread(target=self.body, daemon=True).start()
        world.at(0, self.go)

    def body(self):
        self.turn.acquire()
        try:
            if not self.killed:
                self.outcome = self.main()
        except Killed:
            pass
        except BaseException as error:
            self.error = error
        self.alive = False
        self.rest.release()

    def go(self):
        if self.alive:
            before, Process.current = Process.current, self
            self.turn.release()
            self.rest.acquire()
            Process.current = before

    def sleep(self, seconds):
        # The end of the one that asks does not stop the server's work.
        if not (self.killed and self.server):
            self.world.at(seconds, self.go)
            self.rest.release()
            self.turn.acquire()
        if self.server is None and self.killed or self.server is not None and (
                self.server.killed or not self.server.alive):
            raise Killed

    def kill(self):
        if self.alive:
            self.killed = True
            self.go()


class Turns:
    """The lock that a program's threads take in turns. Nobody can wait for a real one here, where only one thread runs
    at a time."""

    def __init__(self):
        self.owner, self.depth = None, 0

    def __enter__(self):
        process = Process.current
        while self.owner not in (None, process):
            if process.killed:
                raise Killed
            process.sleep(0.01)
        self.owner, self.depth = process, self.depth + 1

    def __exit__(self, *_):
        self.depth -= 1
        if not self.depth:
            self.owner = None


@dataclass(frozen=True)
class Spend:
    """A transaction that spends the vault, and the child that pays for it if it has one."""

    txids: tuple
    fees: tuple
    sizes: tuple

    @property
    def is_refund(self):
        return self.txids[0] != PAYOUT_TXID


def payout(child, fee, size=FEE_CHILD_VSIZE):
    return Spend((PAYOUT_TXID, child), (0, fee), (PAYOUT_VSIZE, size))


def find_in(blocks, txid):
    """The height of the block that holds a transaction, or None."""
    return next((height for height, block in enumerate(blocks[FIRST_BLOCKS:], FIRST_BLOCKS) if txid in block["tx"]),
                None)


def spender_in(blocks):
    """The transaction that has spent the vault in a block."""
    return next((txid for block in blocks[FIRST_BLOCKS:] for txid in block["tx"]
                 if txid == PAYOUT_TXID or txid.startswith("refund")), None)


class BitcoinNode:
    """The chain that all nodes share, and a mempool of its own with at most one transaction that spends the vault. A
    node that has lost its network still shows the chain of that time."""

    def __init__(self, world, name):
        self.world, self.name, self.peers, self.up = world, name, [], True
        # The blocks that it has since it was cut off from the network, and when that was.
        self.kept, self.cut_at = None, None
        # The block that it has in the place of the chain's last one, since it came first there.
        self.rival = None
        self.told = set()
        # The height from which each of its two fee estimators tells a rate. It has run for long.
        self.tells_from = {"block_policy": 0, "mempool_policy": 0}
        self.forget()

    def crash(self):
        """It stops at once. It writes what it has learned from past blocks only once an hour, and that can be lost."""
        self.forget()
        self.learn(lost=self.world.random.random() < 0.3)

    def learn(self, *, lost=False):
        """After a start Bitcoin Core tells nothing from its mempool until it has seen six blocks. For the other
        estimator we take the worst: once it has lost its file, it learns nothing more in the time of a swap."""
        self.tells_from["mempool_policy"] = self.world.height + 6
        if lost:
            self.tells_from["block_policy"] = self.world.height + 1_000

    def forget(self):
        """Its mempool is empty, and its peers take it for a node that they have not met."""
        self.spend, self.funding, self.deltas, self.refused = None, False, {}, set()
        self.meet_again()

    def meet_again(self):
        self.told = set()
        # Since when it has kept what it heard. Peers tell a node about a transaction only once.
        self.knows_since = self.world.now
        for peer in self.peers:
            peer.told = {entry for entry in peer.told if entry[0] != self.name}

    def cut_off(self, seconds):
        """It runs on without a connection, and hears of nothing until it has one again."""
        if self.kept is None:
            self.kept, self.cut_at, self.rival = list(self.blocks), self.world.now, None
            self.world.at(seconds, self.rejoin)

    def rejoin(self):
        self.kept = None
        self.refused.clear()
        self.funding = self.funding and self.funded_at() is None
        if self.funded_at() is None or self.spender() is not None:
            self.spend = None
        self.meet_again()

    @property
    def blocks(self):
        if self.rival is not None:
            return [*self.world.blocks[:-1], self.rival]
        return self.world.blocks if self.kept is None else self.kept

    @property
    def height(self):
        return len(self.blocks) - 1

    def funded_at(self):
        return find_in(self.blocks, OUTPOINT["txid"])

    def spender(self):
        return spender_in(self.blocks)

    def recover(self):
        self.up, self.knows_since = True, self.world.now
        self.learn()

    # What it takes, and whom it tells.

    def measure(self, spend):
        """The fee in the node's own eyes, and the best rate that a miner can get for it."""
        fees = [fee + self.deltas.get(txid, 0) for txid, fee in zip(spend.txids, spend.fees)]
        return sum(fees), max(fees[0] / spend.sizes[0], sum(fees) / sum(spend.sizes))

    def refusal(self, spend):
        if self.funded_at() is None or self.spender() is not None:
            return "missing inputs"
        if spend.is_refund and self.height + 1 < self.funded_at() + REFUND_DELAY:
            return "non-BIP68-final"
        fee, rate = self.measure(spend)
        if rate < max(RELAY_FEERATE, self.world.floor):
            return "mempool min fee not met"
        if self.spend is not None and self.spend.txids != spend.txids:
            known_fee, known_rate = self.measure(self.spend)
            if fee < known_fee + RELAY_FEERATE * sum(spend.sizes) or rate <= known_rate:
                return "insufficient fee"
        return None

    def offer(self, item):
        """From its own program, which can also send again what the node has."""
        if item == "funding":
            self.funding = self.funded_at() is None
        else:
            self.world.spends[item.txids] = item
            # What it has already it only tells its peers again.
            reason = None if self.spend == item else self.refusal(item)
            if reason is not None:
                raise RegtestError(reason)
            self.spend = item
        self.tell(item)

    def hear(self, item):
        """From a peer. What it has refused once it does not look at again before the next block."""
        if not self.up or self.kept is not None or item in self.refused:
            return
        if item == "funding":
            known, self.funding = self.funding, self.funded_at() is None
        else:
            known = self.spend == item
            if self.refusal(item) is not None:
                self.refused.add(item)
                return
            self.spend = item
        if not known:
            self.tell(item)

    def tell(self, item):
        for peer in self.peers if self.kept is None else ():
            if peer.up and peer.kept is None and (peer.name, item) not in self.told:
                self.told.add((peer.name, item))
                peer.told.add((self.name, item))
                self.world.at(self.world.random.uniform(0.2, 6), partial(peer.hear, item))

    # Its RPC, as far as the programs use it.

    def call(self, method, *params, wallet=False):
        self.reach()
        return getattr(self, method)(*params)

    def batch(self, *calls):
        self.reach()
        answers = []
        for method, *params in calls:
            try:
                answers.append(getattr(self, method)(*params))
            except RegtestError as error:
                answers.append(error)
        return answers

    def reach(self):
        self.world.linger()
        if not self.up:
            raise OSError("The Bitcoin node is down")
        self.world.surprise()

    def getblockcount(self):
        return self.height

    def getblockhash(self, height):
        return GENESIS if height == 0 else self.blocks[height]["hash"]

    def getbestblockhash(self):
        return self.blocks[-1]["hash"]

    def getpeerinfo(self):
        """It notices only late that its connections are dead."""
        silent = 0 if self.kept is None else self.world.now - self.cut_at
        return [{"inbound": False, "lastrecv": self.world.clock() - silent, "synced_headers": self.height}
                for peer in self.peers if peer.up]

    def getblockheader(self, name):
        """A node also knows the blocks that a longer chain has dropped."""
        height, block = self.world.known[name]
        ours = height <= self.height and self.blocks[height] is block
        confirmations = self.height - height + 1 if ours else -1
        return {**block, "height": height, "confirmations": confirmations}

    def getblock(self, name, verbosity):
        return self.world.known[name][1]

    def gettxout(self, txid, vout, with_mempool):
        height = self.funded_at()
        if height is None or self.spender() is not None or with_mempool and self.spend is not None:
            return None
        return {"bestblock": self.getbestblockhash(), "confirmations": self.height - height + 1,
                "value": Decimal(TERMS.vault_sats) / 100_000_000, "scriptPubKey": {"hex": VAULT_SCRIPT}}

    def getmempoolentry(self, txid):
        if self.spend is None or txid not in self.spend.txids:
            raise RegtestError("getmempoolentry: RPC error -5")
        return {}

    def getrawtransaction(self, txid, verbose, block=None):
        assert verbose is False, "The programs need the transaction itself"
        if block is None:
            self.getmempoolentry(txid)
        elif txid not in self.getblock(block, 1)["tx"]:
            raise RegtestError("getrawtransaction: RPC error -5")
        return f"raw-{txid}"

    def walletcreatefundedpsbt(self, inputs, outputs, locktime, options, bip32derivs):
        self.world.funding_rate = options["fee_rate"]
        return {"psbt": "psbt"}

    def walletprocesspsbt(self, *_):
        return {"complete": True, "hex": "raw-funding"}

    def decoderawtransaction(self, raw):
        if raw != "raw-funding":
            return {"txid": raw[len("raw-"):]}
        return {"txid": OUTPOINT["txid"], "vout": [{"n": OUTPOINT["vout"], "value": TERMS.vault_sats / 100_000_000,
                                                    "scriptPubKey": {"address": "the-vault"}}]}

    def sendrawtransaction(self, raw, maxfeerate=None):
        txid = raw[len("raw-"):]
        self.offer("funding" if txid == "funding" else Spend((txid,), (self.world.refund_fees[txid],), (REFUND_VSIZE,)))
        return txid

    def getprioritisedtransactions(self):
        return {txid: {"fee_delta": delta} for txid, delta in self.deltas.items()}

    def prioritisetransaction(self, txid, _, sats):
        self.deltas[txid] = self.deltas.get(txid, 0) + sats

    def getnewaddress(self, *_):
        return "an-address"

    def decodescript(self, script):
        return {"address": "an-address"}

    def getaddressinfo(self, address):
        return {"ismine": True}

    def validateaddress(self, address):
        return {"scriptPubKey": PAYOUT_SCRIPT}

    def estimatesmartfee(self, blocks, mode="economical", options=None):
        """The estimator that looks at past blocks learns of a jump of the price after five blocks, and of a fall after
        twenty. The one that looks at the mempool knows the price, but not in the minute after a block that has emptied
        the mempool. Unless a program asks for one of them, the node gives the lower answer."""
        world = self.world
        if not world.estimates:
            return {"blocks": 0, "errors": ["Insufficient data or no feerate found"]}
        emptied = world.now < world.blocks[-1]["arrived"] + 60 and not world.floor
        known = {"block_policy": max(world.past_prices[-20:-4]),
                 "mempool_policy": RELAY_FEERATE if emptied else world.price}
        asked = (options or {}).get("fee_rate_estimator")
        rates = [rate for name, rate in known.items()
                 if asked in (None, name) and world.height >= self.tells_from[name]]
        if not rates:
            return {"blocks": 0, "errors": ["Insufficient data or no feerate found"]}
        return {"blocks": blocks, "feerate": Decimal(str(round(min(rates), 3))) / 100_000}


class Contract:
    """The PTLC contract, on a chain with a Momentum every ten seconds, and who has the ZNN."""

    def __init__(self, world):
        self.world, self.holder, self.expiry, self.locked_at, self.closed_at = world, "counterparty", None, None, None
        # Whether a call that makes the lock is on its way.
        self.creating = False
        # When the chain ends that a node shows without its network.
        self.ends = None

    @property
    def timestamp(self):
        return int(self.world.now if self.ends is None else self.ends) // 10 * 10

    @property
    def height(self):
        return (self.timestamp - START) // 10 + 1_000

    def create(self, expiry):
        self.creating = False
        if self.holder == "counterparty" and self.expiry is None and self.timestamp < expiry:
            self.holder, self.expiry, self.locked_at = "lock", expiry, self.height

    def unlock(self):
        if self.holder == "lock" and self.timestamp < self.expiry:
            self.holder, self.closed_at = "depositor", self.height

    def reclaim(self):
        if self.holder == "lock" and self.timestamp >= self.expiry:
            self.holder, self.closed_at = "counterparty", self.height

    def reorganize(self):
        """A longer chain lacks the call that closed the lock, or the one that made it, if that is no older than thirty
        Momentums. A lock mostly comes back in a later one."""
        if self.closed_at is not None and self.height - self.closed_at < 30:
            self.holder, self.closed_at = "lock", None
        elif self.holder == "lock" and self.height - self.locked_at < 30:
            expiry, nature = self.expiry, self.world.nature
            self.holder, self.expiry, self.locked_at = "counterparty", None, None
            self.world.notes.append((self.world.now, "a longer Zenon chain lacks the lock"))
            if nature.random() < 0.8:
                self.creating = True
                self.world.at(nature.uniform(10, 900), partial(self.create, expiry))


class Account:
    """A party's Zenon wallet with the party's own node. A node that has lost its network still shows the chain of that
    time, and the wallet's calls wait there until it is back."""

    address = ZENON_ADDRESS

    def __init__(self, world):
        self.world, self.up, self.kept, self.back_at = world, True, None, 0

    @property
    def contract(self):
        return self.world.contract if self.kept is None else self.kept

    def cut_off(self, seconds):
        if self.kept is None:
            self.kept, self.back_at = copy(self.world.contract), self.world.now + seconds
            self.kept.ends = self.world.now
            self.world.at(seconds, partial(setattr, self, "kept", None))

    def send(self, call):
        """A call to the contract, which the wallet waits for. It does not wait for more than a minute."""
        wait = 0 if self.kept is None else self.back_at - self.world.now
        self.world.at(wait + 10, call)
        if wait > 60:
            Process.current.sleep(60)
            raise WalletUnavailable("The Zenon node sees no new Momentum")
        Process.current.sleep(wait + self.world.random.uniform(12, 25))
        self.require_node()

    def require_node(self):
        self.world.linger()
        if not self.up:
            raise WalletUnavailable("The Zenon node is down")

    def act(self, call, holder):
        """Makes a call to the contract unless its result is there. The call goes on if the wallet is killed."""
        self.require_node()
        if self.contract.closed_at is None or self.contract.holder != holder:
            self.send(call)
        if self.contract.holder != holder or self.contract.expiry is None:
            raise ZenonRefusal("The Zenon wallet refused the call")
        return f"{holder}-block"

    def timestamp(self):
        self.require_node()
        return self.contract.timestamp

    def plasma(self):
        self.require_node()
        return 220_500, 73_500

    def balance(self, token):
        self.require_node()
        return int(TERMS.znn_amount) if self.contract.holder == "counterparty" else 0

    def observe(self, ptlc_id):
        self.require_node()
        contract = self.contract
        lock = {"expiry": contract.expiry, "lock_sha256": "1c" * 32, "amount": TERMS.znn_amount,
                "token": TERMS.znn_token, "recipient": ZENON_ADDRESS, "point_type": 1, "point": POINT,
                "lock_height": contract.locked_at} if contract.holder == "lock" else {}
        return ZenonLockObservation(1777, f"{contract.height:064x}", contract.height, contract.timestamp, ptlc_id,
                                    **lock)

    def lock(self, *, expiry, **_):
        self.require_node()
        if self.contract.expiry is None:
            self.world.contract.creating = True
            self.send(partial(self.world.contract.create, expiry))
        return PTLC_ID

    def find_lock(self, point, confirmations):
        self.require_node()
        while self.world.contract.creating:
            Process.current.sleep(10)
        return None if self.contract.expiry is None else PTLC_ID

    def unlock(self, ptlc_id, secret):
        return self.act(self.world.contract.unlock, "depositor")

    def reclaim(self, ptlc_id):
        return self.act(self.world.contract.reclaim, "counterparty")

    def payment(self, ptlc_id):
        self.require_node()
        return "depositor-block" if self.contract.holder == "depositor" else None


class DepositorSigner(FakeSigner):
    def public_key(self):
        return {"pubkey": DEPOSITOR_KEY}


class Party:
    """One operator with a program, the nodes that belong to it and a private directory."""

    def __init__(self, world, name):
        self.world, self.name, self.state = world, name, world.directory / name
        self.state.mkdir()
        self.node, self.account = world.nodes[name], Account(world)
        self.process = self.listening = None
        self.events, self.disk_full = [], False
        # Whether a longer chain has dropped the block with which its program ended, and its operator has to look.
        self.recalled = False

    def start(self):
        self.recalled, self.process = False, Process(self.world, self.main)

    def crash(self, seconds, with_nodes):
        """The program ends at once, maybe with the party's nodes, and somebody starts it again after a while."""
        if self.running:
            if self.process is Process.current:
                # Its own thread is about to raise `Killed`.
                self.process.killed = True
            else:
                self.process.kill()
            if with_nodes:
                self.lose_bitcoin(seconds)
                self.lose_zenon(seconds)
            self.world.at(seconds, self.start)

    def lose_bitcoin(self, seconds):
        if self.node.up:
            self.node.up = False
            self.node.crash()
            self.world.at(seconds, self.node.recover)

    def lose_zenon(self, seconds):
        if self.account.up:
            self.account.up = False
            self.world.at(seconds, partial(setattr, self.account, "up", True))

    def fill_the_disk(self, seconds):
        """A program that ends because it could not write is started again when there is room."""
        self.disk_full = True

        def make_room():
            self.disk_full = False
            if self.out_of_space:
                self.start()
        self.world.at(seconds, make_room)

    @property
    def out_of_space(self):
        return self.process is not None and getattr(self.process.error, "errno", None) == ENOSPC

    @property
    def running(self):
        return self.process is not None and self.process.alive

    @property
    def over(self):
        """Whether the program has ended by itself."""
        return self.process is not None and not (
            self.process.alive or self.process.killed or self.out_of_space or self.recalled)

    def main(self):
        while not self.node.up:
            Process.current.sleep(5)
        known = (self.state / "swap.json").exists()
        record = SwapRecord(self.state, resume=known)
        config = {"state": str(self.state), "signer": "", "peer": ["host", 1], "listen": ["host", 1],
                  "bitcoin_peers": 1, "poll_seconds": self.world.poll_seconds,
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

    @property
    def status(self):
        return self.process.outcome and self.process.outcome["status"]

    def logged(self, event):
        return any(name == event for _, name, _ in self.events)


class World:
    """Everything outside the two programs."""

    def __init__(self, seed, directory):
        self.random, self.directory = Random(seed), directory
        self.terms = self.agree(TERMS)
        self.now, self.queue, self.scheduled, self.watched = START, [], 0, []
        # The rate that a place in a block costs, the least one that still fits into a mempool, and whether nodes can
        # tell what a place costs.
        self.highest_price = 0.0
        self.price, self.floor, self.estimates = 1.0, 0.0, self.random.random() < 0.7
        self.poll_seconds, self.lost_answers, self.notes = 20, 0.0, []
        # Whether a hostile depositor still keeps a request to itself.
        self.holds_back = lambda op: False
        # A program can die just before or after anything that it does with its node, its wallet, its signer or its
        # record: whose can, at which of these moments, and how many there have been.
        self.mortals, self.last_moments, self.moments = [], set(), 0
        # How many seconds it can take until somebody starts it again.
        self.downtimes = [5, 60, 600, 1_800]
        self.plan_changes(seed)
        self.blocks, self.known, self.made = [], {}, 0
        # How many blocks there were at least before one could hold the refund, while none held the payout.
        self.fewest_left = REFUND_DELAY
        # Whether a longer chain has dropped the vault.
        self.dropped_vault = False
        # When the chain first had so many blocks. A longer chain can replace a block and its time.
        self.reached = {}
        self.funding_rate = None
        # What a place in each of the last blocks cost.
        self.past_prices = []
        # All that somebody has offered, the fee of each refund, and the number of the last child.
        self.spends, self.refund_fees, self.children = {}, {}, 0
        self.nodes = {name: BitcoinNode(self, name) for name in ("depositor", "counterparty", "a", "b", "c")}
        for one, other in ("ab", "bc", "ca", ("depositor", "a"), ("depositor", "b"), ("counterparty", "b"),
                           ("counterparty", "c")):
            self.nodes[one].peers.append(self.nodes[other])
            self.nodes[other].peers.append(self.nodes[one])
        for _ in range(FIRST_BLOCKS):
            self.add_block(())
        self.contract = Contract(self)
        self.parties = {name: Party(self, name) for name in ("depositor", "counterparty")}
        self.at(self.random.expovariate(1 / 600), self.mine)

    def agree(self, terms):
        """Both outcomes can need more than one block. The guide's example asks for three over the refund."""
        return replace(
            terms, refund=replace(terms.refund, refund_confirmations=self.random.choice([1, 3])),
            disclosure=replace(terms.disclosure, payout_confirmations=self.random.choice([1, 1, 2])))

    # Time.

    def at(self, delay, action):
        self.scheduled += 1
        heappush(self.queue, (self.now + delay, self.scheduled, action))

    @property
    def hours(self):
        return (self.now - START) / 3_600

    def when(self, condition, action):
        """Does something as soon as it can, before anybody else has heard of the reason."""
        self.watched.append((condition, action))

    def run(self, finished, hours=30):
        """Lets the programs loose until `finished`. Then what still runs is stopped."""
        self.past_prices = [self.price] * 20
        self.when(lambda: self.parties["depositor"].logged("SIGNED"),
                  lambda: self.off.update(depositor=self.off["depositor"] - self.falls_behind))
        with self.surroundings():
            for party in self.parties.values():
                self.at(self.random.uniform(0, 60), party.start)
            while not finished() and self.now < START + 3_600 * hours:
                self.now, _, action = heappop(self.queue)
                action()
                for watcher in [watcher for watcher in self.watched if watcher[0]()]:
                    self.watched.remove(watcher)
                    watcher[1]()
            for party in self.parties.values():
                if party.running:
                    party.process.kill()

    def story(self):
        """What happened, for the message of a failed test."""
        lines = [(time, party.name, event, fields)
                 for party in self.parties.values() for time, event, fields in party.events]
        lines += [(block["arrived"], "block", height, [txid[:16] for txid in block["tx"]])
                  for height, block in enumerate(self.blocks) if block["tx"]]
        lines += [(time, "world", *what) for time, *what in self.notes]
        return "\n".join(f"{(time - START) / 60:7.1f} min " + " ".join(map(str, what))
                         for time, *what in sorted(lines, key=lambda line: line[0]))

    # The Bitcoin chain.

    @property
    def height(self):
        return len(self.blocks) - 1

    def add_block(self, txids):
        self.made += 1
        name = f"{self.made:064x}"
        self.reached.setdefault(len(self.blocks), self.now)
        block = {"hash": name, "tx": list(txids), "time": self.now + self.miners_clock(), "arrived": self.now,
                 "previousblockhash": self.blocks[-1]["hash"] if self.blocks else None}
        self.known[name] = len(self.blocks), block
        self.blocks.append(block)
        if self.find(PAYOUT_TXID) is None and self.funded_at() is not None:
            self.fewest_left = min(self.fewest_left, self.funded_at() + REFUND_DELAY - 1 - self.height)

    def miners_clock(self):
        """How many seconds a block's own time is off. Nodes take one that lies up to two hours ahead."""
        if not self.rough:
            return 0
        kind = self.clocks.random()
        return round(-self.clocks.expovariate(1 / 30) if kind < 0.8 else self.clocks.uniform(-600, 600) if kind < 0.95
                     else self.clocks.uniform(0, 7_000))

    def funded_at(self):
        return self.find(OUTPOINT["txid"])

    payout_txid = PAYOUT_TXID

    def btc(self):
        """Who has the vault's BTC, or None while it is unspent."""
        spender = self.spender()
        return None if spender is None else "counterparty" if spender == PAYOUT_TXID else "depositor"

    def spender(self):
        return spender_in(self.blocks)

    def find(self, txid):
        return find_in(self.blocks, txid)

    @property
    def price(self):
        return self._price

    @price.setter
    def price(self, price):
        self._price, self.highest_price = price, max(self.highest_price, price)

    def fee(self):
        """What the transaction that has the vault pays, with its child, and the most that its places ever cost."""
        spender = self.spender()
        block = self.blocks[self.find(spender)]["tx"]
        # Nodes relay a refund alone.
        spend = next((spend for txids, spend in self.spends.items() if spender in txids and set(txids) <= set(block)),
                     None)
        return (0, 0) if spend is None else (sum(spend.fees), self.highest_price * sum(spend.sizes))

    def set_price(self, price, full=False):
        """What a place costs from now on. A `full` mempool drops what pays much less."""
        self.price, self.floor = price, 0.7 * price if full else 0.0
        self.notes.append((self.now, "the price is", round(price, 1), "and the mempools are full" if full else ""))
        for node in self.nodes.values():
            if node.spend is not None and node.measure(node.spend)[1] < self.floor:
                node.spend = None

    def template(self, node):
        """What a miner takes from the mempool of this node."""
        txids = [OUTPOINT["txid"]] if node.funding and self.price <= self.funding_rate else []
        spend = node.spend
        if spend is not None and node.refusal(spend) is None:
            if sum(spend.fees) / sum(spend.sizes) >= self.price:
                txids.extend(spend.txids)
            elif spend.fees[0] / spend.sizes[0] >= self.price:
                txids.append(spend.txids[0])
        return txids

    def connected(self):
        return [node for node in self.nodes.values() if node.kept is None]

    def mine(self, again=True):
        self.past_prices.append(self.price)
        self.end_the_race(self.nature.random() < 0.5)
        miner, other = self.random.choice("abc"), self.nature.choice("abc")
        txids = self.template(self.nodes[miner])
        if again and self.races and other != miner and self.nature.random() < (0.6 if txids else 0.05):
            self.races -= bool(txids)
            # The other miner may not have heard of what this one's block holds.
            rivals = self.template(self.nodes[other]) if self.nature.random() < 0.3 else []
            self.begin_a_race(self.nodes[miner], self.nodes[other], rivals, txids)
        else:
            self.add_block(txids)
        self.tidy_up()
        if again:
            self.at(self.random.expovariate(1 / 600), self.mine)

    def tidy_up(self):
        """After a block, each mempool lets go of what the node's chain holds."""
        for node in self.connected():
            node.refused.clear()
            node.funding = node.funding and node.funded_at() is None
            if node.spender() is not None:
                node.spend = None

    def begin_a_race(self, miner, other, rivals, txids):
        """Two miners find a block at the same time. Each node has the one that reaches it first, until the next block
        decides which of them stays."""
        self.add_block(rivals)
        rival = self.blocks.pop()
        self.add_block(txids)
        for node in self.connected():
            if node is other or node is not miner and self.nature.random() < 0.5:
                node.rival = rival
        self.notes.append((self.now, "two blocks at once", [name for name, node in self.nodes.items() if node.rival]))

    def end_the_race(self, rival_wins):
        """The nodes that had the other block have its transactions in their mempools again."""
        racing = [node for node in self.connected() if node.rival is not None]
        if not racing:
            return
        losing, loser = racing, racing[0].rival
        if rival_wins:
            losing = [node for node in self.connected() if node.rival is None]
            loser, self.blocks[-1] = self.blocks[-1], loser
        for node in racing:
            node.rival = None
        spend = next((spend for txids, spend in self.spends.items() if set(txids) <= set(loser["tx"])), None)
        for node in losing:
            node.funding = node.funding or OUTPOINT["txid"] in loser["tx"]
            node.spend = node.spend or spend
        self.tidy_up()
        self.recall()

    def plan_changes(self, seed):
        """At which of the programs' questions the chain changes before the node answers. What it has told the program
        until then was of the chain before."""
        self.nature, self.questions = Random(f"nature {seed}"), 0
        self.changes = {self.nature.randrange(1, self.nature.choice([200, 600, 2_000, 6_000]))
                        for _ in range(self.nature.choice([0, 2, 6]))}
        # Whether the times in the blocks are as rough as real ones, and how many seconds each party's clock is off. The
        # depositor's can fall far behind once it has signed.
        self.clocks = Random(f"clocks {seed}")
        self.rough = self.clocks.random() < 0.5
        self.off = {name: self.clocks.choice([0, self.clocks.uniform(-100, 100)])
                    for name in ("depositor", "counterparty")}
        self.falls_behind = self.clocks.choice([0, 0, 0, self.clocks.uniform(600, 7_200)])
        # How many seconds a node takes for an answer.
        self.latency = self.nature.choice([0, 0, 0.5, 3])
        # In how many blocks that matter to the swap another one comes at the same time. More would be very bad luck.
        self.races = self.nature.choice([0, 1, 2])

    def clock(self):
        """What the machine of the program that asks takes for the time."""
        process = Process.current and (Process.current.server or Process.current)
        party = next((each for each in self.parties.values() if process is not None and each.process is process), None)
        return self.now + (0 if party is None else self.off[party.name])

    def confuse_clocks(self):
        """Now and then a party's clock is hours off when its program starts, and its operator sets it right later."""
        for name in self.off:
            if self.clocks.random() < 0.2:
                self.off[name] = self.clocks.uniform(-7_200, 7_200)
                self.at(self.clocks.uniform(60, 1_800), partial(self.off.update, {name: 0}))

    def linger(self):
        """An answer takes its time, and everything else goes on meanwhile."""
        if self.latency and Process.current is not None:
            Process.current.sleep(self.nature.expovariate(1 / self.latency))

    def surprise(self):
        """The next block comes, or a longer chain, while a program asks its node one question after another."""
        self.questions += Process.current is not None
        if self.questions not in self.changes or Process.current is None:
            return
        self.changes.remove(self.questions)
        if self.nature.random() < 0.4:
            self.reorganize()
            return
        entry = next(entry for entry in self.queue if entry[2] == self.mine)
        self.queue.remove(entry)
        heapify(self.queue)
        self.mine()

    def reorganize(self, depth=None):
        """A longer chain lacks the last blocks. Their transactions are in the mempools again, except for a refund whose
        vault is among them, since that has to wait anew. Of the payout nobody can be sure then."""
        self.end_the_race(False)
        depth = min(depth or self.nature.choice([1, 1, 2]), len(self.blocks) - FIRST_BLOCKS)
        if not depth:
            return
        self.notes.append((self.now, "a longer chain lacks the last blocks", depth))
        funded, dropped = self.funded_at(), {txid for block in self.blocks[-depth:] for txid in block["tx"]}
        del self.blocks[-depth:]
        spend = next((spend for txids, spend in self.spends.items() if set(txids) <= dropped), None)
        unfunded, kept = funded is not None and self.funded_at() is None, self.nature.random() < 0.5
        for node in self.connected():
            node.spend = node.spend or spend
            if unfunded:
                node.funding = True
                if node.spend is not None and (node.spend.is_refund or not kept):
                    node.spend = None
        for _ in range(depth + 1):
            self.mine(again=False)
        self.dropped_vault = self.dropped_vault or unfunded
        if unfunded and self.funded_at() is None:
            # Once the depositor has the ZNN, nobody raises the fee of the funding. It waits for a cheaper time.
            self.at(self.nature.uniform(600, 54_000), lambda: self.set_price(min(self.price, self.funding_rate)))
        self.recall()

    def recall(self):
        """A program ends when its transaction has its confirmations, and a longer chain can drop that block later. As
        the guide says, the operator starts it again if the transaction does not come back in the next blocks."""
        for party in self.parties.values():
            if party.over:
                self.recall_one(party)
            else:
                # It can also end just now, since it has seen the block before that was dropped.
                self.when(lambda party=party: party.over, partial(self.recall_one, party))

    def as_told(self, party):
        """Whether the vault's BTC are where the program's outcome says: with its party, or if it has lost, not."""
        return self.btc() is not None and (self.btc() == party.name) == (party.status != "lost")

    def recall_one(self, party):
        if party.recalled or party.status not in ("paid", "refunded", "lost") or self.as_told(party):
            return

        def look():
            if self.as_told(party):
                party.recalled = False
            else:
                self.notes.append((self.now, party.name, "starts again, since a longer chain has dropped its block"))
                party.start()
        party.recalled = True
        self.at(self.random.uniform(1_800, 7_200), look)

    # What the programs find in the place of their surroundings.

    def moment(self):
        """One of the moments at which the program that is at work can die."""
        if self.moments >= max(self.last_moments):
            return
        process = Process.current and (Process.current.server or Process.current)
        party = next((each for each in self.parties.values() if process is not None and each.process is process), None)
        if party not in self.mortals or not party.running or party.process.killed:
            return
        self.moments += 1
        if self.moments in self.last_moments:
            with_nodes, seconds = self.random.random() < 0.5, self.random.choice(self.downtimes)
            self.notes.append((self.now, party.name, "dies in the middle of its work", "with its nodes" * with_nodes))
            party.crash(seconds, with_nodes)
            raise Killed

    def mortal(self, target, name):
        """Has the program die before or after some of its calls of this function."""
        original = getattr(target, name)

        def call(one, *args, **options):
            self.moment()
            result = original(one, *args, **options)
            self.moment()
            return result
        return patch.object(target, name, call)

    def ask(self, address, line, tls):
        party = self.parties["counterparty"]
        if party.listening is None or self.holds_back(json.loads(line)["op"]):
            raise OSError("Connection refused")
        process = Process.current
        process.server = party.process
        try:
            response, _ = party.listening.respond(line)
        except Killed:
            raise OSError("Connection reset") from None
        finally:
            process.server = None
            if process.killed:
                raise Killed
        if self.random.random() < self.lost_answers:
            raise OSError("The answer got lost")
        return response

    def sign_refund(self, rpc, outpoint, address, sats):
        txid = f"refund-{TERMS.vault_sats - sats}-{len(self.refund_fees)}"
        self.refund_fees[txid] = TERMS.vault_sats - sats
        return f"raw-{txid}"

    def sign_child(self, rpc, payout_raw, address, fee, **_):
        self.children += 1
        return f"raw-child-{fee}-{self.children}"

    def write(self, path, text):
        if any(party.disk_full and path.is_relative_to(party.state) for party in self.parties.values()):
            raise OSError(ENOSPC, "No space left on device")
        replace_private(path, text)

    def surroundings(self):
        """Puts the world in the place of nodes, wallets, signers, network and clock."""
        stack = ExitStack()

        def log(party, event, **fields):
            self.parties[party].events.append((self.now, event, fields))
        for target, value in {
            "lane_a.depositor.connect": lambda *_: self.parties["depositor"].node,
            "lane_a.counterparty.connect": lambda *_: self.parties["counterparty"].node,
            "lane_a.depositor.open_wallet": Mock(), "lane_a.counterparty.open_wallet": Mock(),
            "lane_a.depositor.PinnedTls": Mock(), "lane_a.counterparty.PinnedTls": Mock(),
            "lane_a.depositor.SignerProcess": lambda *_: DepositorSigner(self.parties["depositor"].state),
            "lane_a.counterparty.SignerProcess": lambda *_: FakeSigner(self.parties["counterparty"].state),
            "lane_a.depositor.log": log, "lane_a.counterparty.log": log, "lane_a.swap.log": log,
            "lane_a.depositor.request_peer": self.ask, "lane_a.depositor.sign_refund": self.sign_refund,
            "lane_a.depositor.public_key": lambda *_: REFUND_KEY, "lane_a.depositor.vault_descriptor": Mock(),
            "lane_a.depositor.import_vault_descriptor": Mock(),
            "lane_a.swap.Vault.derive": Mock(return_value=Vault("the-vault", VAULT_SCRIPT)),
            "lane_a.counterparty.sign_fee_child": self.sign_child,
            "lane_a.counterparty.submit_release_package":
                lambda rpc, payout_raw, child, fee: rpc.call("offer", payout(child[len("raw-"):], fee)),
            "time.sleep": lambda seconds: Process.current.sleep(seconds), "time.time": self.clock,
            "time.monotonic": lambda: self.now,
            "lane_a.swap.replace_private": self.write,
            # Nothing here outlives the test.
            "os.fsync": Mock(),
        }.items():
            stack.enter_context(patch(target, value))
        if self.last_moments:
            for target, names in (
                (BitcoinNode, ["call", "batch"]), (SwapRecord, ["update"]), (FakeSigner, ["__call__"]),
                (Account, ["timestamp", "balance", "plasma", "observe", "lock", "find_lock", "unlock", "reclaim"]),
            ):
                for name in names:
                    stack.enter_context(self.mortal(target, name))
        return stack
