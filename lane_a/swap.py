"""What the two operators' programs share.

A program sees its own Bitcoin node, its own Zenon wallet, its own signer and
its own private directory. The two programs talk only over the counterparty's
mutual TLS port. What the other side says about a chain is a hint: each
program looks it up for itself before it acts on it.
"""

from contextlib import contextmanager, suppress
from dataclasses import asdict, dataclass
import fcntl
import hashlib
from http.client import HTTPException
import json
from math import ceil
import os
from pathlib import Path
import string
import subprocess
import sys
import threading
import time

from lane_a.timing import (
    TAPROOT_DUST_SATS, DisclosureBudget, NotYet, RefundBudget, ZenonLockObservation, require_by_now,
)
from regtest import COIN, BitcoinRPC, RegtestError, RPCError, require, vault_address
from regtest_taproot import REFUND_DELAY, RELEASE_SEQUENCE, FundingBlock, vault_descriptor


# The signed payout, the fee child that spends it into one Taproot output, and
# the CSV refund, in virtual bytes.
PAYOUT_VSIZE, FEE_CHILD_VSIZE, REFUND_VSIZE = 111, 111, 129
# The largest child that nodes relay for a transaction of version 3, such as the payout.
LARGEST_CHILD_VSIZE = 1_000
MAX_WALLET_LINE = 8_192
# How many Bitcoin peers have to confirm that the party's node has the latest block, unless its configuration says
# otherwise. Nodes that are connected ping each other every two minutes.
BITCOIN_PEERS, PEER_SILENCE_SECONDS = 3, 180
# How far a party's clock may be from the newest Momentum of its Zenon node, in seconds.
ZENON_LAG_SECONDS = 120
# For how many seconds a party's nodes may lack their networks before its operator hears of it.
LONELY_SECONDS = 600
# What both parties wait for first. With a low fee that can take hours.
NO_BLOCK = "No block holds the funding yet"


@dataclass(frozen=True)
class Terms:
    """What the operators agreed on beforehand. Both programs read the same file.

    `lock_seconds` is how long the counterparty locks the ZNN, and `feerate`
    the sats per vB that both expect to confirm in time. It can be a fraction.
    """

    bitcoin_genesis: str
    zenon_chain_id: int
    vault_sats: int
    znn_amount: str
    znn_token: str
    lock_seconds: int
    feerate: float
    refund: RefundBudget
    disclosure: DisclosureBudget

    def __post_init__(self):
        require(all(type(value) is int and value > 0 for value in (
            self.zenon_chain_id, self.vault_sats, self.lock_seconds)), "The swap's terms must be positive integers")
        require(type(self.feerate) in (int, float) and 0 < self.feerate < float("inf"),
                "The feerate must be a positive number")
        # Neither party should pay for a swap that the other's checks are bound to stop.
        claim_seconds = self.disclosure.bitcoin_wait_seconds + self.disclosure.zenon_claim_seconds
        require(self.lock_seconds > max(self.refund.seconds(REFUND_DELAY), claim_seconds),
                "The agreed lock is too short for the refund or the claim")
        require(self.disclosure.funding_confirmations <= self.payout_blocks,
                "The payout could not confirm before the refund")
        # The payout's first fee is lower than the refund's.
        require(self.fee_limit >= max(self.first_refund_fee, TAPROOT_DUST_SATS),
                "The vault is too small to pay for its refund")
        # The depositor would not sign, since a payout with a large child could shut its refund out.
        require(self.signing_limit >= ceil((PAYOUT_VSIZE + LARGEST_CHILD_VSIZE) * self.feerate),
                "The vault is too small for the agreed feerate")

    @property
    def payout_blocks(self):
        """How many confirmations the funding may have when the counterparty sends the payout."""
        return REFUND_DELAY + 1 - self.disclosure.bitcoin_inclusion_blocks - self.disclosure.payout_confirmations

    @property
    def first_payout_fee(self):
        return ceil((PAYOUT_VSIZE + FEE_CHILD_VSIZE) * self.feerate)

    @property
    def first_refund_fee(self):
        return ceil(2 * REFUND_VSIZE * self.feerate)

    @property
    def fee_limit(self):
        """The most that the payout or the refund pays to get into a block. Both take their fee out of the vault."""
        return self.vault_sats // 2

    @property
    def last_fee(self):
        """All but the least output, for a party that would otherwise lose the whole vault to the other one."""
        return self.vault_sats - TAPROOT_DUST_SATS

    def payout_floor(self, blocks_left):
        """The least that the payout offers when so many blocks can still come before one that can hold the refund: a
        third of the vault for the last of them, and a third of that with each block more.

        The depositor can open the lock as soon as it sees the payout, and gains the vault if none of these blocks takes
        it. So the last one is worth a lot, also if no node knows what a place costs. The depositor could buy all other
        places in a block, or offer the vault to a miner that leaves the payout out. A block has room for some 4,500
        payouts, and a miner that takes a third of the vault now does better than one that waits for all of it, unless it
        finds more than every third block. The same holds before each block: a miner that leaves the payout out for the
        next offer gains by that only if it finds more than every third block. The largest pool found every fourth in
        December 2026. `research/lane-a-fees/waiting.py` prices what such pools would do to other schedules.

        Once the refund can come, a hostile depositor's is there, and the payout has to outbid that, whatever it pays.
        An honest depositor has opened the lock and sends none. So then there is no such share."""
        return self.vault_sats // 3 ** blocks_left if blocks_left > 0 else 0

    @property
    def signing_limit(self):
        """The most that a place for the payout with the largest child may cost when the depositor signs. The price can
        then double before such a payout keeps out a refund that costs half the vault, and it has to rise almost
        fourfold before nothing in the vault can outbid it."""
        return self.vault_sats // 4

    @classmethod
    def load(cls, path):
        values = json.loads(Path(path).read_text(encoding="ascii"))
        return cls(**{**values, "refund": RefundBudget(**values["refund"]),
                      "disclosure": DisclosureBudget(**values["disclosure"])})

    def digest(self):
        """Shows the other party that it read the same terms."""
        return hashlib.sha256(json.dumps(asdict(self), sort_keys=True).encode("ascii")).hexdigest()


@dataclass(frozen=True)
class Vault:
    """The vault that a party derives from both parties' keys with its own node."""

    address: str
    script: str

    @classmethod
    def derive(cls, rpc, depositor_key, counterparty_key, refund_key):
        address = vault_address(rpc, vault_descriptor(depositor_key, counterparty_key, refund_key))
        return cls(address, rpc.call("validateaddress", address)["scriptPubKey"])


def payout_transaction(outpoint, sats, script):
    """The payout without its signature: the whole vault to the counterparty's script.

    It pays no fee itself, and nobody else can attach a transaction to it. With an anchor that anyone may spend, the
    depositor could replace the counterparty's fee child and then take its own away again. Each party builds the
    payout for itself, so neither has to judge a transaction that the other proposes.
    """
    script = bytes.fromhex(script)
    return (
        (3).to_bytes(4, "little")
        + b"\x01" + bytes.fromhex(outpoint["txid"])[::-1] + outpoint["vout"].to_bytes(4, "little")
        + b"\x00" + RELEASE_SEQUENCE.to_bytes(4, "little")
        + b"\x01" + sats.to_bytes(8, "little") + bytes([len(script)]) + script
        + bytes(4)
    ).hex()


def transaction_id(unsigned):
    """The txid of a transaction that is serialized without witnesses."""
    return hashlib.sha256(hashlib.sha256(bytes.fromhex(unsigned)).digest()).digest()[::-1].hex()


def payout_policy(outpoint, sats, script, refund_delay=REFUND_DELAY):
    """A signer's policy file: one agreed vault output, of its whole value, to the agreed recipient, from a vault
    whose only script path is the depositor's refund after the agreed delay."""
    return json.dumps({"outpoint": f"{outpoint['txid']}:{outpoint['vout']}", "sats": sats, "script": script,
                       "refund_delay": refund_delay}) + "\n"


def replace_private(path, text):
    """Writes a private file so that a crash leaves the old text or the new one."""
    fresh = path.with_name(path.name + ".new")
    descriptor = os.open(fresh, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="ascii") as out:
        out.write(text)
        out.flush()
        os.fsync(out.fileno())
    os.replace(fresh, path)
    directory = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


class SwapRecord:
    """One party's durable notes on its swap, which let it carry on after a crash.

    The record belongs to one process at a time. A second one could reclaim or refund what the first is still
    working on.
    """

    def __init__(self, state, *, resume):
        self._path = state / "swap.json"
        self._lock = threading.Lock()
        self._owner = os.fdopen(os.open(state / "swap.pid", os.O_RDWR | os.O_CREAT, 0o600), "r+")
        try:
            fcntl.flock(self._owner, fcntl.LOCK_EX | fcntl.LOCK_NB)
            require(resume or not self._path.exists(), "This directory already holds a swap; resume it")
            self._values = json.loads(self._path.read_text(encoding="ascii")) if resume else {}
        except BlockingIOError:
            self._owner.close()
            raise RegtestError("Another process runs the swap in this directory") from None
        except BaseException:
            self._owner.close()
            raise
        self._owner.truncate(0)
        print(os.getpid(), file=self._owner, flush=True)

    def close(self):
        self._owner.close()

    def belongs_to(self, terms, zenon_address):
        """Notes the terms and the account of the swap with its first step. After a restart it goes on with nothing
        else. The operator can have edited the files for the next swap by then."""
        require(self._values.setdefault("terms", terms.digest()) == terms.digest(),
                "The terms have changed since this swap began")
        require(self._values.setdefault("own_zenon_address", zenon_address) == zenon_address,
                "The Zenon wallet had another account when this swap began")

    def __contains__(self, name):
        return name in self._values

    def __getitem__(self, name):
        return self._values[name]

    def get(self, name):
        return self._values.get(name)

    def update(self, **values):
        with self._lock:
            merged = {**self._values, **values}
            replace_private(self._path, json.dumps(merged, sort_keys=True) + "\n")
            self._values = merged

    def note(self, **values):
        """As `update`, but if the disk is full, for one, the program goes on with the values in memory. Only for what
        it can do without after a restart."""
        try:
            self.update(**values)
        except OSError:
            with self._lock:
                self._values = {**self._values, **values}


def hexadecimal(value, size, name):
    """A peer's value as `size` bytes of lowercase hex."""
    require(type(value) is str and len(value) == 2 * size and set(value) <= set(string.hexdigits.lower()),
            f"Invalid {name}")
    return value


def compressed_key(value, name):
    require(hexadecimal(value, 33, name)[:2] in ("02", "03"), f"Invalid {name}")
    return value


def taproot_script(value, name):
    require(hexadecimal(value, 34, name).startswith("5120"), f"Invalid {name}")
    return value


class WalletClosed(Exception):
    """The Zenon wallet no longer answers."""


class WalletUnavailable(OSError):
    """The Zenon wallet cannot tell yet, for example while its node is down. Waiting can cure that."""


class ZenonRefusal(RegtestError):
    """The Zenon wallet's reason for refusing an operation."""


class ZenonWallet:
    """A party's own Zenon wallet, which is a program of its own, and the party's view of the chain.

    The wallet names its account in its first line, and then answers one JSON
    request per line. `observe` gives a lock and the frontier from one view of
    the chain, or the frontier alone if the lock does not exist. `lock`,
    `unlock` and `reclaim` answer once a Momentum holds the operation. The
    wallet keeps its own history, so the same request again, also after a
    crash, leads to one operation and gets its answer. `unlock` and `reclaim`
    also add the lock's ZNN to the account, whoever had the contract pay them.
    `find_lock` gives the lock that it created for a point. It says that there
    is none only once `confirmations` Momentums rule that out.
    """

    def __init__(self, command, chain_id):
        self._process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, encoding="utf-8")
        try:
            account = self._read()
            require(account["chain_id"] == chain_id, "The Zenon wallet signs for another chain")
            self.address = account["address"]
        except BaseException:
            self.close()
            raise

    def _read(self):
        line = self._process.stdout.readline(MAX_WALLET_LINE + 1)
        if not 0 < len(line) <= MAX_WALLET_LINE or not line.endswith("\n"):
            raise WalletClosed
        return json.loads(line)

    def _ask(self, op, **fields):
        try:
            print(json.dumps({"op": op, **fields}), file=self._process.stdin, flush=True)
        except OSError:
            raise WalletClosed from None
        answer = self._read()
        if "error" in answer:
            raise ZenonRefusal(f"The Zenon wallet refused {op}: {answer['error']}")
        if "unavailable" in answer:
            raise WalletUnavailable(f"The Zenon wallet cannot answer {op}: {answer['unavailable']}")
        return answer

    def balance(self, token):
        return int(self._ask("balance", token=token)["amount"])

    def plasma(self):
        """The plasma that the account can use now, and what opening a lock costs of it."""
        answer = self._ask("plasma")
        return answer["available"], answer["unlock"]

    def timestamp(self):
        return self._ask("frontier")["timestamp"]

    def observe(self, ptlc_id):
        return ZenonLockObservation(**self._ask("observe", ptlc_id=ptlc_id))

    def lock(self, *, amount, token, recipient, point, expiry):
        return hexadecimal(self._ask("lock", amount=amount, token=token, recipient=recipient, point=point,
                                     expiry=expiry)["ptlc_id"], 32, "PTLC ID")

    def find_lock(self, point, confirmations):
        return self._ask("find_lock", point=point, confirmations=confirmations)["ptlc_id"]

    def unlock(self, ptlc_id, secret):
        return self._ask("unlock", ptlc_id=ptlc_id, secret=secret)["block"]

    def payment(self, ptlc_id):
        """The block with which the contract has paid the lock out to this account, or None."""
        return self._ask("payment", ptlc_id=ptlc_id)["block"]

    def reclaim(self, ptlc_id):
        return self._ask("reclaim", ptlc_id=ptlc_id)["block"]

    def close(self):
        """Ends the wallet, whatever it is doing. What it has sent is in its own files."""
        self._process.kill()
        self._process.communicate()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


class Patience:
    """Looks again and again at something that takes time, and logs each new reason for the wait."""

    def __init__(self, party, seconds):
        self._party, self._seconds = party, seconds

    def until(self, step, errors=()):
        """The first result of `step` that is not None. Waiting can cure the `errors`."""
        known = None
        while True:
            try:
                result = step()
                if result is not None:
                    return result
            except errors as error:
                reason = str(error) or type(error).__name__
                if reason != known:
                    log(self._party, "WAITING", reason=reason)
                known = reason
            time.sleep(self._seconds)

    def through(self, step, *arguments):
        """The result of a step that a node holds up while it is down or slow, such as right after it has started."""
        return self.until(lambda: (step(*arguments),), OSError)[0]


def close_lock(zenon, ptlc_id, act, confirmations, patience):
    """Closes the lock with the wallet's `act`, again if the Zenon chain drops that, until the lock has been gone for
    `confirmations` Momentums. Returns the block that closed it. A longer chain can have closed the lock in another
    block, and then the wallet still has to receive the ZNN. So it is asked once more at the end. The caller judges a
    refusal."""
    act()
    gone = None

    def step():
        nonlocal gone
        lock = zenon.observe(ptlc_id)
        if lock.expiry is not None:
            act()
            gone = None
            return None
        gone = gone or lock.height
        return act() if lock.height - gone + 1 >= confirmations else None
    return patience.until(step)


class OwnNode(BitcoinRPC):
    """The party's own node. It can restart while the program runs, and until it is ready it counts as down."""

    def _post(self, method, *request):
        try:
            return super()._post(method, *request)
        except (HTTPException, ValueError):
            raise OSError(f"{method}: the Bitcoin node broke off its answer") from None

    @staticmethod
    @contextmanager
    def _ready():
        try:
            yield
        except RegtestError as error:
            # A node that stops refuses requests, one that starts first reads its files, and each start makes a new
            # cookie.
            if str(error).endswith(("HTTP 401", "HTTP 503", "RPC error -28")):
                raise OSError(str(error)) from None
            raise

    def _ask(self, method, *params, **options):
        with self._ready():
            return super().call(method, *params, **options)

    def call(self, method, *params, wallet=False, **options):
        try:
            return self._ask(method, *params, wallet=wallet, **options)
        except RegtestError as error:
            if not wallet or not str(error).endswith("RPC error -18"):
                raise
        # The node may not have opened the party's wallets when it started.
        with suppress(RegtestError):
            self._ask("loadwallet", wallet)
        return self._ask(method, *params, wallet=wallet, **options)

    def batch(self, *calls, **options):
        with self._ready():
            answers = super().batch(*calls, **options)
            for answer in answers:
                if isinstance(answer, RPCError) and answer.code == -28:
                    raise answer
            return answers


# The first Bitcoin Core whose fee estimate the programs can ask of each of its two estimators.
LEAST_BITCOIN_CORE = 320100


def connect(config, terms, timeout=120):
    """The party's own node, once it answers and has most of the agreed chain."""
    rpc = OwnNode(config["rpc_port"], Path(config["cookie"]))
    deadline = time.monotonic() + timeout
    while True:
        try:
            if not rpc.call("getblockchaininfo")["initialblockdownload"]:
                break
        except (OSError, RegtestError):
            pass
        require(time.monotonic() < deadline, "The Bitcoin node is not ready")
        time.sleep(0.5)
    require(rpc.call("getblockhash", 0) == terms.bitcoin_genesis, "The Bitcoin node follows another chain")
    require(rpc.call("getnetworkinfo")["version"] >= LEAST_BITCOIN_CORE,
            "The Bitcoin node is older than Bitcoin Core 32.1")
    return rpc


class KeyMissing(RegtestError):
    """The node's wallet cannot sign for this swap."""


def require_key(rpc, wallet, address, what):
    """Fails unless the node's wallet has the key for `address`. Only that wallet keeps it, so a program that starts
    again against another node, or one restored without the wallet, could not sign `what`."""
    try:
        known = rpc.call("getaddressinfo", address, wallet=wallet).get("ismine")
    except RegtestError as error:
        if not str(error).endswith("RPC error -18"):
            raise
        raise KeyMissing(f"The Bitcoin node lacks the wallet {wallet} with the key of {what}: "
                         "restore a copy of it") from None
    if not known:
        raise KeyMissing(f"The Bitcoin node's wallet {wallet} lacks the key of {what}")


def open_wallet(rpc, name, *, blank=False, make=True):
    """Opens the wallet, or makes it, and has the node open it at each start. The node could not open it any more once
    it had pruned blocks that the wallet has not seen. One that already has keys of the swap is never made again: an
    empty one would take the name that the operator needs to restore a copy."""
    if name in rpc.call("listwallets"):
        return
    if any(wallet["name"] == name for wallet in rpc.call("listwalletdir")["wallets"]):
        try:
            rpc.call("loadwallet", name, True)
        except RegtestError:
            # Somebody else can have opened it meanwhile, such as an operator who has just restored it.
            if name not in rpc.call("listwallets"):
                raise
    elif make:
        rpc.call("createwallet", name, False, blank, None, None, None, True)


def require_right_time(timestamp, lag):
    """The Zenon node's newest Momentum is of now by the machine's clock, give or take `lag` seconds. Both programs go
    by that clock when they raise a fee. To one that is ahead each new block seems older than their last offer, and one
    that is late would miss the last hour before the lock expires."""
    behind = 0 if lag is None else time.time() - timestamp
    require_by_now(lag is None or behind <= lag, "The Zenon node is behind its chain, or this machine's clock is ahead")
    require_by_now(lag is None or behind >= -lag, "This machine's clock is behind the Zenon chain")


def require_in_step(rpc, wanted):
    """The node has every block that most of its peers know, and `wanted` peers have shown it the same chain.

    A node that was off or cut off still shows the chain of that time. It would hide that the refund has become
    possible, or that a block holds it. A peer that the node did not choose itself does not count, since anyone can
    connect to it and keep newer blocks to themselves. A single peer that knows a longer chain does not count either: on
    Signet anyone can make the header of a block that does not exist, because the signature is in the block.
    """
    blocks, now = rpc.call("getblockcount"), time.time()
    # A new peer has shown nothing yet. One that got the last blocks from this node does not announce them in return.
    lead = [peer["synced_headers"] - blocks for peer in rpc.call("getpeerinfo")
            if not peer["inbound"] and now - peer["lastrecv"] <= PEER_SILENCE_SECONDS]
    ahead, equal = sum(blocks > 0 for blocks in lead), sum(-REFUND_DELAY <= blocks <= 0 for blocks in lead)
    require_by_now(ahead == 0 or ahead < equal, "The Bitcoin node lacks the latest blocks")
    require_by_now(equal >= wanted, "Too few peers confirm the Bitcoin node's chain")


class Lookout:
    """Tells a party's operator that its nodes have lost their networks. From the signature on each party has to see in
    time what the other one sends, and nothing else would show that it cannot."""

    def __init__(self, party, rpc, zenon, peers, lag):
        self._party, self._rpc, self._zenon, self._peers, self._lag = party, rpc, zenon, peers, lag
        # When to look next, since when the nodes lack something, and whether the operator knows.
        self._next, self._since, self._told = 0, None, False

    def before(self, step):
        """The same step of the program, with a look at the networks first."""
        def both():
            self.look()
            return step()
        return both

    def look(self):
        now = time.monotonic()
        if now < self._next:
            return
        self._next, reason = now + 60, self._lack()
        if reason is None:
            if self._told:
                log(self._party, "NODES_BACK")
            self._since, self._told = None, False
            return
        self._since = now if self._since is None else self._since
        if not self._told and now - self._since >= LONELY_SECONDS:
            log(self._party, "NODES_ALONE", reason=reason)
            self._told = True

    def _lack(self):
        """What keeps the nodes from their networks, or None. A Bitcoin node that is down has its own line in the log."""
        try:
            require_in_step(self._rpc, self._peers)
            require_right_time(self._zenon.timestamp(), self._lag)
        except (WalletUnavailable, NotYet) as error:
            return str(error)
        except (OSError, RegtestError):
            return None
        return None


def confirmed_output(rpc, outpoint):
    """The block that holds an unspent output, or None if there is none."""
    output = rpc.call("gettxout", outpoint["txid"], outpoint["vout"], False)
    if output is None:
        return None
    height = rpc.call("getblockheader", output["bestblock"])["height"] - output["confirmations"] + 1
    return FundingBlock(height, rpc.call("getblockhash", height), output["scriptPubKey"]["hex"])


def current_funding(rpc, outpoint):
    """The block that holds the vault now, since a reorganization can move it."""
    funding = confirmed_output(rpc, outpoint)
    require_by_now(funding is not None, "No block holds the unspent vault")
    return funding


class ChainWatch:
    """Looks for transactions on a party's own node: in its mempool and in the blocks since the vault's funding.

    It starts a few blocks earlier, since a reorganization can move the funding, and with it the payout, down.
    """

    def __init__(self, rpc, height):
        self._rpc, self._start = rpc, max(0, height - REFUND_DELAY)
        # Whether the node has shown only the header of one of the blocks.
        self._blocks, self.pruned = [], False

    @property
    def tip(self):
        """The height of the last block that `find` read."""
        return self._start + len(self._blocks) - 1

    def left_out(self, version):
        """Whether a block has come that could have held this `version_to_send`. A node that was away reads many older
        blocks."""
        return self.tip > version["sent_at"] and self._blocks[-1][2] > version["time"]

    def _in_chain(self, block):
        try:
            return self._rpc.call("getblockheader", block)["confirmations"] > 0
        except RegtestError as error:
            # A node that crashed can have lost its last blocks. It gets them again from its peers.
            require(str(error).endswith("RPC error -5"), str(error))
            return False

    def _read_blocks(self):
        while self._blocks and not self._in_chain(self._blocks[-1][0]):
            self._blocks.pop()
        while self.tip < self._rpc.call("getblockcount"):
            block = self._block(self._rpc.call("getblockhash", self.tip + 1))
            if self._blocks and block["previousblockhash"] != self._blocks[-1][0]:
                # The chain has changed since the last call.
                self._blocks.pop()
            else:
                self._blocks.append((block["hash"], frozenset(block["tx"]), block["time"]))

    def _block(self, name):
        """A block, or only its header if the node has pruned it. A party that was away for days needs none of these
        blocks as long as the vault is unspent."""
        try:
            return self._rpc.call("getblock", name, 1)
        except RegtestError as error:
            require(str(error).endswith("RPC error -1"), str(error))
            self.pruned = True
            return {**self._rpc.call("getblockheader", name), "tx": ()}

    def require_every_block(self):
        """For a vault that is spent, by nothing that `find` has found."""
        require_by_now(not self.pruned, "The Bitcoin node has pruned the blocks that show what became of the vault")

    def find(self, txid):
        """The height and hash of the block that holds `txid`, or None."""
        self._read_blocks()
        for height, (block, txids, _) in enumerate(self._blocks, start=self._start):
            if txid in txids:
                return height, block
        return None

    def pending(self, txid):
        """Whether the node's mempool holds `txid`."""
        try:
            self._rpc.call("getmempoolentry", txid)
        except RegtestError as error:
            require(str(error).endswith("RPC error -5"), str(error))
            return False
        return True


def first_fee(rpc, agreed, vsize, blocks):
    """What a payout or a refund starts with: the agreed fee or, if it is higher, the one that the node expects a
    transaction of this size to need for a place in the next `blocks`.

    The node has two estimators, and answers with the lower one unless it is asked for one of them. The first looks at
    past blocks, and learns of a jump of the price some five blocks later. The second looks at the mempool. It sees the
    jump at once, but when a block has just emptied the mempool, it takes a place for cheap. So the higher one counts.
    A node that has seen too few payments cannot tell, and one that takes only blocks from its peers refuses to. Neither
    may keep a refund back. A node that does not know the question refuses it as well, so `connect` takes none that is
    older than Bitcoin Core 32.1."""
    feerates = [0]
    for estimator, mode in ("block_policy", "economical"), ("mempool_policy", "conservative"):
        with suppress(RegtestError):
            answer = rpc.call("estimatesmartfee", blocks, mode, {"fee_rate_estimator": estimator})
            feerates.append(answer.get("feerate", 0))
    return max(agreed, ceil(vsize * max(feerates) * COIN / 1_000))


def version_to_send(program, name, sign, next_fee, *, record, at_once=False):
    """The version of a program's payout or refund that its node should have now, of those that its record holds under
    `name`. Once a block has left the last one out, or `at_once`, there is a new one if `next_fee` gives a higher fee
    for it than the last one's. `record` keeps it, also for the time after a restart if it can."""
    versions, watch = program.record.get(name) or [], program.watch
    last = versions[-1]["fee"] if versions else 0
    if not versions or at_once or watch.left_out(versions[-1]):
        fee = next_fee(last)
        if fee > last:
            try:
                raw = sign(fee)
            except KeyMissing:
                if not versions:
                    raise
                # The last one is better than none.
                return versions[-1]
            versions = [*versions, {"txid": program.rpc.call("decoderawtransaction", raw)["txid"], "fee": fee,
                                    "raw": raw, "sent_at": watch.tip, "time": time.time()}]
            record(**{name: versions})
    return versions[-1]


def fee_delta(rpc, txid):
    """How many sats more than it pays a transaction counts for in the party's own node. Nobody else hears of that. The
    node keeps the sum also while it does not have the transaction."""
    return rpc.call("getprioritisedtransactions").get(txid, {}).get("fee_delta", 0)


def failure(error):
    """Why a program ends without an outcome, such as the name of a file that is missing."""
    reason = str(error)
    if isinstance(error, RegtestError):
        return reason
    return f"{type(error).__name__}: {reason}" if reason else type(error).__name__


def log(party, event, **fields):
    """One line with the time in UTC, so that the logs of two machines can be read side by side. A swap goes on without
    it, for example while the disk is full."""
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    with suppress(OSError):
        print(now, f"LANE_A_{party.upper()} {event}", json.dumps(fields, sort_keys=True), file=sys.stderr, flush=True)
