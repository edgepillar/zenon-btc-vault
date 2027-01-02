"""Decide a relayer's next call to the vault that holds a Bitcoin light client.

Each round, the relayer reads the client's head from the vault's proven state: its root, the tip of its best chain, and
when it last ran its clock. `decide` compares that with the relayer's Bitcoin node and returns one action:

- `answer`: the client's best chain is not the node's, and the node's chain has more work. `relay` hands over the next
  piece of it at once, and the next round the one after, until it leads. A private branch settles nothing once the
  public chain leads;
- `follow`: the node's chain goes on from the client's tip. `relay` hands over as many blocks as the root passes in one
  input, once there are so many. Fewer go once the client's clock would otherwise stand;
- `tick`: no block came for so long that the client's clock would stand;
- `fill`: the contract has less room for blocks to come than it keeps. `fill` gives it more, out of the storage quota
  that is left. Without that room the vault takes no deposit, and once it is used up, a quota that somebody has used up
  could keep the public chain out. Where no quota is left and the root lags behind, as after a long pause, ticks let it
  pass more blocks, which makes room as well;
- `wait`: nothing needs a call before the Momentum `wake_at`, unless a block comes;
- `behind`: the client's best chain is not the node's, and the node's has no more work. A tick keeps the clock running
  meanwhile;
- `disconnected`: the node's chain does not hold the client's root, or the next input moves the root to another chain.
  That chain has then led for the client's whole delay, and an answer comes too late.

An `answer` or `follow` without a call means that its blocks have to wait: for storage, where the vault has too little
left for them, or for gas, where the relayer has to save what is left of its budget for the client's clock. Ticks keep
that running meanwhile. Only then does the root move, which makes room for more blocks.

`behind` and `disconnected` need the operator: the node lags, or the client's root is on a branch that the node does not
follow.

The client keeps the blocks above its root by height, on whichever branch, so the relayer looks there for the highest
block of the node's chain that the client has. Whatever it has of a chain it has from the root on, so few looks find it.
Each look may need another value of the vault's storage. `decide` raises `Missing` for one that it was not given, so
that a caller who reads proven values one by one can fetch it and ask again.

A relayer can read several nodes. `choose` takes the one with the most work whose chain holds the client's root, the
first of equals, and names what the operator has to know of the others: a node that failed, whose tip is below the root,
whose chain does not hold it, that follows a lighter branch, or that lags. A caller who asks again for a missing value
passes the chosen node alone, so that the others cannot delay an answer.

`Client.deep_for` reads how deep a block lies in the client's best chain, and for how many Momentums, as the contract's
`deep_for` does, so a depositor knows when a call will be paid.

A call shows in the proven state only once its batch has reached Settlement. A relayer that has more to send does not
wait for that: it says which block it has sent last and at which Momentum, and the next piece goes on from there.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import json
from pathlib import Path
from struct import unpack_from
import sys
import time

from regtest import BitcoinRPC, RegtestError, require, unanswered
from vault_evidence.spv_evidence import (
    Chain, compact, final_evidence, find_transaction, hash256, tx_proof, witness_proof)
from vault_evidence.spv_relayer import block_work

HEAD = b"head"
PLACE_SIZE, BLOCK_SIZE, PART_SIZE = 120, 144, 20
# What a block alone at its height takes of the storage quota, how much one `fill` adds to the room for more of them,
# and what it may need besides.
LEVEL, FILL, BESIDE = 64 + BLOCK_SIZE, 4_096, 512
# What stays of a block that the root has passed: a hash for every eighth. And what a call may take besides its blocks.
KEPT, REST = (64 + 32) // 8, 256
# What `deep_for` answers for a block up to the root, and how many looks it takes by the blocks' own work.
FINAL, GUESSES = "final", 8


def level_key(height):
    return b"level/" + height.to_bytes(4, "big")


def bits_work(bits):
    """The work of a block with these bits, as the contract counts it."""
    return block_work(bytes(72) + bits.to_bytes(4, "little") + bytes(4))


class Missing(LookupError):
    """The decision needs the value of a key that it was not given."""

    def __init__(self, key):
        super().__init__(f"The decision needs the value at {key!r}")
        self.key = key


@dataclass(frozen=True)
class Rules:
    """What the relayer has to know of the contract, and how it feeds it."""

    # The client's own rules: how many blocks deep one has to be, and for how many Momentums, before the root passes it,
    # the most that its clock moves between two inputs, and how many blocks the root passes in one.
    depth: int
    delay: int
    patience: int
    steps: int
    # The most blocks that one input takes before the root moves in it.
    most: int = 8
    # How many Momentums before the clock would stand an input goes out, which has to reach Settlement in time.
    margin: int = 0
    # How many blocks have to wait before an input goes out for them alone. By default as many as the root passes in
    # one, which costs the least gas for a block. Where another account keeps the clock running, fewer would never go.
    least: int | None = None
    # For how many blocks to come the contract has to have room before it takes a deposit. It keeps a quarter more.
    room: int = 0

    def __post_init__(self):
        require(0 < self.steps <= self.most and 0 <= self.margin < self.patience, "Expected rules that fit each other")
        require(self.least is None or 0 < self.least <= self.most, "Expected a number of blocks that one input takes")
        require(self.room >= 0, "Expected a number of blocks that the contract has room for")

    @property
    def most_room(self):
        """The most bytes of room that the contract keeps."""
        return LEVEL * self.room + LEVEL * self.room // 4


@dataclass(frozen=True)
class Place:
    """A block of the client's best chain."""

    hash: bytes
    height: int
    work: int

    def __str__(self):
        """The height with the hash as Bitcoin's nodes and explorers show it, so that anybody can compare the two."""
        return f"{self.height} ({self.hash[::-1].hex()})"

    @classmethod
    def read(cls, record, at=0):
        return cls(bytes(record[at:at + 32]), unpack_from(">I", record, at + 32)[0],
                   int.from_bytes(record[at + 48:at + 80], "big"))


class Client:
    """The light client in the vault's storage. `values` holds the values that were read, None for an absent one."""

    def __init__(self, values):
        self.values = values
        head = self.value(HEAD)
        require(head is not None and len(head) >= 2 * PLACE_SIZE + 20, "The vault holds no light client yet")
        self.root, self.tip = Place.read(head), Place.read(head, PLACE_SIZE)
        self.root_bits = unpack_from(">I", head, 36)[0]
        self.clock, self.last = unpack_from(">QQ", head, 2 * PLACE_SIZE)
        # The bytes that the contract keeps free for blocks to come.
        self.room = unpack_from(">I", head, len(head) - 4)[0]
        # The best chain from the root up, in parts that each lie in one line: (from, line, since).
        rest = head[2 * PLACE_SIZE + 16:-4]
        self.parts = [(unpack_from(">I", rest, at)[0], unpack_from(">II", rest, at + 4),
                       unpack_from(">Q", rest, at + 12)[0]) for at in range(0, len(rest), PART_SIZE)]

    def best(self, height):
        """The best chain's block above the root at `height`, its work and its bits, and the clock's time when it joined
        that chain, as the contract's `best` reads them."""
        part = next((part for part in reversed(self.parts) if part[0] <= height), None)
        if part is None:
            return None
        level = self.level(height)
        for at in range(0, len(level), BLOCK_SIZE):
            if unpack_from(">II", level, at + PLACE_SIZE) == part[1]:
                place = Place.read(level, at)
                since = unpack_from(">Q", level, at + PLACE_SIZE + 16)[0]
                return place, unpack_from(">I", level, at + 36)[0], max(since, part[2])
        return None

    def hash_at(self, height):
        """The hash of the best chain's block at `height`, if the client has it."""
        if height == self.root.height:
            return self.root.hash
        if height < self.root.height:
            kept = self.value(level_key(height))
            return kept if kept is not None and len(kept) == 32 else None
        found = self.best(height)
        return None if found is None else found[0].hash

    def deep_for(self, height, depth):
        """For how many Momentums of the clock the best chain has held the block at `height` with as many blocks on it
        as make it `depth` deep, and the work of as many at the root's difficulty. FINAL up to the root, and None if it
        is not so deep, or if a block is missing among values that were read at different times. The contract's
        `deep_for` answers the same."""
        root, tip = self.root, self.tip
        if height <= root.height:
            return FINAL
        if height == root.height + 1:
            before = root.work
        else:
            found = self.best(height)
            if found is None:
                return None
            place, bits, _ = found
            before = place.work - bits_work(bits)
        goal, top = before + depth * bits_work(self.root_bits), height + max(depth, 1) - 1
        if tip.height < top or tip.work < goal:
            return None
        # The lowest block from `top` on that has the goal's work tells since when. A block's own work says how many of
        # its kind lie between it and the goal, and work only grows along the chain, so halves find it in any case.
        low, high, at, looks = top, tip.height, top, 0
        while True:
            found = self.best(at)
            if found is None:
                return None
            reached, own, looks = found[0].work, bits_work(found[1]), looks + 1
            if reached < goal:
                low, at = at + 1, at - (reached - goal) // own
            elif at == low or reached - own < goal:
                return self.clock - found[2]
            else:
                high, at = at - 1, at - (reached - goal) // own
            at = max(low, min(at, high)) if looks < GUESSES else (low + high) // 2

    def value(self, key):
        if key not in self.values:
            raise Missing(key)
        return self.values[key]

    def level(self, height):
        """The records of the blocks at a height above the root. If the root has passed it since the head was read, the
        hash of one block is there or nothing."""
        value = self.value(level_key(height))
        return b"" if value is None or len(value) < BLOCK_SIZE else value

    def find(self, height, block_hash):
        """A block above the root, on whichever branch."""
        level = self.level(height)
        places = (Place.read(level, at) for at in range(0, len(level), BLOCK_SIZE))
        return next((place for place in places if place.hash == block_hash), None)


@dataclass(frozen=True)
class Action:
    kind: str
    reason: str
    # For a `relay`: the height and the hash of the block that the headers follow, and their compact records.
    height: int | None = None
    parent: bytes | None = None
    headers: tuple[bytes, ...] = ()
    wake_at: int | None = None
    # Whether a tick goes out although the kind says something else: before a block that did not fit, or while the
    # client follows another chain.
    ticks: bool = False

    @property
    def method(self):
        if self.kind == "fill":
            return "fill"
        if self.ticks or self.kind == "tick":
            return "tick"
        return "relay" if self.headers else None

    @property
    def arguments(self):
        """The method's arguments as the contract's ABI encodes them."""
        if self.method != "relay":
            return b""
        records = b"".join(map(compact, self.headers))
        return self.height.to_bytes(4, "big") + self.parent + len(records).to_bytes(4, "big") + records


def shared(client, node):
    """The highest block of the node's chain that the client has."""
    root, tip = client.root, client.tip
    if node.height >= tip.height and node.hash(tip.height) == tip.hash:
        return tip
    # What the client has of a chain goes up from the root without a gap. A branch most often leaves near the tip, so
    # the looks go down from there, twice as far each time, and then in between.
    low, high = min(node.height, tip.height), min(node.height, tip.height)
    place, step = None, 1
    while place is None and low > root.height:
        place = client.find(low, node.hash(low))
        if place is None:
            low, high, step = max(root.height, low - step), low - 1, 2 * step
    place = place or root
    while place.height < high:
        middle = (place.height + high + 1) // 2
        found = client.find(middle, node.hash(middle))
        place, high = (found, high) if found else (place, middle - 1)
    # The client may have more of a branch that is higher than its best chain and has less work.
    while tip.height <= place.height < node.height:
        found = client.find(place.height + 1, node.hash(place.height + 1))
        if found is None:
            break
        place = found
    return place


def decide(client, node, rules, momentum, sent=(), last=0, cap=None, spare=None, filling=0, hold=None):
    """The next call. `node` has the `height` of its tip, and `hash(height)` and `header(height)` of its best chain.
    `sent` has the height and the hash of the last block of each piece that the client does not show yet, from the
    oldest on, and `last` is the Momentum of the last call that kept its clock running. `cap` bounds the blocks of a
    piece after one has needed more gas than an input has. At 0 a tick goes first, since the root's steps in an input
    come before its blocks. With a cap no block waits for others, so that the root has few steps to make in its input.
    `spare` is the vault's storage quota left, where its domain keeps one, and `filling` counts the calls of `fill` that
    the client does not show yet. `hold` says what has to wait for another day's gas: more `room`, or `blocks` as well,
    which then go only when the clock needs an input or while the client shows another chain."""
    root, tip = client.root, client.tip
    if node.height < root.height:
        return Action("behind", f"The node is at block {node.height}, below the client's root {root.height}")
    if node.hash(root.height) != root.hash:
        return Action("disconnected", f"The node's chain does not hold the client's root {root}")
    known = shown = shared(client, node)
    due = max(client.last, last) + rules.patience - rules.margin

    def work(low, high):
        return sum(block_work(node.header(height)) for height in range(low + 1, high + 1))

    # A heavier branch can have dropped the newest of them from the node's chain.
    for height, block_hash in reversed(sent):
        if known.height < height <= node.height and node.hash(height) == block_hash:
            known = Place(block_hash, height, known.work + work(known.height, height))
            break
    waiting, flying = node.height - known.height, known.height - shown.height
    # The root moves in an input only once it has its depth in blocks, and then an input takes fewer. Those that the
    # client does not show yet count too: while the domain's executor is down, the root may have moved on them long ago.
    most = rules.steps if max(tip.height, known.height) - root.height >= rules.depth else rules.most

    def passes(height):
        """Whether the next input's clock lets the root pass the block."""
        deep = client.deep_for(height, rules.depth)
        return deep is not None and (
            deep == FINAL or deep + min(momentum - client.last, rules.patience) >= rules.delay)

    def fits(blocks):
        """Whether the vault has the storage for so many more blocks, after those that it does not show yet."""
        if spare is None:
            return True
        # Up to the client's tip each height has a value already.
        needs = REST - client.room - spare + sum(
            BLOCK_SIZE if height <= tip.height else LEVEL
            for height in range(shown.height + 1, known.height + blocks + 1))
        # The root moves first in each input, and what it passes makes room.
        passed = -(-needs // (LEVEL - KEPT))
        return passed <= 0 or passed <= rules.steps * (1 + -(-flying // most)) and passes(root.height + passed)

    def piece(kind, reason):
        if cap == 0:
            return Action(kind, f"{reason}, and a tick moves the root before one block", ticks=True)
        blocks = min(most, waiting, cap or most)
        while blocks and not fits(blocks):
            blocks //= 2
        if blocks:
            headers = tuple(map(node.header, range(known.height + 1, known.height + 1 + blocks)))
            if any(header[4:36] != parent for header, parent in zip(headers, (known.hash, *map(hash256, headers)))):
                return Action("wait", "The node's chain has changed in the middle of the decision", wake_at=due)
            return Action(kind, reason, known.height, known.hash, headers)
        # A tick moves the root as soon as it can, once the client shows what the last one did.
        ticks = momentum >= due or last <= client.last and passes(root.height + 1)
        return Action(kind, f"{reason}, and the vault has no storage left for one", wake_at=due, ticks=ticks)

    if known.hash != tip.hash and known.work <= tip.work:
        if known.work + work(known.height, node.height) > tip.work:
            # The root moves first in each input. Once it passes a block of the other chain, an answer rests on nothing.
            parted = next((height for height in range(root.height + 1, min(root.height + rules.steps, tip.height) + 1)
                           if height <= node.height and client.hash_at(height) not in (None, node.hash(height))), None)
            # A call that the client does not show yet may have changed that.
            if parted is not None and not flying and last <= client.last and passes(parted):
                block = Place(client.hash_at(parted), parted, 0)
                return Action("disconnected", f"The next input moves the client's root to block {block} of another "
                              "chain, which has led for the whole delay")
            return piece("answer", f"The client follows a chain without the node's block {known.height + 1}")
        return Action("behind", f"The client's tip {tip} is not on the node's chain, which has no more work",
                      wake_at=due, ticks=momentum >= due)
    if hold == "blocks" and waiting and shown.hash != tip.hash:
        # An answer that is only just ahead falls behind with the other chain's next block, which the client shows late.
        return piece("answer", f"The client still shows a chain without the node's block {shown.height + 1}")
    if waiting and momentum >= due:
        return piece("follow", "The client's clock would stand")
    if waiting >= (rules.least or rules.steps) or cap is not None and waiting:
        if hold == "blocks":
            return Action("follow", f"{waiting} blocks wait for gas", wake_at=due)
        return piece("follow", f"{waiting} blocks wait")
    if momentum >= due:
        return Action("tick", "The client's clock would stand")
    if hold is None and client.room + (filling + 1) * FILL <= rules.most_room:
        short = f"The vault has room for {client.room // LEVEL} blocks to come"
        # The room takes nothing that the blocks may need.
        if spare is None or spare >= (filling + 1) * FILL + BESIDE:
            return Action("fill", short)
        # Without storage quota a root that lags behind can make some, once the client shows what the last call did.
        if last <= client.last and passes(root.height + rules.steps):
            return Action("tick", f"{short}, and the root can make more")
    return Action("wait", f"{waiting} blocks wait", wake_at=due)


def begin(rules, momentum, last=0):
    """The next call to a vault that nobody has called yet. Its first call puts the client into its storage."""
    due = last + rules.patience if last else 0
    if momentum >= due:
        return Action("tick", "The vault holds no light client yet")
    return Action("wait", "The first call does not show yet", wake_at=due)


class Node:
    """A Bitcoin node's best chain, whose headers are read as a decision needs them."""

    def __init__(self, rpc):
        self.rpc, self.height, self.hashes = rpc, rpc.call("getblockcount"), {}

    def hash(self, height):
        if height not in self.hashes:
            self.hashes[height] = bytes.fromhex(self.rpc.call("getblockhash", height))[::-1]
        return self.hashes[height]

    def header(self, height):
        return bytes.fromhex(self.rpc.call("getblockheader", self.hash(height)[::-1].hex(), False))


def warned(rpc):
    """What the node itself warns of, as that it does not know new rules of the network, that it refuses a longer chain,
    or that its disk or its clock fails. Before version 28 it gives one text in place of a list."""
    found = rpc.call("getblockchaininfo")["warnings"]
    return "; ".join(text.removeprefix("Warning: ") for text in ([found] if isinstance(found, str) else found) if text)


@dataclass(frozen=True)
class View:
    """What one node shows: `connected` if its best chain holds the client's root, or `below`, `disconnected` or
    `failed`, the time of its newest block, what it warns of itself, and why it has `failed`."""
    status: str
    node: Node | None = None
    work: int = 0
    time: int | None = None
    warning: str = ""
    fault: str = ""


def look(rpc, root):
    try:
        node, warning = Node(rpc), warned(rpc)
        if node.height < root.height:
            return View("below", node, warning=warning)
        if node.hash(root.height) != root.hash:
            return View("disconnected", node, warning=warning)
        tip = rpc.call("getblockheader", node.hash(node.height)[::-1].hex())
        work, found = int(tip["chainwork"], 16), tip.get("time")
    except (RegtestError, OSError, ValueError, KeyError, TypeError) as error:
        return View("failed", fault=unanswered(error))
    return View("connected", node, work, found, warning)


def look_all(rpcs, root):
    """Every node's view. They are read at once, so that a node that hangs costs its timeout only once."""
    with ThreadPoolExecutor(len(rpcs)) as pool:
        return list(pool.map(lambda rpc: look(rpc, root), rpcs))


def choose(views, lag_alert=3, age_alert=None, now=None):
    """The number of the node that the relayer follows, from 1 on, and what the operator has to know of them, by key. A
    node that has lost its network goes on to answer from an old chain. If all of them have, only the time tells, which
    is `now`: no block for `age_alert` minutes is worth an alert."""
    require(lag_alert >= 1, "The lag alert must be at least 1 block")
    require(age_alert is None or age_alert >= 1, "The age alert must be at least 1 minute")
    numbered = list(enumerate(views, 1))
    rank = {"connected": 3, "disconnected": 2, "below": 1, "failed": 0}
    chosen, best = max(numbered, key=lambda item: (rank[item[1].status], item[1].work, -item[0]))
    if best.status == "failed":
        faults = [view.fault if len(views) == 1 else f"Node {number}: {view.fault}" for number, view in numbered]
        raise RegtestError(". ".join(faults))
    alerts = {}
    for number, view in numbered:
        if number == chosen:
            continue
        if view.status == "failed":
            alerts[f"node-{number}-failed"] = f"Node {number}'s RPC failed. {view.fault}"
        elif view.status == "below":
            alerts[f"node-{number}-below"] = f"Node {number}'s tip is below the client's root"
        elif view.status == "disconnected":
            alerts[f"node-{number}-disconnected"] = f"Node {number}'s chain does not hold the client's root"
        elif (view.node.height > best.node.height or
              best.node.hash(view.node.height) != view.node.hash(view.node.height)):
            alerts[f"node-{number}-branch"] = f"Node {number} follows a branch no heavier than node {chosen}'s"
        elif best.node.height - view.node.height >= lag_alert:
            alerts[f"node-{number}-lagging"] = (f"Node {number} is {best.node.height - view.node.height} blocks behind "
                                                f"node {chosen}")
    for number, view in numbered:
        # A node that lags is old as well, and has its alert.
        if age_alert is not None and view.time is not None and (number == chosen or not any(
                key.startswith(f"node-{number}-") for key in alerts)):
            minutes = (now - view.time) // 60
            if minutes >= age_alert:
                alerts[f"node-{number}-old"] = f"Node {number} has seen no block for {minutes} minutes"
    for number, view in numbered:
        if view.warning:
            alerts[f"node-{number}-warns"] = f"Node {number} warns: {view.warning}"
    return chosen, alerts


def prove(rpc, txid, root, kept, witness, apart=False, height=None):
    """The height of the block that holds a transaction, which the caller may know, and the evidence for it that the
    contract takes while the client's root is at `root`: the block's header, or below the root the headers up to one
    whose hash the client keeps. With `apart` a witness proof leaves out the block's coinbase, which `coinbase_of`
    gives."""
    require(root >= 0 and kept > 0, "Expected the root's height and how many blocks share a kept hash")
    require(witness or not apart, "Only a witness proof leaves its coinbase out")
    if height is None:
        height = find_transaction(rpc, txid, 0, rpc.call("getblockcount"))
    top = height if height >= root else min(root, -(-height // kept) * kept)
    chain = Chain.from_rpc(rpc, height, top, headers=True, whole={height})
    proof = witness_proof(chain, txid, apart) if witness else tx_proof(chain, txid)
    return height, final_evidence(top, chain.headers(height, top), proof)


# The most bytes of a coinbase that the contract's `coinbase` takes beside its other arguments in one send.
PIECE = 7_936


def coinbase_of(rpc, height):
    """The coinbase of a block without its witness. The contract's `coinbase` takes it in pieces of up to `PIECE` bytes,
    each from the byte that the last one returned."""
    return Chain.from_rpc(rpc, height, height).block(height).transactions[0].stripped


def main():
    parser = argparse.ArgumentParser(description="Decide or prove what the vault that holds a light client is sent.")
    parser.add_argument("--rpc-port", type=int, action="append", required=True,
                        help="a Bitcoin node's RPC port; for more nodes repeat it with their cookies")
    parser.add_argument("--cookie", type=Path, action="append", required=True)
    commands = parser.add_subparsers(dest="command", required=True)
    deciding = commands.add_parser("decide", help="the next call, or the key of a value that it depends on; standard "
                                   "input holds the Momentum and the values by key, in hex")
    for name in ("depth", "delay", "patience", "steps"):
        deciding.add_argument(f"--{name}", type=int, required=True, help=f"the client's {name}")
    deciding.add_argument("--most", type=int, default=Rules.most)
    deciding.add_argument("--margin", type=int, default=Rules.margin)
    deciding.add_argument("--least", type=int, help="how many blocks have to wait, the client's steps by default")
    deciding.add_argument("--sent", nargs=2, metavar=("HEIGHT", "HASH"), action="append", default=[],
                          help="the last block of a piece that the client does not show yet, its hash as in a header; "
                          "for more pieces repeat it, from the oldest on")
    deciding.add_argument("--last", type=int, default=0, help="the Momentum of the last call")
    deciding.add_argument("--cap", type=int,
                          help="the most blocks of a piece after one needed too much gas, 0 for a tick first")
    deciding.add_argument("--room", type=int, default=0,
                          help="for how many blocks to come the contract has to have room")
    deciding.add_argument("--spare", type=int, help="the vault's storage quota left, in bytes")
    deciding.add_argument("--filling", type=int, default=0,
                          help="how many calls of `fill` the client does not show yet")
    deciding.add_argument("--hold", choices=("room", "blocks"),
                          help="what waits for another day's gas: more room, or blocks as well")
    deciding.add_argument("--lag-alert", type=int, default=3, help="how many blocks behind the followed node are worth "
                          "an alert")
    deciding.add_argument("--age-alert", type=int, help="for how many minutes a node may see no block without an alert")
    proving = commands.add_parser("prove", help="the evidence for a transaction, from the first node")
    proving.add_argument("--txid", required=True, help="the transaction, in Bitcoin Core's byte order")
    proving.add_argument("--root", type=int, required=True, help="the height of the client's root")
    proving.add_argument("--kept", type=int, required=True, help="how many blocks share a kept hash")
    proving.add_argument("--witness", action="store_true", help="prove the witness as well, as a refund needs")
    proving.add_argument("--apart", action="store_true",
                         help="leave the coinbase out of a witness proof, and print it for the contract's `coinbase`")
    args = parser.parse_args()
    require(len(args.rpc_port) == len(args.cookie), "Expected a cookie for each node")
    rpcs = [BitcoinRPC(port, cookie) for port, cookie in zip(args.rpc_port, args.cookie)]
    if args.command == "prove":
        rpc = rpcs[0]
        height, evidence = prove(rpc, bytes.fromhex(args.txid)[::-1], args.root, args.kept, args.witness, args.apart)
        coinbase = coinbase_of(rpc, height).hex() if args.apart else None
        print(json.dumps({"height": height, "evidence": evidence.hex(), "coinbase": coinbase}))
        return
    asked = json.load(sys.stdin)
    values = {bytes.fromhex(key): None if value is None else bytes.fromhex(value)
              for key, value in asked["values"].items()}
    rules = Rules(args.depth, args.delay, args.patience, args.steps, args.most, args.margin, args.least, args.room)
    sent = [(int(height), bytes.fromhex(block_hash)) for height, block_hash in args.sent]
    # Which node the decision follows, and what is wrong with the others.
    chosen = {"node": None, "alerts": []}
    try:
        if values.get(HEAD, b"") is None:
            action = begin(rules, asked["momentum"], args.last)
        else:
            client = Client(values)
            views = look_all(rpcs, client.root)
            number, alerts = choose(views, args.lag_alert, args.age_alert, int(time.time()))
            chosen = {"node": number, "alerts": [{"key": key, "message": text} for key, text in alerts.items()]}
            action = decide(client, views[number - 1].node, rules, asked["momentum"], sent, args.last, args.cap,
                            args.spare, args.filling, args.hold)
    except Missing as missing:
        print(json.dumps({"missing": missing.key.hex(), **chosen}))
        return
    print(json.dumps({
        **chosen,
        "kind": action.kind, "method": action.method, "reason": action.reason, "height": action.height,
        "parent": None if action.parent is None else action.parent.hex(),
        "records": b"".join(map(compact, action.headers)).hex(), "wakeAt": action.wake_at,
        # The last block of the piece, for the next decision's --sent.
        "last": hash256(action.headers[-1]).hex() if action.headers else None,
    }))


if __name__ == "__main__":
    main()
