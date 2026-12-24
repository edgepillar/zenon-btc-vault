"""Decide a relayer's next call to the vault that holds a Bitcoin light client.

Each round, the relayer reads the client's head from the vault's proven state: its root, the tip of its best chain, and
when it last ran its clock. `decide` compares that with the relayer's Bitcoin node and returns one action:

- `answer`: the client's best chain is not the node's, and the node's chain has more work. `relay` hands over the next
  piece of it at once, and the next round the one after, until it leads. A private branch settles nothing once the
  public chain leads;
- `follow`: the node's chain goes on from the client's tip. `relay` hands over as many blocks as the root passes in one
  input, once there are so many. Fewer go once the client's clock would otherwise stand;
- `tick`: no block came for so long that the client's clock would stand;
- `wait`: nothing needs a call before the Momentum `wake_at`, unless a block comes;
- `behind`: the client's best chain is not the node's, and the node's has no more work;
- `disconnected`: the node's chain does not hold the client's root.

`behind` and `disconnected` need the operator: the node lags, or the client's root is on a branch that the node does not
follow.

The client keeps the blocks above its root by height, on whichever branch, so the relayer looks there for the highest
block of the node's chain that the client has. Whatever it has of a chain it has from the root on, so few looks find it.
Each look may need another value of the vault's storage. `decide` raises `Missing` for one that it was not given, so
that a caller who reads proven values one by one can fetch it and ask again.
"""

from __future__ import annotations

from dataclasses import dataclass
from struct import unpack_from

from regtest import require
from vault_evidence.spv_evidence import compact
from vault_evidence.spv_relayer import block_work

HEAD = b"head"
PLACE_SIZE, BLOCK_SIZE = 120, 144


def level_key(height):
    return b"level/" + height.to_bytes(4, "big")


class Missing(LookupError):
    """The decision needs the value of a key that it was not given."""

    def __init__(self, key):
        super().__init__(f"The decision needs the value at {key!r}")
        self.key = key


@dataclass(frozen=True)
class Rules:
    """What the relayer has to know of the contract, and how it feeds it."""

    # The client's own rules: the root's depth, the most that its clock moves between two inputs, and how many blocks
    # the root passes in one.
    depth: int
    patience: int
    steps: int
    # The most blocks that one input takes before the root moves in it.
    most: int = 8
    # How many Momentums before the clock would stand an input goes out, which has to reach Settlement in time.
    margin: int = 0

    def __post_init__(self):
        require(0 < self.steps <= self.most and 0 <= self.margin < self.patience, "Expected rules that fit each other")


@dataclass(frozen=True)
class Place:
    """A block of the client's best chain."""

    hash: bytes
    height: int
    work: int

    @classmethod
    def read(cls, record, at=0):
        return cls(bytes(record[at:at + 32]), unpack_from(">I", record, at + 32)[0],
                   int.from_bytes(record[at + 48:at + 80], "big"))


class Client:
    """The light client in the vault's storage. `values` holds the values that were read, None for an absent one."""

    def __init__(self, values):
        self.values = values
        head = self.value(HEAD)
        require(head is not None and len(head) >= 2 * PLACE_SIZE + 16, "The vault holds no light client yet")
        self.root, self.tip = Place.read(head), Place.read(head, PLACE_SIZE)
        self.clock, self.last = unpack_from(">QQ", head, 2 * PLACE_SIZE)

    def value(self, key):
        if key not in self.values:
            raise Missing(key)
        return self.values[key]

    def find(self, height, block_hash):
        """A block above the root, on whichever branch."""
        level = self.value(level_key(height)) or b""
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

    @property
    def method(self):
        return {"answer": "relay", "follow": "relay", "tick": "tick"}.get(self.kind)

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


def decide(client, node, rules, momentum):
    """The next call. `node` has the `height` of its tip, and `hash(height)` and `header(height)` of its best chain."""
    root, tip = client.root, client.tip
    if node.height < root.height:
        return Action("behind", f"The node is at block {node.height}, below the client's root {root.height}")
    if node.hash(root.height) != root.hash:
        return Action("disconnected", f"The node's chain does not hold the client's root {root.height}")
    known = shared(client, node)
    due = client.last + rules.patience - rules.margin
    waiting = node.height - known.height

    def piece(kind, most, reason):
        heights = range(known.height + 1, known.height + 1 + min(most, waiting))
        return Action(kind, reason, known.height, known.hash, tuple(map(node.header, heights)))

    # The root moves in an input only once it has its depth in blocks, and then an input takes fewer.
    most = rules.steps if tip.height - root.height >= rules.depth else rules.most
    if known.hash != tip.hash:
        work = known.work + sum(block_work(node.header(height)) for height in range(known.height + 1, node.height + 1))
        if work > tip.work:
            return piece("answer", most, f"The client follows a chain without the node's block {known.height + 1}")
        if momentum >= due:
            return Action("tick", "The client's clock would stand")
        return Action("behind", f"The client's tip {tip.height} is not on the node's chain, which has no more work",
                      wake_at=due)
    if waiting >= rules.steps:
        return piece("follow", most, f"{waiting} blocks wait")
    if momentum >= due:
        if waiting:
            return piece("follow", most, "The client's clock would stand")
        return Action("tick", "The client's clock would stand")
    return Action("wait", f"{waiting} blocks wait", wake_at=due)
