"""Checks the light client's relayer against chains and storage made up here. `tests/light_vault_world.py` plays it
against the contract."""

from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
from random import Random
from struct import pack
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from regtest import RegtestError
from tests.test_spv_evidence import CORE_CHAIN, MAIN
from vault_evidence import light_relayer
from vault_evidence.light_relayer import FILL, FINAL, Client, Missing, Rules, decide, level_key, shared
from vault_evidence.spv_evidence import Chain, Header, compact, tx_proof, witness_proof

RAW = [bytes.fromhex(line.split(" ", 1)[1]) for line in CORE_CHAIN.read_text(encoding="ascii").splitlines()
       if line.startswith("main ")]

EASY, HARD = 0x207fffff, 0x203fffff
# The work of a block by its header's bits. The last two take 8 and 32 hashes on average, as EASY takes 2.
WORK = {pack("<I", bits): light_relayer.bits_work(bits) for bits in (EASY, HARD, 0x201fffff, 0x2007ffff)}
RULES = Rules(depth=20, delay=60, patience=10, steps=4)


def block(parent, bits=EASY, salt=0):
    return Header(pack("<I", 4) + parent + salt.to_bytes(32, "little") + pack("<III", 0, bits, 0))


class Node:
    def __init__(self, blocks):
        self.blocks = blocks

    @property
    def height(self):
        return len(self.blocks) - 1

    def hash(self, height):
        return self.blocks[height].hash

    def header(self, height):
        return self.blocks[height].header


def grow(node, count, bits=EASY, salt=0, at=None):
    blocks = node.blocks[:node.height + 1 if at is None else at + 1]
    for _ in range(count):
        blocks.append(block(blocks[-1].hash, bits, salt))
    return Node(blocks)


GENESIS = Node([block(bytes(32))])


def work(node, height):
    return sum(WORK[each.header[72:76]] for each in node.blocks[1:height + 1])


def place(node, height):
    bits = node.header(height)[72:76][::-1]
    return node.hash(height) + pack(">I", height) + bits + bytes(8) + work(node, height).to_bytes(32, "big") + bytes(40)


def storage(best, *others, root=0, last=0, room=0):
    """What a client with these chains stores."""
    values = {b"head": place(best, root) + place(best, best.height) + pack(">QQI", 0, last, room)}
    for chain in (best, *others):
        for height in range(root + 1, chain.height + 1):
            level, record = values.get(level_key(height), b""), place(chain, height) + bytes(24)
            if chain.hash(height) not in level:
                values[level_key(height)] = level + record
    return values


def learned(best, other, fork, clock, room=0, root=0, last=0):
    """What a client stores that learned of block `h` of `best` at the clock's time 10·h, and then of `other`, which
    leaves it after block `fork`, at 10·h + 5. The best chain is the one with more work. Up to the root it keeps the
    hash of every eighth block."""
    if work(other, other.height) > work(best, best.height):
        best, other = other, best
    line, side = pack(">II", 0, 0), pack(">II", fork + 1, 0 if fork + 1 > best.height else 1)
    head = place(best, root) + place(best, best.height) + pack(">QQ", clock, last) + pack(">I", 0) + line
    head += pack(">Q", 0) + pack(">I", room)
    values = {level_key(height): None if height % 8 else best.hash(height) for height in range(root + 1)}
    for chain, own, at in ((best, line, 0), (other, side, 5)):
        for height in range(root + 1, chain.height + 1):
            record = values.get(level_key(height), b"")
            if chain.hash(height) not in record:
                mine = line if height <= fork else own
                parent = line if height <= fork + 1 else own
                values[level_key(height)] = record + place(chain, height) + mine + parent + pack(">Q", 10 * height + at)
    return {b"head": head, **values}


def asked(values, node, rules=RULES, momentum=0, sent=None, earlier=(), **more):
    """The decision of a caller who fetches one value after another, and how many it needed besides the head."""
    sent = [*earlier, *([] if sent is None else [sent])]
    given = {b"head": values[b"head"]}
    while True:
        try:
            return decide(Client(given), node, rules, momentum, sent, **more), len(given) - 1
        except Missing as missing:
            assert missing.key not in given
            given[missing.key] = values.get(missing.key)


class RoomTests(unittest.TestCase):
    def test_it_makes_room_for_blocks_to_come_while_none_waits(self):
        rules, chain = Rules(depth=20, delay=60, patience=10, steps=4, room=96), grow(GENESIS, 30)
        most = 208 * 96 * 5 // 4

        def kind(room, node=chain, momentum=5, **more):
            return decide(Client(storage(chain, room=room)), node, rules, momentum, **more).kind

        self.assertEqual((kind(0), kind(most - FILL), kind(most - FILL + 1)), ("fill", "fill", "wait"))
        # Blocks and the client's clock go first.
        self.assertEqual((kind(0, momentum=50), kind(most, momentum=50)), ("tick", "tick"))
        self.assertEqual(kind(0, node=grow(chain, 4)), "follow")
        # The calls on their way count, and it leaves the storage quota that others need.
        self.assertEqual((kind(most - 2 * FILL, filling=1), kind(most - 2 * FILL, filling=2)), ("fill", "wait"))
        self.assertEqual([kind(0, spare=spare) for spare in (FILL + 512, FILL + 511)], ["fill", "wait"])
        self.assertEqual([kind(0, spare=2 * FILL + 512, filling=calls) for calls in (1, 2)], ["fill", "wait"])
        action = decide(Client(storage(chain)), chain, rules, 5)
        self.assertEqual((action.method, action.arguments), ("fill", b""))
        # Without quota it lets a root that lags behind pass blocks, as many as one input can, and waits for each call
        # to show. Block 23 came at 230 and makes the fourth one deep enough.
        for clock, more, expected in ((290, {}, "tick"), (289, {}, "wait"), (285, {"momentum": 5}, "tick"),
                                      (290, {"last": 1}, "wait"), (290, {"hold": "room"}, "wait"),
                                      (290, {"spare": FILL + 512}, "fill")):
            client = Client(learned(chain, GENESIS, 0, clock))
            action = decide(client, chain, rules, **{"momentum": 0, "spare": 0, **more})
            self.assertEqual((action.kind, action.method), (expected, None if expected == "wait" else expected))
        # A vault without such a rule asks for none.
        self.assertEqual(decide(Client(storage(chain)), chain, RULES, 5).kind, "wait")


class ShortageTests(unittest.TestCase):
    """A client that lies far behind, in a vault that has too little storage left for all the blocks at once."""

    def setUp(self):
        self.chain = grow(GENESIS, 60)
        self.node = grow(self.chain, 40)

    def decide(self, clock=None, momentum=5, room=0, **more):
        """At the clock's time `clock` the client has learned of block `h` at `10·h`. Without one all came at 0."""
        values = (storage(self.chain, room=room) if clock is None else
                  learned(self.chain, GENESIS, 0, clock, room=room))
        action = decide(Client(values), self.node, RULES, momentum, **more)
        return action.kind, action.method, len(action.headers), action.wake_at

    def test_blocks_wait_for_storage(self):
        # Each takes 208 bytes, and a call up to 256 more. Room and storage quota left count alike. The root stays where
        # it is for now.
        for blocks, sizes in ((4, (1_088, 5_000)), (2, (672, 1_087)), (1, (464, 671))):
            for size in sizes:
                for room in (0, 200, size):
                    self.assertEqual(self.decide(room=room, spare=size - room), ("follow", "relay", blocks, None))
        self.assertEqual(self.decide(spare=463), ("follow", None, 0, 10))
        # The clock has to run on all the same.
        self.assertEqual(self.decide(spare=463, momentum=10), ("follow", "tick", 0, 10))
        # Blocks that the client does not show yet need theirs first.
        sent = [(64, self.node.hash(64))]
        self.assertEqual(self.decide(spare=1_919, sent=sent), ("follow", "relay", 2, None))
        self.assertEqual(self.decide(spare=1_920, sent=sent), ("follow", "relay", 4, None))

    def test_the_root_makes_room_once_it_moves(self):
        # Block 20 came at 200 and makes the first one deep enough. A block that the root passes leaves 196 bytes.
        self.assertEqual(self.decide(249, momentum=0, spare=100), ("follow", None, 0, 10))
        # The next input's clock counts.
        self.assertEqual(self.decide(251, momentum=8, spare=100), ("follow", None, 0, 10))
        self.assertEqual(self.decide(251, momentum=9, spare=100), ("follow", "tick", 0, 10))
        # The last tick has to show before another one goes out for the room alone.
        self.assertEqual(self.decide(260, momentum=9, spare=100, last=8), ("follow", None, 0, 18))
        # A call that moves the root by four blocks can bring four.
        self.assertEqual(self.decide(289, momentum=0, spare=304), ("follow", "relay", 2, None))
        self.assertEqual(self.decide(290, momentum=0, spare=304), ("follow", "relay", 4, None))
        # What four blocks leave has to do, and that of four more once as many blocks are on their way.
        self.assertEqual(self.decide(400, momentum=0, spare=303), ("follow", "relay", 2, None))
        sent = [(64, self.node.hash(64))]
        for clock, spare, blocks in ((330, 352, 4), (329, 352, 2), (400, 351, 2)):
            self.assertEqual(self.decide(clock, momentum=0, spare=spare, sent=sent), ("follow", "relay", blocks, None))

    def test_an_answer_waits_for_storage_as_well(self):
        private = grow(self.chain, 4, salt=1, at=57)
        values, given = storage(private, Node(self.node.blocks[:58]), room=300), {}
        # Up to the client's tip a block shares its height, and takes 144 bytes.
        for spare, *expected in ((532, "answer", "relay", 4), (531, "answer", "relay", 2), (99, "answer", None, 0)):
            while True:
                try:
                    action = decide(Client({b"head": values[b"head"], **given}), self.node, RULES, 5, spare=spare)
                    break
                except Missing as missing:
                    given[missing.key] = values.get(missing.key)
            self.assertEqual([action.kind, action.method, len(action.headers)], expected)

    def test_the_last_of_the_gas_keeps_the_clock_running(self):
        more = {"spare": 1 << 20, "hold": "blocks"}
        self.assertEqual(self.decide(**more), ("follow", None, 0, 10))
        self.assertEqual(self.decide(cap=1, **more), ("follow", None, 0, 10))
        # An input for the clock can take blocks along.
        self.assertEqual(self.decide(momentum=10, **more), ("follow", "relay", 4, None))
        # An answer to a branch does not wait, but more room does.
        self.node = grow(self.chain, 30, salt=1, at=50)
        values = storage(self.chain)
        self.assertEqual(asked(values, self.node, hold="blocks")[0].method, "relay")
        # It goes on after it has overtaken the branch, until the client shows that.
        for sent in (57, 76, 80):
            action = asked(values, self.node, hold="blocks", sent=(sent, self.node.hash(sent)))[0]
            self.assertEqual((action.kind, action.method, action.height), (
                "answer", "relay", sent) if sent < 80 else ("wait", None, None))
        overtaken = asked(storage(Node(self.node.blocks[:77])), self.node, hold="blocks")[0]
        self.assertEqual((overtaken.kind, overtaken.method), ("follow", None))
        rules = Rules(depth=20, delay=60, patience=10, steps=4, room=96)
        for hold, kind in ((None, "fill"), ("room", "wait"), ("blocks", "wait")):
            self.assertEqual(decide(Client(values), self.chain, rules, 5, hold=hold).kind, kind)
        # More room waits before any block does.
        self.node = grow(self.chain, 40)
        self.assertEqual(self.decide(spare=1 << 20, hold="room"), ("follow", "relay", 4, None))


class DecisionTests(unittest.TestCase):
    def test_only_what_lies_above_the_root_and_after_the_last_input_counts(self):
        """The client that starts at a root and one whose root got there long ago get the same answers."""
        random = Random(3)
        kinds = set()
        for _ in range(300):
            root, last = random.randrange(8, 200), random.randrange(1, 100_000)
            blocks, more = random.randrange(1, 40), random.randrange(12)
            clock, momentum = 10 * blocks + random.randrange(80), random.randrange(12)
            young = Node([block(bytes(32), salt=root)])
            old = Node([*grow(GENESIS, root - 1, salt=2).blocks, *young.blocks])
            sent, given = random.randrange(more + 1), {"spare": random.choice((None, 0, 100, 700, 5_000))}
            answers = []
            for chain, at, since in ((young, 0, 0), (old, root, last)):
                chain = grow(chain, blocks, salt=1)
                node = grow(chain, more, salt=1)
                values = learned(chain, Node(chain.blocks[:at + 1]), at, clock + 10 * at, room=200, root=at, last=since)
                action, _ = asked(values, node, momentum=since + momentum, last=since,
                                  sent=(chain.height + sent, node.hash(chain.height + sent)) if sent else None, **given)
                answers.append((action.kind, action.method, action.headers, action.height and action.height - at,
                                action.wake_at and action.wake_at - since))
            self.assertEqual(*answers)
            kinds.add(answers[0][:2])
        self.assertEqual(kinds, {("follow", "relay"), ("follow", "tick"), ("follow", None), ("tick", "tick"),
                                 ("wait", None)})

    def test_it_follows_with_as_many_blocks_as_the_root_passes(self):
        client = grow(GENESIS, 30)
        for more, expected in ((0, "wait"), (3, "wait"), (4, "follow"), (9, "follow")):
            node = grow(client, more)
            action, looks = asked(storage(client), node)
            self.assertEqual((action.kind, looks), (expected, 0))
            if expected == "follow":
                self.assertEqual((action.height, action.parent), (30, client.hash(30)))
                self.assertEqual(action.headers, tuple(node.header(height) for height in range(31, 35)))
                records = b"".join(compact(header) for header in action.headers)
                self.assertEqual(action.arguments, pack(">I", 30) + client.hash(30) + pack(">I", 176) + records)
        # Somebody else may keep the clock running, and then a block need not wait for others.
        alone = Rules(depth=20, delay=60, patience=10, steps=4, least=1)
        self.assertEqual(asked(storage(client), grow(client, 1), alone)[0].kind, "follow")
        # Before the root has its depth an input takes more. The blocks on their way count for it too.
        young = grow(GENESIS, 11)
        node = grow(young, 30)
        for sent, expected in ((None, 8), (19, 8), (20, 4), (23, 4)):
            action, _ = asked(storage(young), node, sent=sent and (sent, node.hash(sent)))
            self.assertEqual((action.height, len(action.headers)), (sent or 11, expected))

    def test_it_keeps_the_clock_running(self):
        client = grow(GENESIS, 30)
        values = storage(client, last=100)
        rules = Rules(depth=20, delay=60, patience=10, steps=4, margin=2)
        action, _ = asked(values, client, rules, 107)
        self.assertEqual((action.kind, action.wake_at), ("wait", 108))
        self.assertEqual(asked(values, client, rules, 108)[0].kind, "tick")
        action, _ = asked(values, grow(client, 2), rules, 108)
        self.assertEqual((action.kind, len(action.headers)), ("follow", 2))
        # An input that the client does not show yet has kept it running.
        waiting = decide(Client(values), client, rules, 112, last=106)
        self.assertEqual((waiting.kind, waiting.wake_at), ("wait", 114))

    def test_it_answers_a_branch_piece_by_piece(self):
        public = grow(GENESIS, 40)
        private = grow(public, 30, salt=1, at=20)
        node = grow(public, 11)
        given = [private, public]
        pieces = []
        while True:
            known = given[1].height
            action, looks = asked(storage(given[0], given[1]), node)
            if action.kind != "answer":
                break
            self.assertEqual((action.height, action.parent), (known, node.hash(known)))
            self.assertLessEqual(looks, 12)
            pieces.append(len(action.headers))
            given[1] = Node(node.blocks[:known + len(action.headers) + 1])
            if work(given[1], given[1].height) > work(given[0], given[0].height):
                given.reverse()
        self.assertEqual((pieces, action.kind), ([4, 4, 3], "wait"))

    def test_after_a_piece_that_needed_too_much_gas_it_sends_less(self):
        public = grow(GENESIS, 40)
        private = grow(public, 30, salt=1, at=20)
        node = grow(public, 11)
        values = storage(private, public)
        given = {b"head": values[b"head"]}
        while True:
            try:
                kinds = [decide(Client(given), node, RULES, 0, cap=cap) for cap in (None, 2, 0)]
                break
            except Missing as missing:
                given[missing.key] = values.get(missing.key)
        self.assertEqual([(each.kind, each.method, len(each.headers)) for each in kinds],
                         [("answer", "relay", 4), ("answer", "relay", 2), ("answer", "tick", 0)])
        self.assertEqual(kinds[2].arguments, b"")
        # A cap changes nothing for a call without blocks.
        client = grow(GENESIS, 30)
        self.assertEqual(decide(Client(storage(client, last=100)), client, RULES, 110, cap=0).kind, "tick")

    def test_it_goes_on_from_what_it_has_sent(self):
        client = grow(GENESIS, 30)
        node = grow(client, 5, salt=1, at=25)
        for _ in range(2):
            # The node's chain grows by the piece that is on its way and then some.
            node = grow(node, 6, salt=1)
        values, sent, pieces = storage(client), None, []
        while True:
            action = asked(values, node, sent=sent)[0]
            if action.method is None:
                break
            pieces.append((action.kind, action.height, len(action.headers)))
            sent = action.height + len(action.headers), node.hash(action.height + len(action.headers))
        # From the block that outweighs the client's tip on, the pieces only follow.
        self.assertEqual(pieces, [("answer", 25, 4), ("answer", 29, 4), ("follow", 33, 4), ("follow", 37, 4)])
        self.assertEqual((action.kind, node.height), ("wait", 42))
        # All that the node has may be on its way.
        self.assertEqual(asked(storage(client), grow(client, 4), sent=(34, grow(client, 4).hash(34)))[0].kind, "wait")
        # What it sent counts no more once the node has left that chain.
        other = grow(client, 9, salt=2, at=25)
        self.assertEqual(asked(values, other, sent=sent)[0].height, 25)
        self.assertEqual(asked(values, other, sent=(29, node.hash(29)))[0].height, 25)
        # A branch that drops only the newest of its blocks leaves what it sent before.
        pieces = [(height, node.hash(height)) for height in (29, 33, 37, 41, 42)]
        for fork, height in ((42, 42), (41, 41), (40, 37), (33, 33), (30, 29), (28, 25)):
            other = grow(node, 46 - fork, salt=2, at=fork)
            self.assertEqual(asked(values, other, sent=pieces[-1], earlier=pieces[:-1])[0].height, height, fork)

    def test_it_sends_no_blocks_of_two_branches(self):
        client = grow(GENESIS, 30)
        node, other = grow(client, 8), grow(client, 12, salt=1, at=27)
        # The node's chain changes once it has named the client's tip, or a block that the piece has in its middle.
        for changed in (31, 33):
            mixed = Node(node.blocks[:changed] + other.blocks[changed:])
            found = asked(storage(client, last=100), mixed, momentum=101)[0]
            self.assertEqual((found.kind, found.method), ("wait", None))
            self.assertIn("has changed", found.reason)
        # The next piece has nothing of the other branch.
        self.assertEqual(asked(storage(client), Node(node.blocks[:35] + other.blocks[35:]))[0].kind, "follow")

    def test_it_says_when_the_node_is_no_help(self):
        client = grow(GENESIS, 30)
        # A node that lags, one with an equal chain of its own, and one on another chain altogether.
        for node, kind in ((Node(client.blocks[:29]), "behind"), (grow(client, 5, salt=1, at=25), "behind"),
                           (Node(client.blocks[:5]), "behind"), (grow(GENESIS, 40, salt=1), "disconnected")):
            action = asked(storage(client, root=10), node)[0]
            self.assertEqual(action.kind, kind)
            # Its operator can compare the block with other nodes.
            if node.height >= 10:
                block = 10 if kind == "disconnected" else 30
                self.assertIn(f" {block} ({client.hash(block)[::-1].hex()})", action.reason)
        lagging, _ = asked(storage(client, last=100), Node(client.blocks[:29]), momentum=110)
        self.assertEqual((lagging.kind, lagging.method), ("behind", "tick"))
        # At the root's height it still tells whether it holds the root.
        self.assertNotIn("below", asked(storage(client, root=10), Node(client.blocks[:11]))[0].reason)
        # Of two chains with the same work the client keeps its own. One block more on the other is an answer.
        other = grow(client, 5, salt=1, at=25)
        values = storage(client, other)
        self.assertEqual((asked(values, other)[0].kind, asked(values, grow(other, 1))[0].kind), ("behind", "answer"))

    def test_an_answer_that_comes_too_late_is_none(self):
        public = grow(GENESIS, 20)
        # A branch leaves the public chain after block `fork`, and the client learned of its block `h` at `10·h`. The
        # twentieth one makes the first deep enough for the root, which passes four blocks in an input.
        for fork, clock, expected in ((0, 250, "disconnected"), (0, 249, "answer"), (2, 270, "disconnected"),
                                      (2, 269, "answer"), (3, 280, "disconnected"), (4, 500, "answer")):
            values = learned(grow(public, 30, salt=1, at=fork), public, fork, clock)
            action, _ = asked(values, grow(public, 20), momentum=10)
            self.assertEqual(action.kind, expected)
            if expected == "disconnected":
                block = grow(public, 30, salt=1, at=fork).hash(fork + 1)
                self.assertIn(f"to block {fork + 1} ({block[::-1].hex()}) of another chain", action.reason)
        # Among values that were read at different times the root may have passed a block already.
        values = learned(grow(public, 30, salt=1, at=8), public, 8, 400)
        values[level_key(1)] = public.hash(1)
        self.assertEqual(asked(values, grow(public, 20), momentum=10)[0].kind, "answer")
        # Without more work on the public chain it is behind as before.
        self.assertEqual(asked(values, grow(public, 2), momentum=10)[0].kind, "behind")

    def test_a_shorter_chain_with_more_work_is_an_answer(self):
        client = grow(GENESIS, 30)
        node = grow(client, 6, bits=HARD, at=20)
        self.assertEqual(asked(storage(client), node)[0].kind, "answer")
        self.assertEqual(asked(storage(client), grow(client, 5, bits=HARD, at=20))[0].kind, "behind")

    def test_it_finds_the_highest_block_that_the_client_has(self):
        random = Random(1)
        for _ in range(400):
            node = grow(GENESIS, random.randrange(1, 90))
            fork = random.randrange(node.height + 1)
            root = random.randrange(fork + 1)
            private = grow(node, random.randrange(1, 60), salt=1, at=fork)
            known = random.randrange(fork, node.height + 1)
            values = storage(private, Node(node.blocks[:known + 1]), root=root)
            given = {b"head": values[b"head"]}
            while True:
                try:
                    found = shared(Client(given), node)
                    break
                except Missing as missing:
                    given[missing.key] = values.get(missing.key)
            self.assertEqual((found.height, found.hash), (known, node.hash(known)))
            self.assertEqual(found.work, work(node, known))
            if known <= private.height:
                self.assertLessEqual(len(given) - 1, 14)

    def test_the_command_line_asks_for_a_value_and_then_decides(self):
        client = grow(GENESIS, 30)
        node = grow(client, 5, salt=1, at=28)
        values = storage(client)
        rpc = SimpleNamespace(call=lambda method, *params: {
            "getblockcount": lambda: node.height,
            "getblockchaininfo": lambda: {"warnings": []},
            "getblockhash": lambda height: node.hash(height)[::-1].hex(),
            "getblockheader": lambda block_hash, verbose=True: {"chainwork": "46"} if verbose else next(
                block.header.hex() for block in node.blocks if block.hash[::-1].hex() == block_hash),
        }[method](*params))
        down = SimpleNamespace(call=lambda *_: (_ for _ in ()).throw(ConnectionRefusedError()))
        given = {b"head": values[b"head"]}
        # The first of the two nodes does not answer.
        arguments = ["light_relayer", "--rpc-port", "1", "--cookie", "none", "--rpc-port", "2", "--cookie", "none",
                     "decide", "--depth", "20", "--delay", "60", "--patience", "10", "--steps", "4"]
        while True:
            asked = {"momentum": 5, "values": {key.hex(): value and value.hex() for key, value in given.items()}}
            printed = StringIO()
            nodes = patch.object(light_relayer, "BitcoinRPC", lambda port, _: rpc if port == 2 else down)
            with nodes, patch("sys.argv", arguments), patch("sys.stdin", StringIO(json.dumps(asked))), \
                    redirect_stdout(printed):
                light_relayer.main()
            answer = json.loads(printed.getvalue())
            self.assertEqual((answer["node"], [alert["key"] for alert in answer["alerts"]]), (2, ["node-1-failed"]))
            if "missing" not in answer:
                break
            key = bytes.fromhex(answer["missing"])
            given[key] = values.get(key)
        self.assertGreater(len(given), 1)
        self.assertEqual((answer["kind"], answer["method"], answer["height"]), ("answer", "relay", 28))
        self.assertEqual(answer["parent"], client.hash(28).hex())
        self.assertEqual(answer["records"], b"".join(compact(node.header(height)) for height in range(29, 33)).hex())
        self.assertEqual(answer["last"], node.hash(32).hex())

    def test_the_command_line_hands_each_option_on(self):
        chain = grow(GENESIS, 30)
        key, head = b"head".hex(), storage(chain)[b"head"].hex()
        nodes, asked = "--rpc-port 8332 --cookie a --rpc-port 8342 --cookie b".split(), []

        def answer(name, said):
            def call(*given, **more):
                asked.append((name, given, more))
                return said
            return patch.object(light_relayer, name, call)

        def run(line, values):
            """What the program asks of its parts with the command line that the relayer's service gives it."""
            asked.clear()
            argv = patch("sys.argv", ["light_relayer", *nodes, *line.split()])
            view, waits = light_relayer.View("connected", chain), light_relayer.Action("wait", "")
            with argv, patch("sys.stdin", StringIO(json.dumps({"momentum": 90, "values": values}))), \
                    redirect_stdout(StringIO()), answer("look_all", [view, view]), answer("choose", (1, {})), \
                    answer("decide", waits), answer("begin", waits):
                light_relayer.main()
            return {name: (given, more) for name, given, more in asked}

        common = "decide --depth 432 --delay 6480 --patience 360 --steps 2 --room 2500 --margin 30 --lag-alert 3"
        rules = Rules(432, 6_480, 360, 2, margin=30, room=2_500)
        found = run(f"{common} --age-alert 180 --last 7 --sent 30 cd --sent 34 ab --cap 0 --spare 0 --filling 2 "
                    "--hold room", {key: head})
        self.assertEqual(found["choose"][0][1:3], (3, 180))
        (_, node, *given), more = found["decide"]
        sent = [(30, b"\xcd"), (34, b"\xab")]
        self.assertEqual((node, given, more), (chain, [rules, 90, sent, 7, 0, 0, 2, "room"], {}))
        found = run(f"{common} --last 0 --filling 0", {key: head})
        self.assertEqual(found["choose"][0][1:3], (3, None))
        self.assertEqual(found["decide"][0][3:], (90, [], 0, None, None, 0, None))
        # A vault that nobody has called yet has no client to decide from.
        self.assertEqual(run(f"{common} --last 7 --filling 0", {key: None}), {"begin": ((rules, 90, 7), {})})

    def test_evidence_from_below_the_root_goes_up_to_a_kept_block(self):
        height, refund = 108, MAIN[107].transactions[1].txid
        chain = Chain(1, MAIN)

        def call(method, *params, **_):
            if method == "getblockcount":
                return len(MAIN)
            if method == "getblockhash":
                return MAIN[params[0] - 1].hash[::-1].hex()
            if method == "getrawtransaction":
                raise RegtestError("no transaction index")
            block = next(block for block in MAIN if block.hash[::-1].hex() == params[0])
            if method == "getblockheader":
                return block.header.hex()
            return {"tx": [tx.txid[::-1].hex() for tx in block.transactions]} if params[1] else raw[block.hash].hex()

        raw = {block.hash: data for block, data in zip(MAIN, RAW)}
        # From the root on the block's own header is enough. Below it the client keeps the hashes of blocks 104 and 112,
        # besides the root's.
        for root, top in ((0, 108), (90, 108), (108, 108), (110, 110), (114, 112)):
            for witness, proof in ((True, witness_proof(chain, refund)), (False, tx_proof(chain, refund))):
                expected = pack(">IH", top, top - height + 1) + chain.headers(height, top) + proof
                proven = light_relayer.prove(SimpleNamespace(call=call), refund, root, 8, witness)
                self.assertEqual(proven, (height, expected))
        # A refund's proof can leave its coinbase out, which then goes first.
        rpc = SimpleNamespace(call=call)
        whole, without = (light_relayer.prove(rpc, refund, 90, 8, True, apart)[1] for apart in (False, True))
        coinbase = light_relayer.coinbase_of(rpc, height)
        self.assertEqual(coinbase, MAIN[107].transactions[0].stripped)
        sized = pack(">H", len(coinbase)) + coinbase
        self.assertEqual((whole.count(sized), without), (1, whole.replace(sized, bytes(2))))
        with self.assertRaises(RegtestError):
            light_relayer.prove(rpc, refund, 90, 8, False, True)

    def test_it_reads_how_deep_a_block_is_for_how_long(self):
        chain = grow(GENESIS, 30)
        client = Client(learned(chain, GENESIS, 0, 400))
        # Block 8 makes block 5 four deep, and came at 80.
        self.assertEqual((client.deep_for(5, 4), client.deep_for(5, 1), client.deep_for(0, 9)), (320, 350, FINAL))
        self.assertEqual((client.deep_for(27, 4), client.deep_for(28, 4)), (100, None))
        self.assertEqual(client.hash_at(12), chain.hash(12))
        # Below the root's difficulty a block needs more blocks on it: here twice as many.
        easy = grow(Node([block(bytes(32), HARD)]), 30)
        client = Client(learned(easy, Node(easy.blocks[:1]), 0, 400))
        self.assertEqual((client.deep_for(5, 4), client.deep_for(9, 6)), (400 - 120, 400 - 200))
        # The two above the root have no other blocks' work below them than their own.
        self.assertEqual((client.deep_for(1, 4), client.deep_for(2, 4)), (400 - 80, 400 - 90))
        # Here a look lands one block above the first that has the work.
        steeper = Client(learned(grow(easy, 9, HARD, at=10), Node(easy.blocks[:1]), 0, 400))
        self.assertEqual(steeper.deep_for(9, 2), 400 - 110)
        # Enough blocks without enough work are not deep.
        self.assertEqual((client.deep_for(23, 4), client.deep_for(24, 4), client.deep_for(27, 4)), (100, None, None))
        # A branch with more work leads, and its own blocks count from when the client learned of them.
        side = grow(chain, 6, bits=HARD, at=24)
        client = Client(learned(chain, side, 24, 400))
        self.assertEqual((client.hash_at(25), client.hash_at(30)), (side.hash(25), side.hash(30)))
        self.assertEqual((client.deep_for(25, 2), client.deep_for(20, 4)), (400 - 260, 400 - 230))
        # Blocks that the client had before their chain took the lead count from then on: here from 25 on at 330.
        values = learned(chain, GENESIS, 0, 400)
        values[b"head"] = values[b"head"][:-4] + pack(">IIIQI", 25, 0, 0, 330, 0)
        client = Client(values)
        self.assertEqual((client.deep_for(24, 1), client.deep_for(24, 2), client.deep_for(25, 1)),
                         (400 - 240, 400 - 330, 400 - 330))

    def test_below_the_root_it_knows_the_hashes_that_the_contract_keeps(self):
        chain = grow(GENESIS, 30)
        client = Client(learned(chain, GENESIS, 0, 400, root=18))
        self.assertEqual([client.hash_at(height) for height in (8, 9, 16, 18, 19)],
                         [chain.hash(8), None, chain.hash(16), chain.hash(18), chain.hash(19)])
        # The head may be older than a value: the root was below this block.
        client.values[level_key(9)] = learned(chain, GENESIS, 0, 400)[level_key(9)]
        self.assertIsNone(client.hash_at(9))

    def test_a_block_that_is_missing_makes_nothing_deep(self):
        # Blocks 5 to 8 bring the work of four, and of half as hard ones it takes those up to block 12. The root has
        # passed one that the search looks at since the head was read, which left a hash or nothing there.
        hard = grow(Node([block(bytes(32), HARD)]), 30)
        for chain, heights in ((grow(GENESIS, 30), (8,)), (hard, (8, 12))):
            values = learned(chain, Node(chain.blocks[:1]), 0, 400)
            self.assertIsNotNone(Client(values).deep_for(5, 4))
            for height in heights:
                for left in (None, bytes(32)):
                    moved = Client({**values, level_key(height): left})
                    self.assertIsNone(moved.deep_for(5, 4))

    def test_it_finds_how_deep_a_block_is_in_few_looks(self):
        """However the difficulty changes on the way, it finds what a walk from the bottom finds."""
        self.assertEqual(list(WORK.values()), [2, 4, 8, 32])
        random = Random(1)

        def most(chains, parts, longest, kinds):
            """The most looks that a block takes in random chains, whose parts each have a difficulty of their own."""
            looks = 0
            for _ in range(chains):
                chain = Node([block(bytes(32), random.choice(kinds))])
                for _ in range(parts):
                    chain = grow(chain, random.randrange(1, longest), bits=random.choice(kinds))
                looks = max(looks, *self.looks(chain, random))
            return looks

        self.assertLessEqual(most(60, 6, 40, (EASY, HARD)), 5)
        # Where the difficulty jumps with nearly every block, the blocks' own work says too little, and halves find it.
        self.assertIn(most(300, 40, 3, (EASY, 0x201fffff, 0x2007ffff)), range(light_relayer.GUESSES + 1, 16))

    def looks(self, chain, random):
        """Compares some blocks of a chain with a walk, and says how many looks each has taken."""
        values, each = learned(chain, Node(chain.blocks[:1]), 0, 10 * chain.height), WORK[chain.header(0)[72:76]]
        for height in random.sample(range(1, chain.height + 1), min(chain.height, 8)):
            depth = random.randrange(1, chain.height + 1)
            goal, given = work(chain, height - 1) + depth * each, {b"head": values[b"head"]}
            walk = (10 * (chain.height - above) for above in range(height + depth - 1, chain.height + 1)
                    if work(chain, above) >= goal)
            while True:
                try:
                    found = Client(given).deep_for(height, depth)
                    break
                except Missing as missing:
                    given[missing.key] = values.get(missing.key)
            self.assertEqual(found, next(walk, None))
            yield len(given) - 2

    def test_it_follows_the_heaviest_node_that_holds_the_root(self):
        def rpc(node, height=None, warnings=()):
            """A node that has a chain up to a height, or none that answers, with what it warns of itself."""
            def call(method, *params, **_):
                if node is None:
                    raise ConnectionRefusedError
                if method == "getblockchaininfo":
                    return {"warnings": warnings}
                if method == "getblockcount":
                    return node.height if height is None else height
                if method == "getblockhash":
                    return node.hash(params[0])[::-1].hex()
                at = next(at for at in range(node.height + 1) if node.hash(at)[::-1].hex() == params[0])
                return node.header(at).hex() if params[1:] == (False,) else {"chainwork": f"{work(node, at):064x}"}
            return SimpleNamespace(call=call)

        chain = grow(GENESIS, 30)
        root = Client(storage(chain, root=5)).root
        heavy, light = grow(chain, 3, bits=HARD, at=20), grow(chain, 4, salt=1, at=27)
        stranger = grow(GENESIS, 40, salt=2)
        for nodes, chosen, alerts in (
                ([rpc(chain)], 1, []),
                ([rpc(chain, 28), rpc(chain)], 2, []),
                ([rpc(chain, 27), rpc(chain)], 2, ["node-1-lagging"]),
                # One at the root's height holds the root, and one below it is of more use than none.
                ([rpc(chain, 5), rpc(chain)], 2, ["node-1-lagging"]),
                ([rpc(None), rpc(chain, 4)], 2, ["node-1-failed"]),
                ([rpc(chain), rpc(chain)], 1, []),
                ([rpc(None), rpc(stranger), rpc(chain, 4), rpc(chain)], 4,
                 ["node-1-failed", "node-2-disconnected", "node-3-below"]),
                # Work counts and not height.
                ([rpc(grow(heavy, 5)), rpc(chain)], 1, ["node-2-branch"]),
                ([rpc(light), rpc(chain)], 1, ["node-2-branch"]),
                # Without a chain that holds the root the decision says what is wrong.
                ([rpc(chain, 4), rpc(stranger)], 2, ["node-1-below"])):
            number, found = light_relayer.choose(light_relayer.look_all(nodes, root))
            self.assertEqual((number, sorted(found)), (chosen, alerts))
        # The cookie of a node that does not run is not there.
        gone = light_relayer.BitcoinRPC(1, Path("/nowhere/.cookie"))
        why = "The Bitcoin node does not run, or its cookie is not /nowhere/.cookie"
        for nodes, reason in (([gone], why), ([rpc(None), gone], f"Node 1: .+\\. Node 2: {why}")):
            with self.assertRaisesRegex(RegtestError, f"^{reason}$"):
                light_relayer.choose(light_relayer.look_all(nodes, root))
        self.assertEqual(light_relayer.choose(light_relayer.look_all([gone, rpc(chain)], root)),
                         (2, {"node-1-failed": f"Node 1's RPC failed. {why}"}))
        # The operator hears what a node warns of itself, whichever node the relayer follows. Older ones give one text.
        rules, disk = "Unknown new rules activated (versionbit 5)", "Disk space is low!"
        for nodes, alerts in (
                ([rpc(chain, warnings=[]), rpc(chain, warnings="")], {}),
                ([rpc(chain, warnings=[f"Warning: {rules}", disk]), rpc(chain)],
                 {"node-1-warns": f"Node 1 warns: {rules}; {disk}"}),
                ([rpc(chain), rpc(chain, 4, f"Warning: {rules}")],
                 {"node-2-below": "Node 2's tip is below the client's root", "node-2-warns": f"Node 2 warns: {rules}"}),
                ([rpc(chain), rpc(stranger, warnings=[disk])],
                 {"node-2-disconnected": "Node 2's chain does not hold the client's root",
                  "node-2-warns": f"Node 2 warns: {disk}"}),
                ([rpc(chain), rpc(chain, warnings=None)], 
                 {"node-2-failed": "Node 2's RPC failed. The Bitcoin node gave another answer than expected: "
                  "TypeError(\"'NoneType' object is not iterable\")"})):
            self.assertEqual(light_relayer.choose(light_relayer.look_all(nodes, root)), (1, alerts))

    def test_it_says_when_no_node_sees_blocks_any_more(self):
        node = grow(GENESIS, 30)

        def found(*nodes, age=180, warning=""):
            """The alerts at the time 100,000 for nodes with their heights and the times of their newest blocks."""
            views = [light_relayer.View("connected", Node(node.blocks[:height + 1]), height, seen, warning)
                     for height, seen in nodes]
            return light_relayer.choose(views, 3, age, 100_000)[1]

        fresh, old = 100_000 - 180 * 60 + 1, 100_000 - 180 * 60
        self.assertEqual((found((30, fresh)), found((30, old), age=None), found((30, None))), ({}, {}, {}))
        self.assertEqual(found((30, old)), {"node-1-old": "Node 1 has seen no block for 180 minutes"})
        self.assertEqual(list(found((29, old), (30, old))), ["node-1-old", "node-2-old"])
        self.assertEqual(sorted(found((30, fresh), (29, old), warning="!")),
                         ["node-1-warns", "node-2-old", "node-2-warns"])
        # A node that lags behind another one is old as well.
        self.assertEqual(list(found((27, old), (30, fresh))), ["node-1-lagging"])
        self.assertEqual(list(found((30, 100_000 - 59), age=1)) + list(found((30, 100_000 - 60), age=1)),
                         ["node-1-old"])
        views = [light_relayer.View("connected", Node(node.blocks[:height + 1]), height) for height in (29, 30)]
        self.assertEqual([list(light_relayer.choose(views, lag)[1]) for lag in (1, 2)], [["node-1-lagging"], []])
        for lag, age in ((0, 180), (3, 0)):
            with self.assertRaises(RegtestError):
                light_relayer.choose(views, lag, age, 100_000)

    def test_rules_have_to_fit_each_other(self):
        fitting = {"depth": 20, "delay": 60, "patience": 10, "steps": 4, "most": 8}
        for more in ({"steps": 8}, {"steps": 1}, {"margin": 9}, {"least": 1}, {"least": 8}):
            Rules(**{**fitting, **more})
        for more in ({"steps": 9}, {"steps": 0}, {"margin": 10}, {"margin": -1}, {"least": 0}, {"least": 9},
                     {"room": -1}):
            with self.assertRaises(RegtestError):
                Rules(**{**fitting, **more})

    def test_the_first_call_puts_the_client_into_the_vault(self):
        head = storage(grow(GENESIS, 3))[b"head"]
        for cut in (None, head[:-1]):
            with self.assertRaises(RegtestError):
                Client({b"head": cut})
        for momentum, last, kind in ((100, 0, "tick"), (100, 95, "wait"), (105, 95, "tick")):
            self.assertEqual(light_relayer.begin(RULES, momentum, last).kind, kind)


if __name__ == "__main__":
    unittest.main()
