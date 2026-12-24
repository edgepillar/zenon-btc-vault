"""Checks the light client's relayer against chains and storage made up here. `tests/light_vault_world.py` plays it
against the contract."""

from random import Random
from struct import pack
import unittest

from regtest import RegtestError
from vault_evidence.light_relayer import Client, Missing, Rules, decide, level_key, shared
from vault_evidence.spv_evidence import Header, compact

EASY, HARD = 0x207fffff, 0x203fffff
RULES = Rules(depth=20, patience=10, steps=4)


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
    return sum(2 if each.header[72:76] == pack("<I", EASY) else 4 for each in node.blocks[1:height + 1])


def place(node, height):
    return node.hash(height) + pack(">4I", height, 0, 0, 0) + work(node, height).to_bytes(32, "big") + bytes(40)


def storage(best, *others, root=0, last=0):
    """What a client with these chains stores."""
    values = {b"head": place(best, root) + place(best, best.height) + pack(">QQ", 0, last)}
    for chain in (best, *others):
        for height in range(root + 1, chain.height + 1):
            level, record = values.get(level_key(height), b""), place(chain, height) + bytes(24)
            if chain.hash(height) not in level:
                values[level_key(height)] = level + record
    return values


def asked(values, node, rules=RULES, momentum=0):
    """The decision of a caller who fetches one value after another, and how many it needed besides the head."""
    given = {b"head": values[b"head"]}
    while True:
        try:
            return decide(Client(given), node, rules, momentum), len(given) - 1
        except Missing as missing:
            assert missing.key not in given
            given[missing.key] = values.get(missing.key)


class DecisionTests(unittest.TestCase):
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
        # Before the root has its depth an input takes more.
        young = grow(GENESIS, 19)
        self.assertEqual(len(asked(storage(young), grow(young, 30))[0].headers), 8)

    def test_it_keeps_the_clock_running(self):
        client = grow(GENESIS, 30)
        values = storage(client, last=100)
        rules = Rules(depth=20, patience=10, steps=4, margin=2)
        action, _ = asked(values, client, rules, 107)
        self.assertEqual((action.kind, action.wake_at), ("wait", 108))
        self.assertEqual(asked(values, client, rules, 108)[0].kind, "tick")
        action, _ = asked(values, grow(client, 2), rules, 108)
        self.assertEqual((action.kind, len(action.headers)), ("follow", 2))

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

    def test_it_says_when_the_node_is_no_help(self):
        client = grow(GENESIS, 30)
        # A node that lags, one with an equal chain of its own, and one on another chain altogether.
        for node, kind in ((Node(client.blocks[:29]), "behind"), (grow(client, 5, salt=1, at=25), "behind"),
                           (Node(client.blocks[:5]), "behind"), (grow(GENESIS, 40, salt=1), "disconnected")):
            self.assertEqual(asked(storage(client, root=10), node)[0].kind, kind)
        lagging, _ = asked(storage(client, last=100), Node(client.blocks[:29]), momentum=110)
        self.assertEqual(lagging.kind, "tick")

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

    def test_a_vault_without_a_client_is_an_error(self):
        with self.assertRaises(RegtestError):
            Client({b"head": None})


if __name__ == "__main__":
    unittest.main()
