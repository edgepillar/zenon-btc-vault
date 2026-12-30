"""Checks what a watcher from outside sees of the light client in a vault."""

from contextlib import redirect_stdout
import io
import json
from struct import pack
import sys
from types import SimpleNamespace
import unittest
from unittest import mock

from regtest import RegtestError
from tests.light_records import record as written
from tests.test_light_owner import FUNDING_TX, TERMS
from tests.test_light_relayer import GENESIS, Node, grow, learned, place
from vault_evidence import light_status
from vault_evidence.light_owner import AUTHORIZED, vault_key
from vault_evidence.light_relayer import PLACE_SIZE, Client, Missing
from vault_evidence.light_status import survey
from vault_evidence.spv_evidence import Header


def held_by(chain):
    """What a client stores that has only seen this chain."""
    return learned(chain, GENESIS, 0, 10 * chain.height)


def look(values, node, momentum=50, behind=3, silent=60):
    """The survey of a caller who fetches one value after another."""
    given = {b"head": values[b"head"]}
    while True:
        try:
            return survey(Client(given), node, momentum, behind, silent)
        except Missing as missing:
            assert missing.key not in given
            given[missing.key] = values.get(missing.key)


class StatusTests(unittest.TestCase):
    def test_a_client_that_keeps_up_has_no_findings(self):
        chain = grow(GENESIS, 30)
        for more in range(4):
            seen, findings = look(held_by(chain), grow(chain, more))
            self.assertEqual((seen, findings), (
                {"root": 0, "tip": 30, "node": 30 + more, "lacks": more, "lastInput": 0, "room": 0,
                 # As Bitcoin shows them.
                 "rootHash": chain.hash(0)[::-1].hex(), "tipHash": chain.hash(30)[::-1].hex()}, {}))
        # A node that is not up to date yet says nothing against the client.
        self.assertEqual(look(held_by(chain), grow(GENESIS, 28))[1], {})

    def test_it_names_a_client_that_lags_or_that_nobody_calls(self):
        chain = grow(GENESIS, 30)
        self.assertEqual(look(held_by(chain), grow(chain, 3), momentum=60)[1], {})
        seen, findings = look(held_by(chain), grow(chain, 4), momentum=61)
        self.assertEqual((seen["lacks"], list(findings)), (4, ["silent", "behind"]))
        self.assertIn("for 61 Momentums", findings["silent"])
        self.assertIn("lacks 4", findings["behind"])
        # The time counts from the last input on.
        values = learned(chain, GENESIS, 0, 300, last=5_000)
        self.assertEqual([list(look(values, chain, momentum=momentum)[1]) for momentum in (5_060, 5_061)],
                         [[], ["silent"]])
        # A node that has got to the root says nothing against the client either.
        self.assertEqual(look(learned(chain, GENESIS, 0, 300, root=10), grow(GENESIS, 10))[1], {})

    def test_it_names_another_branch(self):
        chain = grow(GENESIS, 30)
        # The client has five blocks of its own from block 28 on, and the node two.
        node = grow(chain, 2, salt=1, at=28)
        own = grow(chain, 5, salt=2, at=28)
        # It has not seen the node's branch, or it has and prefers its own, which has more work.
        for values, missing in ((held_by(own), 2), (learned(own, node, 28, 400), 0)):
            seen, findings = look(values, node)
            self.assertEqual((seen["lacks"], list(findings)), (missing, ["branch"]), findings)
            self.assertIn(f"with block 30 ({own.hash(30)[::-1].hex()}), which", findings["branch"])
        # A node on another chain altogether, or below the root.
        values = held_by(chain)
        values[b"head"] = place(chain, 10) + values[b"head"][PLACE_SIZE:]
        self.assertEqual(look(values, grow(GENESIS, 40, salt=3))[1], {
            "disconnected": f"The node's chain does not hold the client's root 10 ({chain.hash(10)[::-1].hex()})"})
        self.assertEqual(list(look(values, grow(GENESIS, 9), momentum=61)[1]), ["node", "silent"])

    def test_a_node_that_sees_no_blocks_may_have_lost_its_network(self):
        chain = grow(GENESIS, 30)
        # The blocks here have the time 0.
        for age, now, expected in ((None, 1 << 30, []), (180, 10_799, []), (180, 10_800, ["old"])):
            self.assertEqual(list(survey(Client(held_by(chain)), chain, 50, 3, 60, age=age, now=now)[1]), expected)
        self.assertEqual(list(survey(Client(held_by(chain)), grow(chain, 4), 50, 3, 60, age=1, now=60)[1]),
                         ["old", "behind"])
        # What counts is the time in the newest block.
        header = grow(chain, 1).header(31)
        newer = Node([*chain.blocks, Header(header[:68] + pack("<I", 7_200) + header[72:])])
        for now, expected in ((7_200 + 10_799, []), (7_200 + 10_800, ["old"])):
            self.assertEqual(list(survey(Client(held_by(chain)), newer, 50, 3, 60, age=180, now=now)[1]), expected)

    def test_it_passes_on_what_the_node_warns_of(self):
        chain = grow(GENESIS, 30)
        values = held_by(chain)
        values[b"head"] = place(chain, 10) + values[b"head"][PLACE_SIZE:]
        for node, expected in (
                (chain, []), (grow(GENESIS, 40, salt=3), ["disconnected"]), (grow(GENESIS, 9), ["node"])):
            _, findings = survey(Client(values), node, 50, 3, 60, warning="Disk space is low!")
            self.assertEqual(list(findings), [*expected, "warning"])
            self.assertEqual(findings["warning"], "The node warns: Disk space is low!")

    def test_a_vault_without_room_takes_no_deposit(self):
        chain = grow(GENESIS, 30)
        client = Client(learned(chain, GENESIS, 0, 300, room=208 * 96 - 1))
        for room, expected in ((0, []), (95, []), (96, ["room"])):
            seen, findings = survey(client, chain, 50, 3, 60, room)
            self.assertEqual((seen["room"], list(findings)), (95, expected))

    def test_reads_what_it_is_asked_from_json(self):
        chain = grow(GENESIS, 30)
        kept = written(TERMS, AUTHORIZED)
        key = vault_key(FUNDING_TX, 0)

        def answer(values, warnings=(), **more):
            asked = {"momentum": 50, "behind": 3, "silent": 60, "txid": FUNDING_TX[::-1].hex(), **more,
                     "values": {name.hex(): value and value.hex() for name, value in values.items()}}
            argv = ["light_status", "--rpc-port", "8332", "--cookie", ".cookie"]
            with mock.patch.object(sys, "argv", argv), redirect_stdout(io.StringIO()) as output, \
                    mock.patch.object(sys, "stdin", io.StringIO(json.dumps(asked))), \
                    mock.patch.object(light_status, "BitcoinRPC", lambda *_: SimpleNamespace(
                        call=lambda method: {"getblockchaininfo": {"warnings": warnings}}[method])), \
                    mock.patch.object(light_status, "Node", lambda rpc: chain):
                light_status.main()
            return json.loads(output.getvalue())

        values = held_by(chain)
        self.assertEqual(answer(values), {"missing": key.hex()})
        self.assertEqual(answer({**values, key: kept})["deposit"], "authorized")
        self.assertEqual(answer({**values, key: None})["deposit"], "none")
        whole = answer(values, txid=None)
        self.assertEqual((whole["deposit"], whole["tip"], whole["findings"]), (None, 30, {}))
        # That name asks the caller for a value, so a whole answer may not have it.
        self.assertNotIn("missing", whole)
        self.assertIn("old", answer(values, txid=None, age=180)["findings"])
        self.assertEqual(answer(values, ["Disk space is low!"], txid=None)["findings"],
                         {"warning": "The node warns: Disk space is low!"})
        with self.assertRaisesRegex(RegtestError, "no light client yet"):
            answer({b"head": None})


if __name__ == "__main__":
    unittest.main()
