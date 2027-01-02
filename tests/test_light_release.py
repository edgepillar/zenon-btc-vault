"""Checks when a payout from the vault on a light client may go out."""

from contextlib import redirect_stdout
from dataclasses import replace
import io
import json
from pathlib import Path
import re
import sys
import time
from types import SimpleNamespace
import unittest
from unittest import mock

from regtest import RegtestError
from tests.light_records import record as written
from tests.test_light_owner import FUNDING_TX, KEYS, TERMS as LONG_TERMS, record
from vault_evidence import light_release
from vault_evidence.light_owner import AUTHORIZED, REFUNDED, REGISTERED
from vault_evidence.light_release import decide

# The bitcoin can go back six blocks after the payment's.
TERMS = replace(LONG_TERMS, csv_delay=6)
PAID = SimpleNamespace(outputs=list(TERMS.outputs))

# The payment lies in block 100, so a refund fits block 106.
HEIGHT = 100


class Node:
    """A node at a height, with the payment in block 100 unless it is not `there`."""

    def __init__(self, height, transaction=PAID, there=True, unspent=True, minutes=10, confirmations=1):
        self.height, self.transaction, self.there, self.left, self.low = height, transaction, there, unspent, 0
        self.minutes, self.confirmations = minutes, confirmations
        self.rpc = SimpleNamespace(call=lambda method, script: {"address": f"address of {script}"})

    def find(self, txids):
        assert txids == [FUNDING_TX]
        return (FUNDING_TX, HEIGHT, self.transaction, b"") if self.there else None

    def waiting(self, txid):
        return None

    def newest(self):
        return {"height": self.height, "time": int(time.time()) - 60 * self.minutes,
                "confirmations": self.confirmations}

    def unspent(self, txid, vout):
        assert (txid, vout) == (FUNDING_TX, 0)
        return self.left


def step(node, held=record(AUTHORIZED), blocks=2, depth=2, terms=TERMS):
    return decide(held, node, terms, FUNDING_TX, depth, blocks)


class ReleaseTests(unittest.TestCase):
    def test_releases_an_authorized_payout_while_only_it_fits_the_next_blocks(self):
        found = step(Node(101))
        self.assertEqual((found.step, found.before), ("release", 106))
        self.assertIn("the next 4 blocks", found.reason)
        # The next block is 104, and 104 and 105 are left.
        self.assertEqual(step(Node(103)).step, "release")
        for height, left in ((104, 1), (105, 0), (300, 0)):
            late = step(Node(height))
            self.assertEqual((late.step, late.before), ("late", 106))
            self.assertIn(f"so {left} blocks are left", late.reason)

    def test_waits_for_the_payment_the_deposit_and_its_authorization(self):
        for found, reason in ((step(Node(101, there=False)), "chain nor its mempool holds the payment"),
                              (step(Node(100)), "1 of 2 blocks deep"),
                              (step(Node(101), None), "does not hold the deposit"),
                              (step(Node(101), record(REGISTERED)), "has not authorized")):
            self.assertEqual(found.step, "wait")
            self.assertIn(reason, found.reason)
        # No authorization that comes so late can help any more.
        self.assertEqual(step(Node(104), None).step, "late")

    def test_waits_while_the_node_may_have_lost_its_network(self):
        # A refund may fit the network's next block although the node still counts four blocks before one.
        self.assertEqual(step(Node(101, minutes=179)).step, "release")
        # A miner's clock can be ahead, but by two hours at most. Otherwise this machine's own is late.
        self.assertEqual(step(Node(101, minutes=-90)).step, "release")
        late = step(Node(101, minutes=-130))
        self.assertEqual(late.step, "wait")
        self.assertIn("130 minutes ahead of this machine's clock", late.reason)
        for minutes in (180, 9_000):
            found = step(Node(101, minutes=minutes))
            self.assertEqual(found.step, "wait")
            self.assertIn(f"no block for {minutes} minutes", found.reason)
        # What such a node has seen still counts.
        self.assertEqual(step(Node(104, minutes=9_000)).step, "late")
        self.assertEqual(step(Node(101, unspent=False, minutes=9_000)).step, "over")

    def test_looks_again_once_the_chain_has_changed_meanwhile(self):
        # A block has come on top of the one that was the newest, or another branch has taken its place.
        for confirmations in (2, -1):
            found = step(Node(101, confirmations=confirmations))
            self.assertEqual(found.step, "wait")
            self.assertIn("has changed", found.reason)
            self.assertEqual(step(Node(104, confirmations=confirmations)).step, "late")

    def test_refuses_what_the_parties_have_not_agreed_on(self):
        wrong = SimpleNamespace(outputs=[TERMS.outputs[0]])
        self.assertEqual(step(Node(101, wrong)).step, "refused")
        held = record(AUTHORIZED)
        for change in ({"depositor": b"\x99" * 20}, {"sats": 49_999}, {"amount": 701}, {"asset": b"\x23" * 10},
                       {"recipient": b"\x34" * 32},
                       {"refund_key": KEYS[1]}):
            self.assertEqual(step(Node(101), replace(held, **change)).step, "refused", change)

    def test_ends_once_the_output_is_spent_or_the_deposit_is_back(self):
        self.assertEqual(step(Node(101, unspent=False)).step, "over")
        self.assertEqual(step(Node(101), record(REFUNDED)).step, "over")

    def test_reads_what_it_is_asked_from_json(self):
        kept = written(TERMS, AUTHORIZED)
        asked = {
            "record": kept.hex(), "txid": FUNDING_TX[::-1].hex(), "from": 90, "blocks": 2,
            "rules": {"depth": 2, "csvDelay": 6},
            "terms": {
                "chain": TERMS.chain.hex(), "contract": TERMS.contract.hex(), "owner": TERMS.owner.hex(),
                "asset": TERMS.asset.hex(), "amount": TERMS.amount, "sats": TERMS.sats,
                "recipient": TERMS.recipient.hex(),
                "refundKey": KEYS[0].hex(), "cooperativeKey": KEYS[1].hex()}}

        def answer(node, **more):
            argv = ["light_release", "--rpc-port", "8332", "--cookie", ".cookie"]
            with mock.patch.object(sys, "argv", argv), redirect_stdout(io.StringIO()) as output, \
                    mock.patch.object(sys, "stdin", io.StringIO(json.dumps({**asked, **more}))), \
                    mock.patch.object(light_release, "Node", lambda rpc, low: node):
                light_release.main()
            return json.loads(output.getvalue())

        found = answer(Node(101))
        self.assertEqual((found["step"], found["method"], found["before"]), ("release", None, 106))
        script = f"5120{TERMS.recipient.hex()}"
        self.assertEqual(found["payout"], {
            "txid": FUNDING_TX[::-1].hex(), "vout": 0, "height": 100, "sats": TERMS.sats, "script": script,
            "address": f"address of {script}"})
        self.assertEqual((answer(Node(101), record=None)["step"], answer(Node(104))["payout"]), ("wait", None))
        # With mainnet's rules the refund's output is another one, and so are the terms that the payment commits to.
        mainnet = {"depth": 144, "csvDelay": 1_008}
        self.assertEqual(answer(Node(300), rules=mainnet, blocks=144)["step"], "refused")
        paid = SimpleNamespace(outputs=list(replace(TERMS, csv_delay=1_008).outputs))
        self.assertEqual(answer(Node(300, paid), rules=mainnet, blocks=144)["before"], 1_108)
        self.assertIn("101 of 144 blocks deep", answer(Node(200, paid), rules=mainnet, blocks=144)["reason"])
        with self.assertRaisesRegex(RegtestError, "no time"):
            answer(Node(101), blocks=4)

    def test_the_signers_program_finds_the_last_writer(self):
        """It looks how deep the input lies whose index the vault's record has last."""
        path = Path(__file__).resolve().parents[1] / "research/zeno-multi-asset-vault/light-release.ts"
        program = path.read_text(encoding="utf-8")
        start, end = map(int, re.search(r"^const WRITER = \[(\d+), (\d+)\] as const$", program, re.M).groups())
        for state in (REGISTERED, AUTHORIZED, REFUNDED):
            held = written(TERMS, state, changed=70_000_000_001)
            self.assertEqual((int.from_bytes(held[start:end], "big"), held[start - 1], end - start),
                             (70_000_000_001, state, 8))


if __name__ == "__main__":
    unittest.main()
