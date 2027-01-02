"""Checks the decisions of a deposit's owner in the vault that holds a light client, against chains and storage made up
here. `tests/light_vault_world.py` checks the reading of the client's depth against the contract."""

from contextlib import redirect_stdout
from dataclasses import replace
import io
import json
from pathlib import Path
import re
import sys
from types import SimpleNamespace
import unittest
from unittest import mock

from regtest import RegtestError, RPCError
from tests.light_records import record as written
from tests.test_light_relayer import GENESIS, RAW, grow, learned as stored
from tests.test_spv_evidence import MAIN
from vault_evidence import light_owner
from vault_evidence.light_owner import (
    AUTHORIZED, CSV_DELAY, FUNDING, READING, REFUND, REFUNDED, REGISTERED, LightTerms, Settled, Vault, agreed, deposit,
    refund, vault_key)
from vault_evidence.light_relayer import FILL, KEPT, LEVEL, PIECE, Client
from vault_evidence.spv_deposit import ALL
from vault_evidence.spv_evidence import hash256

CONTRACT = Path(__file__).resolve().parents[1] / "research/zeno-multi-asset-vault/contract-light-client"
# The x coordinates of the generator and of twice it are keys on the curve.
KEYS = (bytes.fromhex("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"),
        bytes.fromhex("c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"))
# With a payment in block 10 the bitcoin can go back from block 32 on.
TERMS = LightTerms(bytes(range(32)), bytes(32), b"\x11" * 20, b"\x22" * 32, 700, b"\x33" * 32, *KEYS, 22, sats=50_000)
ROOM = 208 * 96
FUNDING_TX, REFUND_TX = b"\xf1" * 32, b"\xf2" * 32
PAID = SimpleNamespace(outputs=list(TERMS.outputs))


class Node:
    """A node with a chain and transactions in some of its blocks, whose coinbases have `coinbase` bytes."""

    def __init__(self, chain, held, coinbase=200, mempool={}, unspent=True):
        self.chain, self.held, self.mempool, self.left = chain, held, mempool, unspent
        self.coinbase = bytes(at % 251 for at in range(coinbase))
        self.height, self.low = chain.height, 0

    def hash(self, height):
        return self.chain.hash(height)

    def find(self, txids, spends=None):
        assert spends in (None, (FUNDING_TX, 0))
        return next(((txid, *self.held[txid], self.coinbase) for txid in txids if txid in self.held), None)

    def waiting(self, txid):
        return self.mempool.get(txid)

    def unspent(self, txid, vout):
        assert (txid, vout) == (FUNDING_TX, 0)
        return self.left

    def prove(self, txid, height, root, witness, apart=False):
        assert height == self.held[txid][0]
        return b" ".join([b"proof of", txid, *[b"witness"] * witness, *[b"apart"] * apart])


def record(state=1, coinbase=b"", depositor=TERMS.owner):
    return Vault(depositor, TERMS.asset[-10:], TERMS.amount, TERMS.sats, TERMS.recipient, TERMS.refund_key, state,
                 coinbase)


def learned(*chains, room=ROOM, **more):
    """What a client stores in a vault that takes deposits."""
    return stored(*chains, room=room, **more)


class ContractTests(unittest.TestCase):
    def test_the_terms_commit_to_what_the_contract_takes(self):
        lines = (CONTRACT / "fixture.txt").read_text(encoding="ascii").splitlines()
        fixture = dict(line.split(" ", 1) for line in lines if " " in line)
        chain, contract, recipient, refund_key = (
            bytes.fromhex(fixture[name]) for name in ("chain_id", "contract_id", "recipient", "refund_key"))
        znn = bytes(22) + bytes.fromhex("14e66318c6318c6318c6")
        terms = LightTerms(chain, contract, bytes(1) + b"\xa1" * 19, znn, int(fixture["deposit"]), recipient,
                           refund_key, KEYS[0], CSV_DELAY, sats=int(fixture["payout_sats"]))
        # The contract's tests register with this funding, whose transaction carries the commitment.
        self.assertEqual(fixture["admit"].count(terms.commitment.hex()), 1)
        self.assertEqual(terms.outputs, ((1_250_000, b"\x51\x20" + terms.output_key),
                                         (0, b"\x6a\x20" + terms.commitment)))

    def test_the_numbers_are_those_of_the_contract(self):
        source, rules = ((CONTRACT / f"src/{name}.rs").read_text(encoding="utf-8") for name in ("lib", "regtest"))

        def number(text, name):
            return int(re.search(rf"\b{name}: u\d+ = ([\d_]+);", text)[1])

        def settled(name):
            return Settled(*map(int, re.search(rf"{name}: Settled = Settled {{\s*depth: (\d+),\s*delay: (\d+),", rules)
                                .groups()))

        self.assertEqual([number(source, name) for name in ("REGISTERED", "AUTHORIZED", "REFUNDED", "FILL")],
                         [REGISTERED, AUTHORIZED, REFUNDED, FILL])
        self.assertEqual([number(rules, name) for name in ("CSV_DELAY", "ROOM")], [CSV_DELAY, light_owner.ROOM])
        self.assertEqual((settled("FUNDING"), settled("REFUND")), (FUNDING, REFUND))
        self.assertIn(f"const LEAST_ROOM: u32 = {LEVEL} * ROOM;", source)
        # A hash of 32 bytes and its leaf for each of the blocks that share one.
        self.assertEqual(KEPT, 96 // int(re.search(r"kept: (\d+),", rules)[1]))


class DepositTests(unittest.TestCase):
    def test_it_registers_once_the_client_has_settled_the_funding(self):
        chain = grow(GENESIS, 30)
        # Block 10 holds the funding, and block 11 makes it two deep at the clock's time 110.
        client = Client(learned(chain, GENESIS, 0, 130))
        node = Node(chain, {FUNDING_TX: (10, PAID)})
        early = deposit(client, None, node, TERMS, FUNDING_TX, 15, 20)
        self.assertEqual((early.step, early.wake_at), ("wait", 25))
        self.assertIn("deep enough for 20 of the 30", early.reason)
        last = deposit(Client(learned(chain, GENESIS, 0, 139)), None, node, TERMS, FUNDING_TX, 15, 20)
        self.assertEqual((last.step, last.wake_at), ("wait", 16))
        late = Client(learned(chain, GENESIS, 0, 140))
        step = deposit(late, None, node, TERMS, FUNDING_TX, 15, 20)
        self.assertEqual((step.step, step.method, step.evidence), ("register", "register", b"proof of " + FUNDING_TX))
        self.assertEqual(deposit(late, record(), node, TERMS, FUNDING_TX, 15, 20).step, "registered")

    def test_it_pays_only_into_a_vault_that_follows_the_node_and_runs(self):
        chain = grow(GENESIS, 30)
        client = Client(learned(chain, GENESIS, 0, 300))
        self.assertEqual(deposit(client, None, Node(chain, {}), TERMS, None, 20, 20).step, "pay")
        # The vault has too little room for the blocks to come.
        full = Client(learned(chain, GENESIS, 0, 300, room=ROOM - 1))
        paid = Node(chain, {FUNDING_TX: (10, PAID)})
        for node, txid in ((Node(chain, {}), None), (paid, FUNDING_TX)):
            step = deposit(full, None, node, TERMS, txid, 20, 20)
            self.assertEqual(step.step, "wait")
            self.assertIn("room for 95 blocks to come and takes no deposit below 96", step.reason)
            self.assertNotEqual(deposit(full, None, node, TERMS, txid, 20, 20, room=95).step, "wait")
        # The room is there, but not the storage quota for the deposit's own record.
        for spare, expected in ((None, ("pay", "register")), (260, ("pay", "register")), (259, ("wait", "wait"))):
            steps = [deposit(client, None, node, TERMS, txid, 20, 20, spare=spare)
                     for node, txid in ((Node(chain, {}), None), (paid, FUNDING_TX))]
            self.assertEqual(tuple(step.step for step in steps), expected)
        self.assertIn("259 bytes of storage quota left, and a deposit takes 260", steps[0].reason)
        # A payment that waits, one that the wallet has replaced, and one whose outputs it has moved meanwhile.
        moved = SimpleNamespace(outputs=PAID.outputs[::-1])
        for mempool, expected, reason in (({FUNDING_TX: PAID}, "wait", "waits in the node's mempool"),
                                          ({}, "wait", "If its fee was raised"),
                                          ({FUNDING_TX: moved}, "refused", "can still replace it")):
            step = deposit(client, None, Node(chain, {}, mempool=mempool), TERMS, FUNDING_TX, 20, 20)
            self.assertEqual(step.step, expected)
            self.assertIn(reason, step.reason)
        # The client's tip is not on the node's chain, or nobody has called the vault for long.
        other = grow(GENESIS, 31, salt=1)
        for node, expected in ((Node(other, {}), "wait"), (Node(grow(chain, 1), {}), "pay")):
            self.assertEqual(deposit(client, None, node, TERMS, None, 20, 20).step, expected)
        self.assertIn("no relayer", deposit(client, None, Node(chain, {}), TERMS, None, 21, 20).reason)
        # The time counts from the last input on.
        later = Client(learned(chain, GENESIS, 0, 300, last=5_000))
        self.assertEqual([deposit(later, None, Node(chain, {}), TERMS, None, momentum, 20).step
                          for momentum in (5_020, 5_021)], ["pay", "wait"])
        # The owner's node still catches up with the network.
        self.assertIn("The node's chain ends at block 29 and the client's at 30",
                      deposit(client, None, Node(grow(GENESIS, 29), {}), TERMS, None, 20, 20).reason)

    def test_it_refuses_what_the_vault_cannot_take(self):
        chain = grow(GENESIS, 30)
        client = Client(learned(chain, GENESIS, 0, 400))
        wrong = SimpleNamespace(outputs=[TERMS.outputs[0]])
        self.assertEqual(deposit(client, None, Node(chain, {FUNDING_TX: (10, wrong)}), TERMS, FUNDING_TX, 20, 20).step,
                         "refused")
        long = Node(chain, {FUNDING_TX: (10, PAID)}, coinbase=light_owner.LONGEST_FUNDING + 2)
        step = deposit(client, None, long, TERMS, FUNDING_TX, 20, 20)
        self.assertEqual(step.step, "refused")
        self.assertIn("too long", step.reason)
        longest = Node(chain, {FUNDING_TX: (10, PAID)}, coinbase=light_owner.LONGEST_FUNDING)
        self.assertEqual(deposit(client, None, longest, TERMS, FUNDING_TX, 20, 20).step, "register")
        # The owner has taken the bitcoin back already, or can do so with the next block. The vault keeps what it holds.
        for blocks, unspent, expected in ((0, True, "register"), (1, True, "refused"), (0, False, "refused")):
            later = Node(grow(chain, blocks), {FUNDING_TX: (10, PAID)}, unspent=unspent)
            step = deposit(client, None, later, TERMS, FUNDING_TX, 20, 20)
            self.assertEqual(step.step, expected)
            self.assertEqual(deposit(client, record(), later, TERMS, FUNDING_TX, 20, 20).step, "registered")
        self.assertIn("has spent the payment's output", step.reason)
        # Not on the node's chain yet, or not in the client's best chain.
        self.assertIn("nor its mempool holds the payment", deposit(client, None, Node(chain, {}), TERMS, FUNDING_TX, 20,
                                                               20).reason)
        branch = grow(chain, 3, salt=2, at=8)
        forked = Node(branch, {FUNDING_TX: (10, PAID)})
        self.assertEqual(deposit(Client(learned(chain, branch, 8, 400)), None, forked, TERMS, FUNDING_TX, 20, 20).step,
                         "wait")

    def test_it_authorizes_the_payout_for_an_owner_who_asks_for_that(self):
        chain = grow(GENESIS, 30)
        client, node = Client(learned(chain, GENESIS, 0, 140)), Node(chain, {FUNDING_TX: (10, PAID)})
        for held, asked, expected, method in (
                (None, True, "register", "register"), (record(), False, "registered", None),
                (record(), True, "authorize", "authorize"), (record(AUTHORIZED), True, "authorized", None),
                (record(AUTHORIZED), False, "registered", None), (record(REFUNDED), True, "refused", None)):
            step = deposit(client, held, node, TERMS, FUNDING_TX, 15, 20, authorize=asked)
            self.assertEqual((step.step, step.method), (expected, method))

    def test_reads_the_deposit_from_json(self):
        chain = grow(GENESIS, 30)
        node = Node(chain, {})
        node.rpc = SimpleNamespace(call=lambda method, script: {"address": f"address of {script}"})
        asked = {
            "momentum": 20, "from": 0, "deposit": {"txid": None},
            "values": {key.hex(): value.hex() for key, value in learned(chain, GENESIS, 0, 300).items()},
            "terms": {
                "chain": TERMS.chain.hex(), "contract": TERMS.contract.hex(), "owner": TERMS.owner.hex(),
                "asset": TERMS.asset.hex(), "amount": TERMS.amount, "sats": TERMS.sats,
                "recipient": TERMS.recipient.hex(),
                "refundKey": KEYS[0].hex(), "cooperativeKey": KEYS[1].hex()}}
        for csv_delay in (light_owner.CSV_DELAY, 1_008):
            asked["rules"] = {"kept": 8, "settled": {"depth": 144, "delay": 2_160}, "csvDelay": csv_delay, "room": 0}
            terms = replace(TERMS, csv_delay=csv_delay)
            argv = ["light_owner", "--rpc-port", "8332", "--cookie", ".cookie", "deposit"]
            with mock.patch.object(sys, "argv", argv), redirect_stdout(io.StringIO()) as output, \
                    mock.patch.object(sys, "stdin", io.StringIO(json.dumps(asked))), \
                    mock.patch.object(light_owner, "Node", lambda *_: node):
                light_owner.main()
            answer = json.loads(output.getvalue())
            self.assertEqual((answer["step"], answer["outputKey"]), ("pay", terms.output_key.hex()))
            self.assertEqual(answer["payment"]["outputs"], [
                {f"address of 5120{terms.output_key.hex()}": "0.00050000"}, {"data": terms.commitment.hex()}])
        self.assertNotEqual(replace(TERMS, csv_delay=1_008).output_key, TERMS.output_key)
        # Terms that no vault takes stop before anybody pays.
        self.assertEqual(agreed(asked["terms"], 22), TERMS)
        for more in ({"amount": 1}, {"amount": (1 << 64) - 1}, {"sats": 330}, {"sats": ALL}):
            agreed({**asked["terms"], **more}, 22)
        for more in ({"amount": 0}, {"amount": 1 << 64}, {"sats": 329}, {"sats": ALL + 1}, {"owner": "11" * 19},
                     {"recipient": "00" * 32}):
            with self.assertRaises(RegtestError):
                agreed({**asked["terms"], **more}, 22)


class RefundTests(unittest.TestCase):
    def test_it_asks_for_the_refund_once_the_client_has_settled_it(self):
        chain = grow(GENESIS, 30)
        node = Node(chain, {REFUND_TX: (20, None)})
        def ask(clock, kept, node, refunds):
            client = Client(learned(chain, GENESIS, 0, clock))
            return refund(client, kept, node, TERMS.owner, FUNDING_TX, refunds, 100)

        early = ask(300, record(), node, [b"\x00" * 32, REFUND_TX])
        # Block 26 makes block 20 seven deep, at 260.
        self.assertEqual((early.step, early.wake_at), ("wait", 120))
        step = ask(320, record(), node, [REFUND_TX])
        self.assertEqual((step.step, step.method), ("refund", "refund"))
        self.assertEqual(step.evidence, b"proof of " + REFUND_TX + b" witness")
        for kept, expected in ((record(REFUNDED), "refunded"), (None, "unknown"),
                               (record(depositor=b"\x99" * 20), "unknown")):
            self.assertEqual(ask(320, kept, node, [REFUND_TX]).step, expected)
        for elsewhere, reason in (({"mempool": {REFUND_TX: PAID}}, "A refund waits"),
                                  ({}, "no refund has gone out yet"),
                                  ({"unspent": False}, "Another transaction than the refunds")):
            found = ask(320, record(), Node(chain, {}, **elsewhere), [b"\x00" * 32, REFUND_TX])
            self.assertEqual(found.step, "wait")
            self.assertIn(reason, found.reason)
        # A refund whose own output is spent as well shows only from the configured block on.
        self.assertNotIn("looked from", found.reason)
        node = Node(chain, {}, unspent=False)
        node.low = 25
        self.assertIn("It has looked from block 25 on", ask(320, record(), node, [REFUND_TX]).reason)

    def test_a_block_up_to_the_root_is_settled(self):
        chain = grow(GENESIS, 30)
        # The client's clock says nothing about such a block, and it holds no more of it than a hash, if that.
        for root, expected in ((21, "refund"), (20, "refund"), (19, "wait")):
            client = Client(learned(chain, GENESIS, 0, 300, root=root))
            node = Node(chain, {REFUND_TX: (20, None)})
            step = refund(client, record(), node, TERMS.owner, FUNDING_TX, [REFUND_TX], 100)
            self.assertEqual(step.step, expected)
        # It has to be the root of the node's chain.
        for root in (20, 21):
            client = Client(learned(grow(GENESIS, 30, salt=1), GENESIS, 0, 300, root=root))
            step = refund(client, record(), node, TERMS.owner, FUNDING_TX, [REFUND_TX], 100)
            self.assertEqual(step.step, "wait")
            self.assertIn("is not on the node's chain", step.reason)

    def test_it_says_when_nobody_keeps_the_client_running(self):
        chain = grow(GENESIS, 30)
        node, waits = Node(chain, {REFUND_TX: (20, None)}), Node(chain, {}, mempool={REFUND_TX: PAID})
        # The client has had its last input at Momentum 0.
        for clock, node, reason in ((300, node, "deep enough for 40 of the 60"), (300, waits, "A refund waits")):
            client = Client(learned(chain, GENESIS, 0, clock))
            steps = [refund(client, record(), node, TERMS.owner, FUNDING_TX, [REFUND_TX], momentum, 20)
                     for momentum in (20, 21)]
            self.assertEqual([step.step for step in steps], ["wait", "wait"])
            self.assertIn(reason, steps[0].reason)
            self.assertNotIn("no relayer", steps[0].reason)
            self.assertTrue(steps[1].reason.startswith(steps[0].reason + ". No input has reached the client since "
                                                       "Momentum 0. "), steps[1].reason)
            self.assertIn("no relayer", steps[1].reason)
        # What the client has settled is paid back all the same.
        client = Client(learned(chain, GENESIS, 0, 320))
        settled = Node(chain, {REFUND_TX: (20, None)})
        self.assertEqual(refund(client, record(), settled, TERMS.owner, FUNDING_TX, [REFUND_TX], 21, 20).step, "refund")

    def test_reads_the_refund_from_json(self):
        chain = grow(GENESIS, 30)
        values = {**learned(chain, GENESIS, 0, 300), vault_key(FUNDING_TX, 0): written(TERMS, REGISTERED)}
        asked = {
            "momentum": 721, "owner": TERMS.owner.hex(),
            "values": {key.hex(): value.hex() for key, value in values.items()},
            "rules": {"kept": 8, "settled": {"depth": 7, "delay": 60}, "csvDelay": 22, "room": 96},
            "deposit": {"txid": FUNDING_TX[::-1].hex(), "refunds": [REFUND_TX[::-1].hex()]}}
        # Two hours without an input are too many, unless the configuration says otherwise.
        for quiet, silent in (({}, True), ({"quiet": 721}, False)):
            argv = ["light_owner", "--rpc-port", "8332", "--cookie", ".cookie", "refund"]
            with mock.patch.object(sys, "argv", argv), redirect_stdout(io.StringIO()) as output, \
                    mock.patch.object(sys, "stdin", io.StringIO(json.dumps({**asked, **quiet}))), \
                    mock.patch.object(light_owner, "Node", lambda *_: Node(chain, {REFUND_TX: (20, None)})):
                light_owner.main()
            answer = json.loads(output.getvalue())
            self.assertEqual((answer["step"], answer["wakeAt"]), ("wait", "741"))
            self.assertEqual("no relayer" in answer["reason"], silent, answer)

    def test_a_long_coinbase_goes_first_in_pieces(self):
        chain = grow(GENESIS, 30)
        client = Client(learned(chain, GENESIS, 0, 400))
        node = Node(chain, {REFUND_TX: (20, None)}, coinbase=3 * PIECE)
        coinbase = node.coinbase
        reading = bytes(32) + (2 * PIECE).to_bytes(4, "big") + bytes(READING - 36)
        steps = [refund(client, record(coinbase=kept), node, TERMS.owner, FUNDING_TX, [REFUND_TX], 100)
                 for kept in (b"", reading, hash256(coinbase) + bytes(32), b"\x01" * 64)]
        self.assertEqual([(step.step, step.at) for step in steps],
                         [("coinbase", 0), ("coinbase", 2 * PIECE), ("refund", None), ("coinbase", 0)])
        self.assertEqual((steps[0].evidence, steps[1].evidence), (coinbase[:PIECE], coinbase[2 * PIECE:]))
        self.assertTrue(steps[2].evidence.endswith(b" witness apart"))
        for size, expected in ((light_owner.WHOLE, "refund"), (light_owner.WHOLE + 1, "coinbase")):
            node = Node(chain, {REFUND_TX: (20, None)}, coinbase=size)
            step = refund(client, record(), node, TERMS.owner, FUNDING_TX, [REFUND_TX], 100)
            self.assertEqual(step.step, expected)


class NodeTests(unittest.TestCase):
    def test_its_proofs_carry_the_coinbase_or_leave_it_out(self):
        raw = {block.hash: data for block, data in zip(MAIN, RAW)}

        def call(method, *params, **_):
            if method == "getblockcount":
                return len(MAIN)
            if method == "getblockhash":
                return MAIN[params[0] - 1].hash[::-1].hex()
            if method == "getrawtransaction":
                raise RegtestError("no transaction index")
            if method == "gettxout":
                return None
            block = next(block for block in MAIN if block.hash[::-1].hex() == params[0])
            if method == "getblockheader":
                return block.header.hex()
            return {"tx": [tx.txid[::-1].hex() for tx in block.transactions]} if params[1] else raw[block.hash].hex()

        node = light_owner.Node(SimpleNamespace(call=call), low=90)
        refunding = MAIN[107].transactions[1]
        self.assertEqual(node.find([refunding.txid])[:2], (refunding.txid, 108))
        self.assertIsNone(light_owner.Node(SimpleNamespace(call=call), low=109).find([refunding.txid]))
        coinbase = MAIN[107].transactions[0].stripped
        _, _, found, carried = node.find([refunding.txid])
        self.assertEqual((found.txid, carried), (refunding.txid, coinbase))
        proofs = [node.prove(refunding.txid, 108, 100, *how) for how in ((False,), (True,), (True, True))]
        self.assertEqual([proof.count(coinbase) for proof in proofs], [1, 1, 0])
        # Another branch takes the place of the block once the node has named its height.
        with mock.patch("vault_evidence.light_owner.find", return_value=(refunding.txid, 107)), \
                self.assertRaisesRegex(LookupError, "not in the loaded blocks"):
            node.find([refunding.txid])

    def test_the_mempool_holds_a_transaction_or_not(self):
        held = MAIN[107].transactions[1]

        def call(method, txid, *more):
            self.assertEqual((txid, more), (held.txid[::-1].hex(), (0,) if method == "getrawtransaction" else ()))
            if code is not None:
                raise RPCError(method, code)
            return {"getmempoolentry": {"vsize": 150}, "getrawtransaction": held.raw.hex()}[method]

        node = light_owner.Node(SimpleNamespace(call=lambda *_: 100))
        node.rpc = SimpleNamespace(call=call)
        code = None
        self.assertEqual(node.waiting(held.txid).outputs, held.outputs)
        code = -5
        self.assertIsNone(node.waiting(held.txid))
        code = -28
        with self.assertRaises(RPCError):
            node.waiting(held.txid)

    def test_it_names_blocks_to_the_node_as_the_node_does(self):
        shown = MAIN[107].hash[::-1].hex()
        answers = {("getblockcount",): 108, ("getblockhash", 108): shown, ("getblockheader", shown): {"time": 5}}
        node = light_owner.Node(SimpleNamespace(call=lambda *call: answers[call]))
        self.assertEqual((node.low, node.hash(108), node.newest()), (0, MAIN[107].hash, {"time": 5}))

    def test_an_output_that_the_mempool_spends_is_spent(self):
        asked = []
        node = light_owner.Node(SimpleNamespace(call=lambda *call: asked.append(call)))
        self.assertFalse(node.unspent(FUNDING_TX, 1))
        self.assertEqual(asked[-1], ("gettxout", FUNDING_TX[::-1].hex(), 1, True))


class RecordTests(unittest.TestCase):
    def test_a_record_reads_as_the_contract_writes_it(self):
        for read in (b"", b"\x07" * 64, b"\x08" * READING):
            vault = Vault.read(written(TERMS, AUTHORIZED, read))
            self.assertEqual(vault, record(AUTHORIZED, read))
        self.assertEqual(Vault.read(written(TERMS, REFUNDED)), record(REFUNDED))
        self.assertEqual([len(written(TERMS, state)) for state in (AUTHORIZED, REFUNDED)], [196, 119])
        for wrong in (written(TERMS, AUTHORIZED)[:-1], written(TERMS, REFUNDED) + bytes(77),
                      written(TERMS, AUTHORIZED, b"\x07" * 63)):
            with self.assertRaises(RegtestError):
                Vault.read(wrong)
        self.assertEqual(vault_key(FUNDING_TX, 0).hex()[:8], light_owner.sha3_256(b"vault" + FUNDING_TX + bytes(4))
                         .hexdigest()[:8])
        self.assertEqual((FUNDING.depth, REFUND.delay), (2, 60))


if __name__ == "__main__":
    unittest.main()
