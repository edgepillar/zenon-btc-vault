from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from decimal import Decimal
from types import SimpleNamespace
import threading
import unittest
from unittest.mock import Mock, patch

from lane_a.swap import FEE_CHILD_VSIZE, PAYOUT_VSIZE
from lane_a.timing import require_fee_reserve
from regtest import COIN, RegtestError
from tests.lane_a_operators import COINS, Purse, run_programs, run_swap
from tests.regtest_lane_a_operators import PURSE_SATS, Regtest
from tests.signet_lane_a_operators import Signet

ADDRESS, KEY = "tb1purse", "tr(secret)"


class Node:
    """The RPC calls behind a purse with the given coins. It keeps what the purse asked it to sign."""

    def __init__(self, *sats, descriptor="tr(public)#00000000", private=True):
        self.coins = [{"txid": f"{n:064x}", "vout": 1, "amount": Decimal(value) / COIN} for n, value in enumerate(sats)]
        self.info = {"descriptor": descriptor, "checksum": "11111111", "hasprivatekeys": private}

    def call(self, method, *params, timeout=15):
        return getattr(self, method)(*params)

    def getdescriptorinfo(self, key):
        return self.info

    def deriveaddresses(self, descriptor):
        return [ADDRESS]

    def scantxoutset(self, action, objects):
        assert (action, objects) == ("start", [f"addr({ADDRESS})"])
        return {"success": True, "unspents": self.coins}

    def createpsbt(self, inputs, outputs):
        self.inputs = inputs
        self.outputs = {address: round(Decimal(amount) * COIN)
                        for output in outputs for address, amount in output.items()}
        return "psbt"

    def descriptorprocesspsbt(self, psbt, descriptors):
        assert (psbt, descriptors) == ("psbt", [f"{KEY}#11111111"])
        return {"complete": True, "hex": "signed"}

    def sendrawtransaction(self, raw):
        assert raw == "signed"
        return "txid"


@patch("tests.lane_a_operators.note", new=lambda event, **fields: None)
class PurseTests(unittest.TestCase):
    def test_the_rest_comes_back_if_it_is_worth_an_output(self):
        # Two inputs with two and with three outputs have 212 and 255 vB.
        for held, change in ((3_000 + 212, None), (3_000 + 255 + 329, None), (3_000 + 255 + 330, 330)):
            with self.subTest(held=held):
                node = Node(1_000, held - 1_000)
                Purse(node, KEY, 1).pay({"a": 1_000, "b": 2_000})
                self.assertEqual(node.outputs, {"a": 1_000, "b": 2_000, **({ADDRESS: change} if change else {})})
                self.assertEqual(len(node.inputs), 2)

    def test_it_pays_nothing_that_it_cannot_pay_in_full(self):
        node = Node(1_000, 2_211)
        with self.assertRaisesRegex(RegtestError, "lacks 1 sats"):
            Purse(node, KEY, 1).pay({"a": 1_000, "b": 2_000})
        self.assertFalse(hasattr(node, "outputs"))

    def test_the_key_is_a_private_taproot_key(self):
        for node in (Node(private=False), Node(descriptor="wpkh(public)#00000000")):
            with self.subTest(info=node.info), self.assertRaisesRegex(RegtestError, "private Taproot key"):
                Purse(node, KEY, 1)


class FakeParty:
    """A party whose wallet still holds its coin, locked as a program leaves it that did not end by itself."""

    def __init__(self, name, *, answers=True):
        self.name, self.answers, self.locked, self.sent = name, answers, True, None
        self.ended = threading.Event()

    def address(self):
        return f"{self.name}'s address"

    def balance(self):
        return COINS[self.name]

    def end_program(self):
        self.ended.set()

    def call(self, method, *params, wallet):
        assert wallet == self.name
        if not self.answers:
            raise RegtestError("no answer")
        if method == "lockunspent":
            self.locked = not params[0]
            return True
        assert method == "sendall" and not self.locked
        self.sent = params[0]
        return {"txid": f"{self.name}'s txid"}


@patch("tests.lane_a_operators.note", new=lambda event, **fields: None)
class FailureTests(unittest.TestCase):
    def setUp(self):
        self.zenon = Mock()
        self.network = SimpleNamespace(
            terms=Signet.terms, feerate=1, timeout_seconds=1, poll_seconds=0, stopped=threading.Event(), rpc=Mock(),
            purse=Mock(address=ADDRESS))
        # Like the real one, it ends only when it is told to.
        self.network.run = self.network.stopped.wait

    def swap(self, *parties, error=None):
        outcomes = {"depositor": {"status": "claimed"}, "counterparty": {"status": "paid"}}
        with patch("tests.lane_a_operators.operators", return_value=nullcontext(parties)), \
                patch("tests.lane_a_operators.run_programs", side_effect=error, return_value=outcomes), \
                patch("tests.lane_a_operators.check_bitcoin"), patch("builtins.print"):
            run_swap(self.network, None, None, "payout")

    def test_the_coins_go_back_after_a_failure_too(self):
        for error in (None, RegtestError("a program failed")):
            depositor, counterparty = FakeParty("depositor"), FakeParty("counterparty")
            with self.subTest(error=error), \
                    self.assertRaisesRegex(RegtestError, "a program failed") if error else nullcontext():
                self.swap(depositor, counterparty, error=error)
            self.assertEqual((depositor.sent, counterparty.sent), ([ADDRESS], [ADDRESS]))

    def test_one_partys_node_cannot_keep_the_other_partys_coins(self):
        counterparty = FakeParty("counterparty")
        with self.assertRaisesRegex(RegtestError, "no answer"):
            self.swap(FakeParty("depositor", answers=False), counterparty)
        self.assertEqual(counterparty.sent, [ADDRESS])

    def programs(self, play):
        self.parties = FakeParty("depositor"), FakeParty("counterparty")
        with ThreadPoolExecutor() as pool, \
                patch("tests.lane_a_operators.run_program", side_effect=lambda party, *_, **__: play(party)):
            return run_programs(self.network, pool, self.zenon, "payout", 0, *self.parties)

    def test_the_lock_expires_at_once_when_the_depositor_took_a_refund(self):
        # Also in a scenario that should have paid out: blocks can come too fast for the payout.
        for status, skips in (("claimed", 0), ("refunded", 1)):
            outcomes = {"depositor": {"status": status}, "counterparty": {"status": "any"}}
            with self.subTest(status=status):
                self.assertEqual(self.programs(lambda party: outcomes[party.name]), outcomes)
                self.assertEqual(self.zenon.ask.call_count, skips)

    def test_the_counterparty_does_not_wait_for_a_depositor_that_failed(self):
        def play(party):
            if party.name == "counterparty":
                self.assertTrue(party.ended.wait(30))
            raise RegtestError(f"The {party.name}'s program failed")
        with self.assertRaisesRegex(RegtestError, "depositor's program failed"):
            self.programs(play)
        self.zenon.ask.assert_called_once()


@patch("tests.lane_a_operators.note", new=lambda event, **fields: None)
class AmountTests(unittest.TestCase):
    def test_a_swap_costs_what_the_third_signet_pilot_left(self):
        purse = Purse(Node(*PURSE_SATS), KEY, Signet(None, KEY).feerate)
        self.assertEqual(purse.rest(purse.coins(), COINS), 0)

    def test_each_partys_coin_covers_what_its_program_needs(self):
        terms = Signet.terms
        # The vault, and its funding with one input and no change, 111 vB at twice the feerate.
        self.assertGreaterEqual(COINS["depositor"], terms.vault_sats + 111)
        require_fee_reserve(COINS["counterparty"], PAYOUT_VSIZE, FEE_CHILD_VSIZE, terms.feerate)

    def test_regtest_rehearses_the_terms_of_signet(self):
        differing = {name for name, value in vars(Signet.terms).items() if value != getattr(Regtest.terms, name)}
        self.assertEqual(differing, {"bitcoin_genesis"})


if __name__ == "__main__":
    unittest.main()
