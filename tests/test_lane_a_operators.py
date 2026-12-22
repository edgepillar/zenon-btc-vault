from decimal import Decimal
import unittest
from unittest.mock import patch

from lane_a.swap import FEE_CHILD_VSIZE, PAYOUT_VSIZE
from lane_a.timing import require_fee_reserve
from regtest import COIN, RegtestError
from tests.lane_a_operators import COINS, Purse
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
        self.outputs = {address: round(Decimal(amount) * COIN) for output in outputs for address, amount in output.items()}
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
