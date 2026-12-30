"""Checks the owner's next step towards a deposit, on the blocks that Bitcoin Core mined for the vault."""

from contextlib import redirect_stdout
from dataclasses import replace
import io
import json
import sys
import unittest
from unittest import mock

import regtest_vault_spv_core as core
from regtest import RegtestError
from test_spv_evidence import FORK, MAIN, argument, heights
from test_spv_refund import Node, vault
from vault_evidence import spv_deposit, taproot
from vault_evidence.spv_deposit import DEPOSIT_QUOTA, Deposit, Terms, decide, payment, read_view
from vault_evidence.spv_evidence import evidence, final_evidence

FUNDED, VAULT = core.FUNDING_HEIGHT, core.Vault()
FUNDING = next(transaction for transaction in MAIN[FUNDED - 1].transactions
               if transaction.outputs[0][0] == core.VAULT_SATS)
TERMS = Terms(core.CHAIN_ID, core.CONTRACT_ID, core.DEPOSITOR, core.ZNN, core.VAULT_SATS, core.RECIPIENT,
              VAULT.refund_key, core.xonly(VAULT.internal), core.CSV_DELAY)
ADMITTED = Deposit(refund_key=TERMS.refund_key)


def step(blocks, state, deposit, terms=TERMS, confirmations=6, txid=FUNDING.txid, **more):
    return decide(read_view(Node(blocks), state, txid), state, deposit, terms, confirmations, **more)


class OutputTests(unittest.TestCase):
    def test_makes_the_output_that_the_fixture_made(self):
        self.assertEqual((TERMS.output_key, TERMS.commitment), (VAULT.output_key, VAULT.commitment()))
        self.assertTrue(TERMS.paid_by(FUNDING))
        for change in ({"amount": TERMS.amount + 1}, {"owner": b"\x01" * 20}, {"refund_key": TERMS.cooperative_key}):
            self.assertFalse(replace(TERMS, **change).paid_by(FUNDING))

    def test_pushes_the_delay_as_script_does(self):
        # `csv_leaf` of the contract's verifier has the same cases.
        for delay, push in ((1, "51"), (16, "60"), (17, "0111"), (127, "017f"), (128, "028000"), (255, "02ff00"),
                            (256, "020001"), (1008, "02f003"), (32_767, "02ff7f"), (32_768, "03008000"),
                            (65_535, "03ffff00")):
            leaf = taproot.refund_leaf(TERMS.refund_key, delay)
            self.assertEqual(leaf.hex(), f"20{TERMS.refund_key.hex()}ad{push}b2")
        for delay in (0, 65_536):
            with self.assertRaisesRegex(RegtestError, "CSV delay"):
                taproot.refund_leaf(TERMS.refund_key, delay)
        with self.assertRaisesRegex(RegtestError, "no x-only public key"):
            taproot.refund_leaf(b"\xff" * 32, 6)

    def test_derives_the_outputs_of_bip_341s_examples(self):
        # From the wallet test vectors of the BIP: an internal key, its one leaf and the output's key.
        for key, leaf, output in (
                ("187791b6f712a8ea41c8ecdd0ee77fab3e85263b37e1ec18a3651926b3a6cf27",
                 "20d85a959b0290bf19bb89ed43c916be835475d013da4b362117393e25a48229b8ac",
                 "147c9c57132f6e7ecddba9800bb0c4449251c92a1e60371ee77557b6620f3ea3"),
                ("93478e9488f956df2396be2ce6c5cced75f900dfa18e7dabd2428aae78451820",
                 "20b617298552a72ade070667e86ca63b8f5789a9fe8731ef91202a91c9f3459007ac",
                 "e4d810fd50586274face62b8a807eb9719cef49c04177cc6b76a9a4251d5450e")):
            self.assertEqual(taproot.output_key(bytes.fromhex(key), bytes.fromhex(leaf)).hex(), output)

    def test_a_key_stands_for_the_point_with_the_even_y(self):
        order, (x, y) = taproot.CURVE_ORDER, taproot.GENERATOR
        self.assertIsNone(taproot._multiply(order, taproot.GENERATOR))
        self.assertEqual(taproot._multiply(order - 1, taproot.GENERATOR), (x, taproot.FIELD - y))
        # The square root that it takes is odd for some of these keys and even for others.
        for number in range(1, 40):
            x, y = taproot._multiply(number, taproot.GENERATOR)
            self.assertEqual(taproot._point(x.to_bytes(32, "big")), (x, y if y % 2 == 0 else taproot.FIELD - y))
        for key in (bytes(31), taproot.FIELD.to_bytes(32, "big"), (5).to_bytes(32, "big")):
            with self.assertRaisesRegex(RegtestError, "no x-only public key"):
                taproot._point(key)

    def test_says_what_the_wallet_has_to_pay(self):
        rpc = mock.Mock()
        rpc.call.return_value = {"address": "bcrt1pvault"}
        self.assertEqual(payment(rpc, TERMS), {
            "outputs": [{"bcrt1pvault": "0.01250000"}, {"data": VAULT.commitment().hex()}],
            "options": {"change_position": 2}})
        rpc.call.assert_called_once_with("decodescript", VAULT.script.hex())


class DecisionTests(unittest.TestCase):
    def waits(self, action, reason):
        self.assertEqual((action.step, action.method), ("wait", None))
        self.assertIn(reason, action.reason)

    def test_admits_the_bitcoin_and_hands_the_deposit_over(self):
        state = vault(best=(None, None))
        self.waits(step(MAIN[:FUNDED - 1], state, Deposit()), "does not hold the transaction")
        self.waits(step(MAIN[:FUNDED], state, Deposit()), "2 confirmations")
        action = step(MAIN[:114], state, Deposit())
        self.assertEqual((action.step, action.method), ("admit", "admit_funding"))
        self.assertEqual(action.evidence, evidence(heights("main_headers", 49, 114), argument("funding_proof")))
        self.waits(step(MAIN[:FUNDED + 4], state, ADMITTED), "5 of the 6 confirmations")
        action = step(MAIN[:FUNDED + 5], state, ADMITTED)
        self.assertEqual((action.step, action.method, action.evidence), ("register", "register", None))
        self.assertEqual(step(MAIN[:114], state, replace(ADMITTED, registered=True)).step, "registered")

    def test_proves_by_links_what_the_checkpoint_has_passed(self):
        action = step(MAIN[:114], vault(checkpoint=103), Deposit())
        self.assertEqual((action.step, action.method), ("admit", "admit_final_funding"))
        self.assertEqual(action.evidence, final_evidence(
            103, heights("main_headers", 102, 103), argument("funding_proof")))

    def test_pays_the_fee_ahead_of_a_long_admission(self):
        state = vault(best=(None, None))
        with mock.patch.object(spv_deposit, "ONE_SEND", 3_000):
            action = step(MAIN[:114], state, Deposit())
            self.assertEqual((action.step, action.method, action.evidence), ("prepay", "prepay_admission", None))
            self.assertEqual(step(MAIN[:114], state, Deposit(prepaid=1)).step, "admit")

    def test_refuses_a_transaction_that_the_vault_would(self):
        # The commitment does not name the cooperative key, but the output shows it.
        other = taproot.GENERATOR[0].to_bytes(32, "big")
        for terms in (replace(TERMS, amount=TERMS.amount - 1), replace(TERMS, recipient=bytes(31) + b"\x01"),
                      replace(TERMS, cooperative_key=other)):
            action = step(MAIN[:114], vault(), Deposit(), terms)
            self.assertEqual((action.step, action.method), ("refused", None))
            self.assertIn("Take the bitcoin back", action.reason)
        self.assertEqual(step(MAIN[:114], vault(), Deposit(refund_key=bytes(32))).step, "refused")

    def test_waits_for_a_vault_that_follows_the_chain(self):
        self.waits(step(MAIN[:47], vault(), Deposit()), "below the vault's checkpoint")
        other = replace(vault(), checkpoint_hash=FORK[-1].hash)
        self.waits(step(MAIN[:114], other, Deposit()), "does not hold the vault's checkpoint")
        self.waits(step(MAIN[:114], vault(best=(FORK[-1].hash, 300)), Deposit()), "best tip")
        self.waits(step(MAIN[:114], vault(best=(MAIN[112].hash, 300)), Deposit()), "at least as heavy")
        # The same holds before the owner's wallet pays.
        self.assertEqual(step(MAIN[:114], vault(), Deposit(), txid=None, paid=False).step, "pay")
        self.waits(step(MAIN[:114], vault(checkpoint=10), Deposit(), txid=None, paid=False), "no relayer")
        # The depth and two moves are 103 blocks here.
        self.assertEqual(step(MAIN[:114], vault(checkpoint=11), ADMITTED).step, "register")
        self.waits(step(MAIN[:114], vault(checkpoint=10), ADMITTED), "104 blocks below the node's tip")

    def test_waits_for_storage(self):
        self.waits(step(MAIN[:114], vault(), Deposit(quota=DEPOSIT_QUOTA - 1)), "847 bytes of storage quota")
        self.assertEqual(step(MAIN[:114], vault(), Deposit(quota=DEPOSIT_QUOTA)).step, "admit")

    def test_reads_the_state_from_json(self):
        terms = {
            "chain": core.CHAIN_ID.hex(), "contract": core.CONTRACT_ID.hex(), "owner": core.DEPOSITOR.hex(),
            "asset": core.ZNN.hex(), "amount": core.VAULT_SATS, "recipient": core.RECIPIENT.hex(),
            "refundKey": VAULT.refund_key.hex(), "cooperativeKey": core.xonly(VAULT.internal).hex()}
        state = {
            "terms": terms, "txid": FUNDING.txid[::-1].hex(), "confirmations": 6,
            "vault": {"checkpoint": 48, "checkpointHash": MAIN[47].hash.hex(), "momentum": "400", "bestHash": None,
                      "bestWork": None},
            "deposit": {"refundKey": None, "registered": False, "prepaid": "0", "quota": 9_000}}

        def answer(state, node=Node(MAIN[:114])):
            argv = ["spv_deposit", "--rpc-port", "18443", "--cookie", ".cookie", json.dumps(state)]
            with mock.patch.object(sys, "argv", argv), redirect_stdout(io.StringIO()) as output, \
                    mock.patch.object(spv_deposit, "BitcoinRPC", lambda port, cookie: node):
                spv_deposit.main()
            return json.loads(output.getvalue())

        action = answer(state)
        self.assertEqual((action["step"], action["method"], action["wakeAt"]), ("admit", "admit_funding", None))
        self.assertEqual(action["evidence"], step(MAIN[:114], vault(best=(None, None)), Deposit()).evidence.hex())
        held = {**state["deposit"], "refundKey": VAULT.refund_key.hex()}
        self.assertEqual(answer({**state, "deposit": held})["step"], "register")
        self.assertEqual(answer({**state, "deposit": {**held, "registered": True}})["step"], "registered")
        parameters = {"maxHeaders": 1_700, "depth": 100, "confirmations": 14, "csvDelay": 6}
        self.assertIn("14 confirmations", answer({**state, "parameters": parameters})["reason"])
        self.assertEqual(answer({**state, "parameters": {**parameters, "csvDelay": 7}})["step"], "refused")
        node = Node(MAIN[:114])
        with mock.patch.object(node, "call", side_effect=lambda method, *params, **more: {"address": "bcrt1pvault"}
                               if method == "decodescript" else Node.call(node, method, *params, **more)):
            action = answer({**state, "txid": None}, node)
        self.assertEqual((action["step"], action["outputKey"]), ("pay", VAULT.output_key.hex()))
        self.assertEqual(action["payment"]["outputs"][1], {"data": VAULT.commitment().hex()})
        with self.assertRaisesRegex(RegtestError, "no deposit with these terms"):
            answer({**state, "terms": {**terms, "amount": 329}})


if __name__ == "__main__":
    unittest.main()
