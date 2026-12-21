from dataclasses import replace
from decimal import Decimal
import hashlib
import unittest
from unittest.mock import Mock, call, patch

from mock_release import Withdrawal
from regtest import (
    BitcoinRPC,
    REFUND_SEQUENCE,
    RegtestError,
    VAULT_SATS,
    register_release,
)
from regtest_taproot import FundingBlock, REFUND_DELAY, open_in_release_window
from withdrawal_authorization import REGTEST_GENESIS


class RegisterReleaseTests(unittest.TestCase):
    def setUp(self):
        self.withdrawal = Withdrawal(
            source_network="synthetic",
            domain_id="vault-demo",
            outbox_id="withdrawal-1",
            txid="12" * 32,
            vout=0,
            amount_sats=100_000,
            recipient_script_pubkey="0014" + "56" * 20,
        )
        self.raw = "01ab"
        self.tx_input = {
            "txid": self.withdrawal.txid,
            "vout": self.withdrawal.vout,
            "sequence": REFUND_SEQUENCE,
            "txinwitness": ["3001", "01", "51"],
        }
        self.payout = {
            "value": Decimal("0.00100000"),
            "scriptPubKey": {"hex": self.withdrawal.recipient_script_pubkey},
        }
        self.decoded = {
            "txid": "34" * 32,
            "vin": [self.tx_input],
            "vout": [self.payout],
            "locktime": 0,
        }
        self.vault_script = "0020" + hashlib.sha256(bytes.fromhex("51")).hexdigest()
        self.funding = {
            "confirmations": 1,
            "scriptPubKey": {"hex": self.vault_script},
            "value": Decimal("0.01000000"),
        }
        self.fee_child = "02ab"
        self.decoded_child = {
            "vin": [{"txid": self.decoded["txid"], "vout": 0}],
            "vout": [{"value": Decimal("0.00999000")}],
        }
        self.rpc = Mock(spec=BitcoinRPC)
        self.rpc.call.side_effect = [self.decoded, self.funding, [{"allowed": True}]]

    def register(self, *, fee_child=None):
        return register_release(
            self.rpc, self.withdrawal, self.raw, vault_script=self.vault_script, fee_child=fee_child,
        )

    def assert_rejected_before_mempool_check(self, reason):
        with self.assertRaisesRegex(RegtestError, reason):
            self.register()
        self.rpc.call.assert_called_once_with("decoderawtransaction", self.raw)

    def test_registers_exact_bytes_after_bitcoin_validation(self):
        registered = self.register()
        self.assertEqual(registered.release_signed_transaction(self.withdrawal), self.raw)
        self.assertEqual(
            self.rpc.call.call_args_list,
            [
                call("decoderawtransaction", self.raw),
                call("gettxout", self.withdrawal.txid, self.withdrawal.vout, False),
                call("testmempoolaccept", [self.raw]),
            ],
        )

    def test_rejects_wrong_outpoint(self):
        self.tx_input["vout"] = 1
        self.assert_rejected_before_mempool_check("Release outpoint")

    def test_rejects_wrong_amount(self):
        self.payout["value"] -= Decimal("0.00000001")
        self.assert_rejected_before_mempool_check("Release amount")

    def test_rejects_wrong_recipient(self):
        self.payout["scriptPubKey"]["hex"] = "52"
        self.assert_rejected_before_mempool_check("Release recipient")

    def test_rejects_additional_output(self):
        self.decoded["vout"].append(self.payout)
        self.assert_rejected_before_mempool_check("one input and one output")

    def test_rejects_refund_branch(self):
        self.tx_input["txinwitness"][1] = ""
        self.assert_rejected_before_mempool_check("expected vault branch")

    def test_rejects_wrong_sighash(self):
        self.tx_input["txinwitness"][0] = "3002"
        self.assert_rejected_before_mempool_check("SIGHASH_ALL")

    def test_rejects_delayed_release(self):
        self.decoded["locktime"] = 2
        self.assert_rejected_before_mempool_check("immediately spendable")

    def test_rejects_wrong_sequence(self):
        self.tx_input["sequence"] = 1
        self.assert_rejected_before_mempool_check("input sequence")

    def test_rejects_wrong_witness_script(self):
        self.tx_input["txinwitness"][2] = "52"
        self.assert_rejected_before_mempool_check("witness does not match")

    def test_rejects_unconfirmed_or_missing_funding(self):
        self.funding["confirmations"] = 0
        for funding in (None, self.funding):
            with self.subTest(funding=funding):
                self.rpc.call.side_effect = [self.decoded, funding]
                with self.assertRaisesRegex(RegtestError, "confirmed funding output"):
                    self.register()

    def test_rejects_wrong_funding_script(self):
        self.funding["scriptPubKey"]["hex"] = "0020" + "00" * 32
        with self.assertRaisesRegex(RegtestError, "Funding output does not match"):
            self.register()

    def test_rejects_wrong_funding_amount(self):
        self.funding["value"] += Decimal("0.00000001")
        with self.assertRaisesRegex(RegtestError, "confirmed funding amount"):
            self.register()

    def test_rejects_a_spend_bitcoin_core_will_not_accept(self):
        self.rpc.call.side_effect = [self.decoded, self.funding, [{"allowed": False}]]
        with self.assertRaisesRegex(RegtestError, "Bitcoin Core rejected"):
            self.register()

    def configure_package(self, candidate_block):
        self.withdrawal = replace(self.withdrawal, amount_sats=VAULT_SATS)
        self.payout["value"] = self.funding["value"]
        self.rpc.call.side_effect = [self.decoded, self.funding, self.decoded_child, candidate_block]

    def test_registers_only_the_zero_fee_parent_after_block_validation(self):
        self.configure_package({"hex": "01"})
        registered = self.register(fee_child=self.fee_child)
        self.assertEqual(registered.release_signed_transaction(self.withdrawal), self.raw)
        self.rpc.call.assert_called_with("generateblock", "raw(51)", [self.raw, self.fee_child], False)

    def test_rejects_package_with_unrelated_child(self):
        self.configure_package({})
        self.decoded_child["vin"][0]["txid"] = "35" * 32
        with self.assertRaisesRegex(RegtestError, "must spend the registered release payout"):
            self.register(fee_child=self.fee_child)
        self.rpc.call.assert_called_with("decoderawtransaction", self.fee_child)

    def test_rejects_package_for_a_child_without_a_fee(self):
        self.configure_package({})
        self.decoded_child["vout"][0]["value"] = self.funding["value"]
        with self.assertRaisesRegex(RegtestError, "must pay a positive fee"):
            self.register(fee_child=self.fee_child)

    def test_requires_an_unsubmitted_candidate_block(self):
        self.configure_package({})
        with self.assertRaisesRegex(RegtestError, "unsubmitted candidate block"):
            self.register(fee_child=self.fee_child)

    def test_rejects_package_for_parent_with_a_fee(self):
        with self.assertRaisesRegex(RegtestError, "zero-fee parent"):
            self.register(fee_child=self.fee_child)

    def test_checks_the_vault_against_its_own_funding_amount(self):
        self.funding["value"] = Decimal("0.02000000")
        with self.assertRaisesRegex(RegtestError, "confirmed funding amount"):
            self.register()
        self.rpc.call.side_effect = [self.decoded, self.funding, [{"allowed": True}]]
        registered = register_release(
            self.rpc, self.withdrawal, self.raw, vault_script=self.vault_script, funding_sats=2_000_000,
        )
        self.assertEqual(registered.release_signed_transaction(self.withdrawal), self.raw)

    def test_registers_a_zero_fee_parent_for_its_own_funding_amount(self):
        self.funding["value"] = Decimal("0.02000000")
        self.withdrawal = replace(self.withdrawal, amount_sats=2_000_000)
        self.payout["value"] = self.funding["value"]
        self.decoded_child["vout"][0]["value"] = Decimal("0.01999000")
        self.rpc.call.side_effect = [self.decoded, self.funding, self.decoded_child, {"hex": "01"}]
        registered = register_release(
            self.rpc, self.withdrawal, self.raw, vault_script=self.vault_script,
            fee_child=self.fee_child, funding_sats=2_000_000,
        )
        self.assertEqual(registered.release_signed_transaction(self.withdrawal), self.raw)
        self.rpc.call.assert_called_with("generateblock", "raw(51)", [self.raw, self.fee_child], False)

    def test_refuses_an_invalid_funding_amount(self):
        for funding_sats in (0, -1, True, 1.0):
            with self.subTest(funding_sats=funding_sats), self.assertRaisesRegex(RegtestError, "positive integer"):
                register_release(self.rpc, self.withdrawal, self.raw, vault_script=self.vault_script,
                                 funding_sats=funding_sats)


class TaprootOpeningWindowTests(unittest.TestCase):
    def setUp(self):
        self.rpc = Mock(spec=BitcoinRPC)
        self.withdrawal = Withdrawal(
            source_network="zenon:69", domain_id="1", outbox_id="unit-control",
            txid="12" * 32, vout=0, amount_sats=100_000,
            recipient_script_pubkey="5120" + "56" * 32,
        )
        self.funding = FundingBlock(100, "34" * 32, "5120" + "78" * 32)
        self.payload = bytes(range(32))
        self.opener = Mock(return_value=self.payload)
        self.cutoff = self.funding.height + REFUND_DELAY - 1

    def open(self):
        return open_in_release_window(self.rpc, self.withdrawal, self.funding, self.opener)

    def test_returns_the_exact_payload_while_funding_is_eligible(self):
        with patch("regtest_taproot.current_funding_tip", side_effect=[100, 101]) as check_funding:
            self.assertIs(self.open(), self.payload)
        self.opener.assert_called_once_with()
        self.assertEqual(check_funding.call_args_list,
                         [call(self.rpc, self.withdrawal, self.funding, REGTEST_GENESIS)] * 2)

    def test_skips_the_opener_at_the_refund_cutoff(self):
        with patch("regtest_taproot.current_funding_tip", return_value=self.cutoff):
            with self.assertRaisesRegex(RegtestError, "release window has closed"):
                self.open()
        self.opener.assert_not_called()

    def test_rechecks_the_refund_cutoff_after_opening(self):
        with patch("regtest_taproot.current_funding_tip", side_effect=[100, self.cutoff]):
            with self.assertRaisesRegex(RegtestError, "release window has closed"):
                self.open()
        self.opener.assert_called_once_with()

    def test_rechecks_the_registered_funding_block_after_opening(self):
        changed = RegtestError("The confirmed vault block changed")
        with patch("regtest_taproot.current_funding_tip", side_effect=[100, changed]):
            with self.assertRaisesRegex(RegtestError, "confirmed vault block changed"):
                self.open()
        self.opener.assert_called_once_with()
