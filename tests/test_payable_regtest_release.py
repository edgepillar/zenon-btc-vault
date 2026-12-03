from copy import deepcopy
from pathlib import Path
from struct import pack
from subprocess import CompletedProcess
import unittest
from unittest.mock import patch

from regtest import RegtestError
from vault_evidence import payable_regtest_release as release
from withdrawal_authorization import REGTEST_GENESIS


class PayableRegtestProofBTests(unittest.TestCase):
    def setUp(self):
        self.work = Path("paired-fixture")
        self.verifier = Path("proof-b-verifier")
        self.selected = release.ProofBSelection(Path("bundle.json"), "1" * 64, "2" * 64, "3" * 64)
        self.witness = {"submission": {"authorizationsSha256": "4" * 64, "bitcoinRegistrationSha256": "5" * 64}}

    @patch.object(release, "run_verifier")
    def test_verifies_the_selected_instance_and_key(self, verify):
        verify.side_effect = [
            CompletedProcess([], 0, self.selected.instance + "\n"),
            CompletedProcess([], 0,
                             f"PAYABLE_PROOF_B_INSTANCE_VERIFIED instance={self.selected.instance} "
                             f"bundle_sha256={self.selected.bundle_sha256}\n"),
        ]
        proof = release.verify_registered_proof_b(self.work, self.witness, self.verifier, self.selected)
        self.assertEqual(proof, {"instance": self.selected.instance, "bundleSha256": self.selected.bundle_sha256,
                                 "verifyingKeySha256": self.selected.key_sha256})
        self.assertEqual(verify.call_args_list[1].args[1:],
                         ("verify-payable-devnet", self.selected.bundle.resolve(), self.selected.bundle_sha256,
                          self.selected.key_sha256, self.selected.instance))

    @patch.object(release, "run_verifier")
    def test_refuses_a_different_registered_instance_without_verifying_proof_b(self, verify):
        verify.return_value = CompletedProcess([], 0, "6" * 64 + "\n")
        with self.assertRaisesRegex(RegtestError, "instance differs from the original Bitcoin registration"):
            release.verify_registered_proof_b(self.work, self.witness, self.verifier, self.selected)
        self.assertEqual(verify.call_count, 1)

    @patch.object(release, "write_private")
    @patch.object(release, "require_regtest_source")
    @patch.object(release, "run_verifier")
    def test_rejected_proof_never_creates_approval_or_starts_confirmation(self, verify, source, write):
        verify.side_effect = [CompletedProcess([], 0, self.selected.instance + "\n"),
                              CompletedProcess([], 1, "")]
        with self.assertRaisesRegex(RegtestError, "exact registered Proof B did not verify"):
            release.confirm(self.work, self.witness, self.verifier, self.selected, Path("regtest"), Path("bitcoind"))
        source.assert_not_called()
        write.assert_not_called()

    def test_receipt_requires_both_original_parents_and_sponsors(self):
        claims = []
        witness_claims = []
        payouts = []
        for index, parent, child in ((1, "a", "b"), (2, "c", "d")):
            program = bytes([index]) * 32
            target = (bytes.fromhex(REGTEST_GENESIS) + bytes([index]) * 32 + pack(">IQH", 0, 1_000_000, 34)
                      + b"\x51\x20" + program)
            claim = {"owner": str(index) * 64, "asset": str(index + 2) * 64, "input": 8 + index,
                     "target": release.regtest_target(target.hex())}
            claims.append(claim)
            witness_claims.append({"signedBytesSha256": parent * 64, "signedChildSha256": child * 64})
            payouts.append({**claim, **witness_claims[-1], "txid": parent * 64, "sponsorTxid": child * 64,
                            "block": str(index + 4) * 64, "height": 108 + index, "refundHeight": 113})
        witness = {"claims": witness_claims, "bitcoin": {"fundingHeight": 107, "fundingBlock": "e" * 64, "refundHeight": 113}}
        approval = {"schema": 1, "proofB": {"instance": self.selected.instance}, "claims": claims}
        receipt = {**approval, "payouts": payouts, "bitcoinHandoff": {"walletSupport": "disabled", "height": 107, "tip": "e" * 64}}
        release.verify_receipt(receipt, approval, witness)
        for field, value, rejection in (("signedBytesSha256", "9" * 64, "bytes differ"),
                                         ("signedChildSha256", "9" * 64, "bytes differ"),
                                         ("height", 113, "refund window")):
            with self.subTest(field=field), self.assertRaisesRegex(RegtestError, rejection):
                modified = deepcopy(receipt)
                modified["payouts"][1][field] = value
                release.verify_receipt(modified, approval, witness)


if __name__ == "__main__":
    unittest.main()
