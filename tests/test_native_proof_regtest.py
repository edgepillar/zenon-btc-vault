"""Check the order of the release proof gate at the Bitcoin boundary."""

from pathlib import Path
import unittest
from unittest.mock import patch

from regtest import RegtestError
from vault_evidence import native_proof_regtest as gate


class NativeProofReleaseTests(unittest.TestCase):
    def test_missing_bundle_refused_before_reading_registration(self):
        with (
            patch.object(Path, "is_file", return_value=False),
            patch.object(gate, "read_json") as read_json,
            patch.object(gate, "release") as release,
        ):
            with self.assertRaisesRegex(RegtestError, "requires a proof bundle"):
                gate.confirm(Path("/regtest-fixture"), None)
        read_json.assert_not_called()
        release.assert_not_called()

    def test_failed_verification_refused_before_release(self):
        instance = "ab" * 32
        selection = {"inputSha256": "cd" * 32}
        intent = {**selection, "instance": instance}
        with (
            patch.object(Path, "is_file", return_value=True),
            patch.object(Path, "exists", return_value=False),
            patch.object(gate, "regtest_registration", return_value={}),
            patch.object(gate, "read_json", return_value=intent),
            patch.object(gate, "authenticated_witness", return_value=(None, {}, b"", selection)),
            patch.object(gate, "proof_selection", return_value={"instance": instance}),
            patch.object(gate, "artifact_digest", return_value="ef" * 32),
            patch.object(gate, "verify_selected_proof", side_effect=RegtestError("Proof refused")) as verify,
            patch.object(gate, "release") as release,
        ):
            with self.assertRaisesRegex(RegtestError, "Proof refused"):
                gate.confirm(Path("/regtest-fixture"), None)
        verify.assert_called_once()
        release.assert_not_called()

    def test_replaced_registration_refused_before_selecting_a_key(self):
        with (
            patch.object(gate, "artifact_digest", return_value="ab" * 32),
            patch.object(gate, "registered_statement") as choose,
        ):
            with self.assertRaisesRegex(RegtestError, "original proof registration differs"):
                gate.proof_selection(Path("/regtest-fixture"), {}, "cd" * 32)
        choose.assert_not_called()
