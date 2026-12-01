"""Check the order of the release proof gate at the Bitcoin boundary."""

from hashlib import sha256
from itertools import product
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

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

    def test_changed_retained_proof_refused_before_replaying_checkpoint(self):
        work = Path("/regtest-fixture")
        with (
            patch.object(Path, "is_file", return_value=True),
            patch.object(Path, "exists", return_value=False),
            patch.object(gate, "artifact_digest", return_value="ab" * 32) as digest,
            patch.object(gate, "authenticated_witness") as replay,
            patch.object(gate, "verify_selected_proof") as verify,
            patch.object(gate.praxis_payout, "open_payout") as opening,
            patch.object(gate, "release") as release,
        ):
            with self.assertRaisesRegex(RegtestError, "retained Proof B digest differs"):
                gate.confirm(work, None, proof_b_sha="cd" * 32)
        digest.assert_called_once_with(work / gate.BUNDLE, 16_384)
        replay.assert_not_called()
        verify.assert_not_called()
        opening.assert_not_called()
        release.assert_not_called()

    def test_replaced_registration_refused_before_selecting_a_key(self):
        with (
            patch.object(gate, "artifact_digest", return_value="ab" * 32),
            patch.object(gate, "registered_statement") as choose,
        ):
            with self.assertRaisesRegex(RegtestError, "original proof registration differs"):
                gate.proof_selection(Path("/regtest-fixture"), {}, "cd" * 32)
        choose.assert_not_called()

    def test_sealed_workspace_requires_the_original_seal(self):
        work = Path("/regtest-fixture")
        with patch.object(Path, "exists", lambda path: path == work / gate.praxis_payout.SEAL):
            with self.assertRaisesRegex(RegtestError, "requires the pre-Settlement seal"):
                gate.selected_seal(work, "ab" * 32, None)
        with (
            patch.object(Path, "exists", lambda path: path == work / "acceptance.json"),
            patch.object(gate.praxis_payout, "read_json", return_value={"praxisSealSha256": "cd" * 32}),
        ):
            with self.assertRaisesRegex(RegtestError, "requires the pre-Settlement seal"):
                gate.selected_seal(work, "ab" * 32, None)

    def test_registered_wrapper_requires_a_seal_before_release(self):
        work = Path("/regtest-fixture")
        for schema in gate.praxis_payout.WRAPPER_REGISTRATION_SCHEMAS:
            with (
                self.subTest(schema=schema),
                patch.object(Path, "exists", lambda path: path == work / gate.REGISTRATION),
                patch.object(gate, "read_json", return_value={"schema": schema}),
            ):
                with self.assertRaisesRegex(RegtestError, "registered Praxis wrapper requires the pre-Settlement seal"):
                    gate.selected_seal(work, "ab" * 32, None)

    def test_registration_pins_the_wrapper_against_the_native_key(self):
        work = Path("/regtest-fixture")
        native_key, wrapper_key, wrapper_pin = "01" * 32, "02" * 32, "03" * 32
        manifest = {
            "Schema": "zenon-btc-vault/praxis-wrapper-setup-v1", "SourceVerifyingKeySHA256": native_key,
            "Stage": {"VerifyKey": {"SHA256": wrapper_key}},
        }
        with (
            patch.object(gate, "proof_command", return_value=Mock(returncode=0, stdout="04" * 32)),
            patch.object(gate, "artifact_digest", side_effect=lambda path, _: {
                "setup.json": "05" * 32, "release-bn254.vk": native_key, "praxis-release-wrapper.vk": wrapper_key,
            }[path.name]),
            patch.object(gate.praxis_payout, "pinned_record", return_value=manifest) as pinned,
        ):
            direct = gate.registered_statement(work, "contract", "target", "signed")
            wrapped = gate.registered_statement(work, "contract", "target", "signed", wrapper_pin)
            self.assertEqual(wrapped, {**direct, "schema": 2, "praxisWrapperSetupSha256": wrapper_pin})
            pinned.assert_called_once_with(work / "praxis-wrapper", "setup.json", wrapper_pin)
            for schema in (3, 4, 5):
                selected = gate.registered_statement(work, "contract", "target", "signed", wrapper_pin, schema=schema)
                self.assertEqual(selected, {**wrapped, "schema": schema})
                with self.assertRaisesRegex(RegtestError, "requires the wrapper setup digest"):
                    gate.registered_statement(work, "contract", "target", "signed", schema=schema)
            with self.assertRaisesRegex(RegtestError, "Invalid proof registration schema"):
                gate.registered_statement(work, "contract", "target", "signed", wrapper_pin, schema=7)
            manifest["SourceVerifyingKeySHA256"] = "06" * 32
            with self.assertRaisesRegex(RegtestError, "differs from the registered verification keys"):
                gate.registered_statement(work, "contract", "target", "signed", wrapper_pin)

    def test_sp1_registration_pins_the_outer_key_and_program(self):
        work = Path("/regtest-fixture")
        profile = gate.praxis_payout
        key_hashes = {
            "setup.json": "05" * 32, "release-bn254.vk": "01" * 32,
            profile.SP1_VERIFYING_KEY: profile.SP1_VERIFYING_KEY_SHA256,
        }
        with (
            patch.object(gate, "proof_command", return_value=Mock(returncode=0, stdout="04" * 32)),
            patch.object(gate, "artifact_digest", side_effect=lambda path, _: key_hashes[path.name]),
        ):
            schema = profile.SP1_REGISTRATION_SCHEMA
            original = gate.registered_statement(work, "contract", "target", "signed")
            selected = gate.registered_statement(work, "contract", "target", "signed", schema=schema)
            self.assertEqual(selected, {**original, "schema": schema,
                                       "praxisSp1KeySha256": profile.SP1_VERIFYING_KEY_SHA256,
                                       "praxisSp1ProgramKey": profile.SP1_PROGRAM_KEY})
            windowed = gate.registered_statement(work, "contract", "target", "signed", schema=schema,
                                                 sp1_layout=profile.SP1_WINDOWED_LAYOUT)
            self.assertEqual(windowed, {**selected, "praxisSp1Layout": "windowed"})
            adaptive = gate.registered_statement(work, "contract", "target", "signed", schema=schema,
                                                 sp1_layout=profile.SP1_ADAPTIVE_47_LAYOUT)
            self.assertEqual(adaptive, {**selected, "praxisSp1Layout": "adaptive-47"})
            with self.assertRaisesRegex(RegtestError, "Unknown registered SP1 layout"):
                gate.registered_statement(work, "contract", "target", "signed", schema=schema, sp1_layout="unknown")
            with self.assertRaisesRegex(RegtestError, "Only an SP1 registration"):
                gate.registered_statement(work, "contract", "target", "signed", sp1_layout=profile.SP1_WINDOWED_LAYOUT)
            key_hashes[profile.SP1_VERIFYING_KEY] = "02" * 32
            with self.assertRaisesRegex(RegtestError, "SP1 verifying key differs from its pin"):
                gate.registered_statement(work, "contract", "target", "signed", schema=schema)

    def test_praxis_confirmation_uses_only_the_opened_payout(self):
        work = Path("/regtest-fixture")
        raw = b"control payout"
        seal = {
            "signedBytesSha256": sha256(raw).hexdigest(), "ciphertextSha256": "01" * 32,
            "ciphertextBytes": 1024,
        }
        registration, seal_sha = "02" * 32, "03" * 32
        verified = {
            "instance": "04" * 32, "registrationSha256": registration, "verifyingKeySha256": "05" * 32,
        }
        selection = dict.fromkeys(("inputSha256", "checkpointSha256", "proofASha256", "cut"), "06" * 32)
        intent = {**selection, **verified, "praxisSealSha256": seal_sha, "ciphertextSha256": seal["ciphertextSha256"],
                  "preProofHeight": 20, "preProofBlock": "07" * 32}

        for refused, sp1_proof_sha in product((None, "regtest", "ciphertext"), (None, "09" * 32)):
            with (
                self.subTest(refused=refused, sp1=sp1_proof_sha is not None),
                patch.object(Path, "is_file", return_value=True),
                patch.object(Path, "exists", return_value=False),
                patch.object(gate, "regtest_registration", return_value={"height": 19}),
                patch.object(gate, "selected_seal", return_value=seal),
                patch.object(gate, "read_json", return_value=intent),
                patch.object(gate, "authenticated_witness", return_value=(None, {}, b"", selection.copy())) as witness,
                patch.object(gate, "proof_selection", return_value=verified),
                patch.object(gate, "artifact_digest", return_value="08" * 32),
                patch.object(gate, "verify_selected_proof") as verify,
                patch.object(gate, "check_praxis_regtest", return_value=20) as check,
                patch.object(gate, "release") as release,
            ):
                if refused == "regtest":
                    check.side_effect = RegtestError("The regtest checkpoint was refused")

                def open_payout(*_, **opening):
                    verify.assert_called_once()
                    check.assert_called_once()
                    self.assertEqual(opening, {} if sp1_proof_sha is None else {"sp1_proof_sha": sp1_proof_sha})
                    if refused == "ciphertext":
                        raise RegtestError("The ciphertext was refused")
                    return raw

                def confirm():
                    gate.confirm(work, None, registration, seal_sha=seal_sha, ciphertext=work / "ciphertext",
                                 opened_payout=work / "payout", baby_steps=1, giant_steps=1,
                                 proof_b_sha="08" * 32, sp1_proof_sha=sp1_proof_sha)

                with patch.object(gate.praxis_payout, "open_payout", side_effect=open_payout) as opening:
                    if refused is not None:
                        with self.assertRaisesRegex(RegtestError, "was refused"):
                            confirm()
                        release.assert_not_called()
                        if refused == "regtest":
                            opening.assert_not_called()
                    else:
                        confirm()
                        self.assertEqual(release.call_args.kwargs["signed_payout"], raw)
                        result = release.call_args.kwargs["proof_guard"](
                            Mock(call=Mock(side_effect=[20, intent["preProofBlock"]])), None,
                        )
                        self.assertEqual(result["praxisCiphertext"]["sealSha256"], seal_sha)
                        self.assertEqual(result["praxisCiphertext"].get("sp1ProofSha256"), sp1_proof_sha)
                        self.assertEqual(result["bundleSha256"], "08" * 32)
                check.assert_called_once_with(work, None, {"height": 19}, None, intent)
                self.assertEqual(witness.call_args.kwargs["signed_digest"], seal["signedBytesSha256"])
