"""Check the bindings before staging an SP1 Proof B packet."""

from base64 import b64encode
from hashlib import sha256
import json
from pathlib import Path
from subprocess import CompletedProcess
import unittest
from unittest.mock import patch

from regtest import RegtestError
from vault_evidence import sp1_release as sp1


class SP1ReleaseInputTests(unittest.TestCase):
    def test_payable_staging_requires_the_verified_packet_before_writing_the_journal(self):
        work = Path("/regtest-fixture")
        bundle_sha, instance = "01" * 32, "02" * 32
        key, proof = b"k" * 560, b"p" * 196
        key_sha = sha256(key).hexdigest()
        packet = bytes.fromhex(instance) + key + proof
        journal = bytes.fromhex(instance + key_sha)
        marker = (f"PAYABLE_SP1_STAGED instance={instance} key_sha256={key_sha} bundle_sha256={bundle_sha} "
                  f"packet_sha256={sha256(packet).hexdigest()}")
        with (
            patch.object(sp1, "proof_command", return_value=CompletedProcess([], 0, marker, "")) as run,
            patch.object(sp1, "read_member", return_value=packet) as read,
            patch.object(sp1, "write_private") as write,
        ):
            self.assertEqual(sp1.stage_payable(work, bundle_sha, key_sha, instance), journal)
            run.assert_called_once_with(work / "release-proof", "stage-payable-sp1", work / sp1.PAYABLE_BUNDLE,
                                        bundle_sha, key_sha, instance, work / "sp1-input.bin")
            write.assert_called_once_with(work / "sp1-public.bin", journal)
            write.reset_mock()
            read.return_value = packet[:-1] + b"q"
            with self.assertRaisesRegex(RegtestError, "differs from the selected proof"):
                sp1.stage_payable(work, bundle_sha, key_sha, instance)
            write.assert_not_called()
            read.reset_mock()
            run.return_value = CompletedProcess([], 1, "", "")
            with self.assertRaisesRegex(RegtestError, "could not be staged"):
                sp1.stage_payable(work, bundle_sha, key_sha, instance)
            read.assert_not_called()
            write.assert_not_called()

    def test_packet_and_journal_bind_the_exact_bundle(self):
        key, proof = b"v" * 560, b"p" * 196
        instance = b"i" * 32
        key_digest = sha256(key).digest()
        bundle = {
            "schema": "zenon-btc-vault/release-proof-bn254-v1", "instance": instance.hex(),
            "verifyingKey": b64encode(key).decode(), "proof": b64encode(proof).decode(),
        }
        raw = json.dumps(bundle).encode()
        selected = {"instance": instance.hex(), "bundleSha256": sha256(raw).hexdigest(),
                    "verifyingKeySha256": key_digest.hex()}
        with patch.object(sp1, "read_member", return_value=raw):
            packet, journal = sp1.proof_packet(Path("/regtest-fixture"), selected)
            self.assertEqual(packet, instance + key + proof)
            self.assertEqual(journal, instance + key_digest)
            with self.assertRaisesRegex(RegtestError, "selected digest"):
                sp1.proof_packet(Path("/regtest-fixture"), {**selected, "bundleSha256": "01" * 32})
            with self.assertRaisesRegex(RegtestError, "selected release statement"):
                sp1.proof_packet(Path("/regtest-fixture"), {**selected, "instance": "02" * 32})
            with self.assertRaisesRegex(RegtestError, "selected verifying key"):
                sp1.proof_packet(Path("/regtest-fixture"), {**selected, "verifyingKeySha256": "03" * 32})

    def test_fresh_packet_rechecks_the_seal_before_verifying_proof_b(self):
        work = Path("/regtest-fixture")
        registration_sha, seal_sha, bundle_sha = ("01" * 32, "02" * 32, "03" * 32)
        selection = {"instance": "04" * 32, "verifyingKeySha256": "05" * 32}
        profile = {"schema": sp1.praxis_payout.SP1_REGISTRATION_SCHEMA}
        registration, seal = {"profile": "fixture"}, {"fixture": True}
        with (
            patch.object(Path, "exists", return_value=False),
            patch.object(sp1.praxis_payout, "pinned_record", return_value=profile),
            patch.object(sp1.release, "regtest_registration", return_value=registration),
            patch.object(sp1.release, "selected_seal", return_value=seal),
            patch.object(sp1.release, "recheck_selected_release", return_value=(None, None, selection, {})) as recheck,
            patch.object(sp1, "verify_selected_proof") as verify,
        ):
            self.assertEqual(sp1.select_registered(work, registration_sha, seal_sha, bundle_sha),
                             (work, {**selection, "bundleSha256": bundle_sha}))
            recheck.assert_called_once_with(work, registration, registration_sha, seal, seal_sha)
            verify.assert_called_once_with(work / "release-proof", work / sp1.release.BUNDLE, bundle_sha,
                                           selection["verifyingKeySha256"], selection["instance"])
            verify.reset_mock()
            recheck.side_effect = RegtestError("The intent differs from the accepted seal")
            with self.assertRaisesRegex(RegtestError, "accepted seal"):
                sp1.select_registered(work, registration_sha, seal_sha, bundle_sha)
            verify.assert_not_called()
