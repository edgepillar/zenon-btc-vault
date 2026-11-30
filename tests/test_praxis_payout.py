"""Exercise the ciphertext pins and the pre-Settlement seal."""

from contextlib import nullcontext
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import stat
from subprocess import CompletedProcess
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from regtest import RegtestError
from vault_evidence import praxis_payout as praxis


class PraxisPayoutTests(unittest.TestCase):
    def test_acceptance_must_carry_the_original_seal(self):
        work = Path("/regtest-fixture")
        pin = "a1" * 32
        registration = json.dumps({
            "instance": "a2" * 32, "signedBytesSha256": "a3" * 32,
        }).encode("ascii")
        registration_sha = sha256(registration).hexdigest()
        proposal = b"original proposal"
        record = {
            "schema": praxis.SCHEMA, "instance": "a2" * 32, "registrationSha256": registration_sha,
            "signedBytesSha256": "a3" * 32, "payloadBytes": 35, "proposalSha256": sha256(proposal).hexdigest(),
            "ciphertextBytes": 65_536, "ciphertextSha256": pin,
        }
        seal = json.dumps(record).encode("ascii")
        seal_sha = sha256(seal).hexdigest()
        members = {praxis.SEAL: seal, praxis.REGISTRATION: registration, "proposal.json": proposal}
        with (
            patch.object(praxis, "read_member", side_effect=lambda _, name, limit: members[name]),
            patch.object(praxis, "read_json", return_value={"praxisSealSha256": seal_sha}) as acceptance,
        ):
            self.assertEqual(praxis.load_seal(work, registration_sha, seal_sha, accepted=True), record)
            acceptance.return_value = {"praxisSealSha256": pin}
            with self.assertRaisesRegex(RegtestError, "acceptance lacks the selected Praxis seal"):
                praxis.load_seal(work, registration_sha, seal_sha, accepted=True)
            members["proposal.json"] = b"changed proposal"
            with self.assertRaisesRegex(RegtestError, "seal differs from the selected pending proposal"):
                praxis.load_seal(work, registration_sha, seal_sha, accepted=True)

    def test_sealed_ciphertext_rejects_same_size_substitution(self):
        original = b"original ciphertext"
        record = {"ciphertextBytes": len(original), "ciphertextSha256": sha256(original).hexdigest()}
        info = SimpleNamespace(st_mode=stat.S_IFREG, st_size=len(original), st_dev=1, st_ino=2)
        for data in (original, b"x" + original[1:]):
            with self.subTest(changed=data != original):
                stream = BytesIO(data)
                stream.fileno = lambda: 1
                path = Mock()
                path.stat.return_value = info
                path.open.return_value = nullcontext(stream)
                with patch.object(praxis.os, "fstat", return_value=info):
                    if data == original:
                        praxis.verify_ciphertext(path, record)
                    else:
                        with self.assertRaisesRegex(RegtestError, "ciphertext digest differs"):
                            praxis.verify_ciphertext(path, record)

    def test_incomplete_encryption_cannot_write_the_seal(self):
        raw = b"payout"
        registration = {"instance": "a4" * 32, "signedBytesSha256": sha256(raw).hexdigest()}
        work = Path("/regtest-fixture")
        with (
            patch.object(Path, "exists", return_value=False),
            patch.object(praxis, "pinned_record", return_value=registration),
            patch.object(praxis, "proposal_digest", return_value="a5" * 32),
            patch.object(praxis.subprocess, "run", return_value=CompletedProcess([], 0, b"prefix only")) as run,
            patch.object(praxis, "write_private") as write,
        ):
            with self.assertRaisesRegex(RegtestError, "did not report one complete ciphertext"):
                praxis.write_seal(work, "a6" * 32, raw, work / "partial-ciphertext", 1024)
        self.assertEqual(run.call_args.kwargs["input"], raw)
        write.assert_not_called()

    def test_recovers_ciphertext_only_for_the_original_pending_proposal(self):
        raw = b"payout"
        work = Path("/regtest-fixture")
        ciphertext = work / "praxis-ciphertext"
        registration_sha, proposal_sha, ciphertext_sha = ("a6" * 32, "a5" * 32, "b7" * 32)
        registration = {"instance": "a4" * 32, "signedBytesSha256": sha256(raw).hexdigest()}
        completion = {
            "schema": praxis.COMPLETION_SCHEMA, **registration, "registrationSha256": registration_sha,
            "payloadBytes": len(raw), "proposalSha256": proposal_sha,
            "ciphertextBytes": 1024, "ciphertextSha256": ciphertext_sha,
        }
        with (
            patch.object(Path, "exists", lambda path: path.name == praxis.COMPLETION),
            patch.object(Path, "lstat", return_value=SimpleNamespace(st_mode=stat.S_IFREG)),
            patch.object(praxis, "pinned_record", return_value=registration),
            patch.object(praxis, "read_member", side_effect=lambda *args: json.dumps(completion).encode("ascii")),
            patch.object(praxis, "proposal_digest", return_value=proposal_sha) as proposal,
            patch.object(praxis.subprocess, "run") as run,
            patch.object(praxis, "verify_layout") as layout,
            patch.object(praxis, "verify_ciphertext") as verify,
            patch.object(praxis, "write_private") as write,
            patch("builtins.print"),
        ):
            praxis.write_seal(work, registration_sha, raw, ciphertext, 1024)
            layout.assert_called_once_with(work, completion)
            verify.assert_called_once_with(ciphertext, completion)
            self.assertEqual(write.call_args.args[0], work / praxis.SEAL)
            self.assertEqual(json.loads(write.call_args.args[1]), {**completion, "schema": praxis.SCHEMA})
            write.reset_mock()
            proposal.return_value = "b8" * 32
            with self.assertRaisesRegex(RegtestError, "differs from the pending proposal"):
                praxis.write_seal(work, registration_sha, raw, ciphertext, 1024)
            write.assert_not_called()
            run.assert_not_called()
