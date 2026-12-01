"""Exercise the ciphertext pins and the pre-Settlement seal."""

from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import stat
from subprocess import CompletedProcess, TimeoutExpired
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from regtest import RegtestError
from vault_evidence import native_release, praxis_payout as praxis


class PraxisPayoutTests(unittest.TestCase):
    @unittest.skipUnless(praxis.os.name == "posix", "Progress descriptors require POSIX")
    def test_live_progress_uses_a_separate_descriptor_from_protocol_output(self):
        command = (
            "import os, sys\n"
            "assert sys.stdin.buffer.read() == b'payout'\n"
            "os.write(int(os.environ['PRAXIS_PROGRESS_FD']), b'progress\\n')\n"
            "print('ciphertext marker')\n"
            "print('private diagnostic', file=sys.stderr)\n"
        )
        read_fd, write_fd = praxis.os.pipe()
        with praxis.os.fdopen(read_fd, "rb") as stream:
            with (
                praxis.os.fdopen(write_fd, "wb") as output,
                patch.object(praxis.sys, "stdout", output),
                patch.dict(praxis.os.environ, {"PRAXIS_LIVE_PROGRESS": "true", "PRAXIS_PROGRESS_FD": "90"}),
            ):
                result = praxis.run_praxis([praxis.sys.executable, "-B", "-c", command], payload=b"payout")
            self.assertEqual(stream.read(), b"progress\n")
        self.assertEqual(result.stdout, b"ciphertext marker\n")
        self.assertEqual(result.stderr, b"private diagnostic\n")

    def test_run_praxis_enforces_the_native_timeout(self):
        command = [praxis.sys.executable, "-B", "-c", "import time; time.sleep(5)"]
        with self.assertRaises(TimeoutExpired):
            praxis.run_praxis(command, timeout=0.2)

    def test_archived_praxis_release_binds_the_pre_settlement_seal(self):
        for schema in (4, 5, praxis.SP1_REGISTRATION_SCHEMA):
            with self.subTest(schema=schema):
                self.check_archived_praxis_release(schema)
        for layout in praxis.SP1_LAYOUTS:
            with self.subTest(schema=praxis.SP1_REGISTRATION_SCHEMA, sp1_layout=layout):
                self.check_archived_praxis_release(praxis.SP1_REGISTRATION_SCHEMA, sp1_layout=layout)

    def check_archived_praxis_release(self, schema, *, sp1_layout=None):
        work = Path("/regtest-fixture")
        archive = work / native_release.REGISTERED_SOURCE
        sp1 = schema == praxis.SP1_REGISTRATION_SCHEMA
        outer_sha = "b0" * 32
        instance, signed_sha = "10" * 32, "30" * 32
        key_sha = sha256(b"key").hexdigest()
        checkpoint_sha, proof_a_sha, proof_b_sha = "40" * 32, "50" * 32, "60" * 32
        raw = b"accepted proof input"
        setup = json.dumps({
            "Schema": "zenon-btc-vault/registered-proof-setup-v1",
            "Stages": {"release-bn254": {"VerifyKey": {"Bytes": 3, "SHA256": key_sha}}},
        }).encode("ascii")
        registered = {
            "schema": schema, "instance": instance, "contract": "contract", "target": "target",
            "signedBytesSha256": signed_sha, "verifyingKeySha256": key_sha,
            "setupSha256": sha256(setup).hexdigest(),
        }
        if sp1:
            registered.update(praxisSp1KeySha256=praxis.SP1_VERIFYING_KEY_SHA256, praxisSp1ProgramKey=praxis.SP1_PROGRAM_KEY)
            if sp1_layout is not None:
                registered["praxisSp1Layout"] = sp1_layout
        else:
            registered["praxisWrapperSetupSha256"] = "70" * 32
        registration = json.dumps(registered).encode("ascii")
        registration_sha = sha256(registration).hexdigest()
        proposal = b"original proposal"
        seal = {
            "schema": praxis.SCHEMA, "instance": instance, "registrationSha256": registration_sha,
            "signedBytesSha256": signed_sha, "payloadBytes": 35, "proposalSha256": sha256(proposal).hexdigest(),
            "ciphertextBytes": 65_536, "ciphertextSha256": "80" * 32,
        }
        encoded_seal = json.dumps(seal).encode("ascii")
        seal_sha = sha256(encoded_seal).hexdigest()
        opening = {key: seal[key] for key in ("ciphertextBytes", "ciphertextSha256", "signedBytesSha256")}
        opening["sealSha256"] = seal_sha
        if sp1:
            opening["sp1ProofSha256"] = outer_sha
        pins = {
            "instance": instance, "registrationSha256": registration_sha, "verifyingKeySha256": key_sha,
            "proofASha256": proof_a_sha, "inputSha256": sha256(raw).hexdigest(), "checkpointSha256": checkpoint_sha,
            "preProofHeight": 105, "preProofBlock": "90" * 32,
        }
        bitcoin_witness = {"txid": "92" * 32, "wtxid": "93" * 32, "block": "94" * 32,
                           "height": 106, "confirmations": 1, "signedBytesSha256": signed_sha}
        receipt = {
            "target": "target", "zeno": {"contract": "contract", "eligibleMomentum": "eligible"},
            "bitcoin": {**bitcoin_witness, "fundingHeight": 104, "releaseTipHeight": 105, "fundingTip": "funding"},
            "nativeCheckpoint": {"cut": "cut"},
            "releaseProof": {**pins, "bundleSha256": proof_b_sha, "praxisCiphertext": opening},
        }
        members = {
            archive / praxis.REGISTRATION: registration, archive / praxis.SEAL: encoded_seal,
            archive / "setup/setup.json": setup, archive / "setup/release-bn254.vk": b"key",
            archive / "accepted-release-input.json": raw, work / "proposal.json": proposal,
        }
        intent = {
            **pins, "schema": 1, "contract": "contract", "target": "target", "signedBytesSha256": signed_sha,
            "setupSha256": registered["setupSha256"], "journal": "journal", "eligibleMomentum": "eligible",
            "cut": "cut", "fundingBlock": "funding", "praxisSealSha256": seal_sha,
            "ciphertextSha256": seal["ciphertextSha256"],
        }
        def read_member(directory, name, _):
            return members[directory / name]

        def proof_command(_, command, *args):
            if command == "select-registration":
                return CompletedProcess([], 0, instance)
            self.assertEqual(command, "verify-registered-sp1")
            self.assertEqual(args[:3], (archive, registration_sha, archive / praxis.SP1_PROOF))
            status = int(args[3] != outer_sha)
            verified = f"RELEASE_REGISTERED_SP1_VERIFIED registration_sha256={registration_sha} proof_sha256={outer_sha}"
            return CompletedProcess([], status, verified)

        file_digests = {"native-checkpoint.json": checkpoint_sha, "accepted-release-proof.json": proof_b_sha}
        with (
            patch.object(native_release, "read_member", side_effect=read_member),
            patch.object(praxis, "read_member", side_effect=read_member),
            patch.object(native_release, "read_json", return_value=intent),
            patch.object(praxis, "read_json", return_value={"praxisSealSha256": seal_sha}) as acceptance,
            patch.object(native_release, "artifact_digest", side_effect=lambda path, _: file_digests[path.name]),
            patch.object(native_release, "proof_command", side_effect=proof_command) as verifier,
            patch.object(native_release, "verify_witness_block") as witness_block,
            patch.object(native_release, "verify_layout") as layout,
            patch.object(native_release, "verify_selected_proof") as verify,
        ):
            arguments = (work, receipt, raw, "journal", proof_a_sha)
            result = native_release.replay_registered_proof(*arguments, praxis=True, sp1=sp1)
            self.assertEqual(result, {**pins, "bundleSha256": proof_b_sha, "praxisCiphertext": opening,
                                      "regtestWitness": bitcoin_witness})
            witness_block.assert_called_once_with(receipt["bitcoin"], pre_proof_height=105,
                                                  pre_proof_block=pins["preProofBlock"])
            layout.assert_called_once_with(work, seal, records=archive)
            verify.assert_called_once_with(work / "release-proof", archive / "accepted-release-proof.json",
                                           proof_b_sha, key_sha, instance)
            if sp1:
                verifier.assert_called_with(work / "release-proof", "verify-registered-sp1", archive,
                                            registration_sha, archive / praxis.SP1_PROOF, outer_sha)
                opening["sp1ProofSha256"] = "b1" * 32
                with self.assertRaisesRegex(RegtestError, "exact SP1 proof did not verify"):
                    native_release.replay_registered_proof(*arguments, praxis=True, sp1=sp1)
                opening["sp1ProofSha256"] = outer_sha
            acceptance.return_value = {"praxisSealSha256": "a0" * 32}
            with self.assertRaisesRegex(RegtestError, "acceptance lacks the selected Praxis seal"):
                native_release.replay_registered_proof(*arguments, praxis=True, sp1=sp1)
            acceptance.return_value = {"praxisSealSha256": seal_sha}
            opening["ciphertextBytes"] += 1
            with self.assertRaisesRegex(RegtestError, "seal differs from the recorded payout"):
                native_release.replay_registered_proof(*arguments, praxis=True, sp1=sp1)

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
        work = Path("/regtest-fixture")
        original = b"original ciphertext" * 4096
        record = {"ciphertextBytes": len(original), "ciphertextSha256": sha256(original).hexdigest()}
        info = SimpleNamespace(st_mode=stat.S_IFREG, st_size=len(original), st_dev=1, st_ino=2,
                               st_mtime_ns=0, st_ctime_ns=0)
        for data in (original, b"x" + original[1:], original[:-1] + b"x"):
            with self.subTest(changed=data != original):
                path = Mock()
                path.lstat.return_value = info
                with (
                    patch.object(praxis.os, "open", return_value=42),
                    patch.object(praxis.os, "fdopen", return_value=BytesIO(data)),
                    patch.object(praxis.os, "fstat", return_value=info),
                    patch.object(praxis.os, "fsync") as sync,
                    patch.object(praxis, "verify_layout") as layout,
                ):
                    if data == original:
                        praxis.verify_ciphertext(path, record, durable=True, work=work)
                        sync.assert_called_once_with(42)
                    else:
                        with self.assertRaisesRegex(RegtestError, "ciphertext digest differs"):
                            praxis.verify_ciphertext(path, record, durable=True, work=work)
                        sync.assert_not_called()
                    layout.assert_called_once_with(work, record, prefix=data[:32 << 10])

    def test_recovery_rejects_a_replaced_ciphertext_after_hashing(self):
        data = b"original ciphertext"
        record = {"ciphertextBytes": len(data), "ciphertextSha256": sha256(data).hexdigest()}
        original = SimpleNamespace(st_mode=stat.S_IFREG, st_size=len(data), st_dev=1, st_ino=2,
                                   st_mtime_ns=0, st_ctime_ns=0)
        replaced = SimpleNamespace(**{**vars(original), "st_ino": 3})
        path = Mock()
        path.lstat.side_effect = [original, replaced]
        with (
            patch.object(praxis.os, "open", return_value=42),
            patch.object(praxis.os, "fdopen", return_value=BytesIO(data)),
            patch.object(praxis.os, "fstat", return_value=original),
            patch.object(praxis.os, "fsync") as sync,
        ):
            with self.assertRaisesRegex(RegtestError, "ciphertext changed during verification"):
                praxis.verify_ciphertext(path, record, durable=True)
            sync.assert_called_once_with(42)

    def test_incomplete_encryption_cannot_write_the_seal(self):
        raw = b"payout"
        registration = {"instance": "a4" * 32, "signedBytesSha256": sha256(raw).hexdigest()}
        work = Path("/regtest-fixture")
        ciphertext = work / "partial-ciphertext"
        paths = set()
        with (
            patch.object(Path, "exists", lambda path: path in paths),
            patch.object(praxis, "pinned_record", return_value=registration),
            patch.object(praxis, "proposal_digest", return_value="a5" * 32),
            patch.object(praxis.subprocess, "run", return_value=CompletedProcess([], 0, b"prefix only")) as run,
            patch.object(praxis, "write_private") as write,
        ):
            with self.assertRaisesRegex(RegtestError, "did not report one complete ciphertext"):
                praxis.write_seal(work, "a6" * 32, raw, ciphertext, 1024)
            self.assertEqual(run.call_args.kwargs["input"], raw)
            run.side_effect = TimeoutExpired(["release-proof"], 16)
            with patch("builtins.print") as log, self.assertRaises(TimeoutExpired):
                praxis.write_seal(work, "a6" * 32, raw, ciphertext, 1024, encrypt_timeout=16)
            log.assert_called_once_with("NATIVE_PRAXIS_ENCRYPT_TIMEOUT timeout_seconds=16", flush=True)
            paths.add(ciphertext)
            with self.assertRaisesRegex(RegtestError, "existing ciphertext has no completion record"):
                praxis.write_seal(work, "a6" * 32, raw, ciphertext, 1024)
            with self.assertRaisesRegex(RegtestError, "recovery requires the native completion record"):
                praxis.write_seal(work, "a6" * 32, raw, ciphertext, 1024, recover_only=True)
            self.assertEqual(run.call_count, 2)
            write.assert_not_called()

    def test_recovers_ciphertext_only_for_the_original_pending_proposal(self):
        raw = b"payout"
        work = Path("/regtest-fixture")
        ciphertext = Path("/ciphertext-fixture/praxis-ciphertext")
        registration_sha, proposal_sha, ciphertext_sha = ("a6" * 32, "a5" * 32, "b7" * 32)
        registration = {"instance": "a4" * 32, "signedBytesSha256": sha256(raw).hexdigest()}
        completion = {
            "schema": praxis.COMPLETION_SCHEMA, **registration, "registrationSha256": registration_sha,
            "payloadBytes": len(raw), "proposalSha256": proposal_sha,
            "ciphertextBytes": 1024, "ciphertextSha256": ciphertext_sha,
        }
        for times_out in (False, True):
            completion_path = work / praxis.COMPLETION
            paths = set() if times_out else {completion_path}

            def finish_then_time_out(arguments, *, timeout, **_):
                self.assertEqual(timeout, 16)
                paths.add(completion_path)
                raise TimeoutExpired(arguments, timeout)

            with (
                self.subTest(times_out=times_out),
                patch.object(Path, "exists", lambda path: path in paths),
                patch.object(Path, "lstat", return_value=SimpleNamespace(st_mode=stat.S_IFREG)),
                patch.object(praxis, "pinned_record", return_value=registration),
                patch.object(praxis, "read_member", return_value=json.dumps(completion).encode("ascii")),
                patch.object(praxis, "proposal_digest", return_value=proposal_sha) as proposal,
                patch.object(praxis.subprocess, "run", side_effect=finish_then_time_out) as run,
                patch.object(praxis, "verify_ciphertext") as verify,
                patch.object(praxis, "sync_directory") as sync,
                patch.object(praxis, "write_private") as write,
                patch("builtins.print") as log,
            ):
                praxis.write_seal(work, registration_sha, raw, ciphertext, 1024, encrypt_timeout=16)
                verify.assert_called_once_with(ciphertext, completion, durable=True, work=work)
                self.assertEqual(write.call_args.args[0], work / praxis.SEAL)
                self.assertEqual(json.loads(write.call_args.args[1]), {**completion, "schema": praxis.SCHEMA})
                self.assertEqual(write.call_args.kwargs, {"durable": True})
                self.assertEqual([call.args for call in sync.call_args_list], [(ciphertext.parent,), (work,)])
                if times_out:
                    log.assert_any_call("NATIVE_PRAXIS_ENCRYPT_TIMEOUT timeout_seconds=16", flush=True)
                write.reset_mock()
                sync.side_effect = OSError("ciphertext directory sync failed")
                with self.assertRaisesRegex(OSError, "directory sync failed"):
                    praxis.write_seal(work, registration_sha, raw, ciphertext, 1024)
                write.assert_not_called()
                proposal.return_value = "b8" * 32
                with self.assertRaisesRegex(RegtestError, "differs from the pending proposal"):
                    praxis.write_seal(work, registration_sha, raw, ciphertext, 1024)
                write.assert_not_called()
                self.assertEqual(run.call_count, int(times_out))

    def test_recovery_reuses_a_written_seal_without_restarting_encryption(self):
        raw = b"payout"
        work = Path("/regtest-fixture")
        ciphertext = Path("/ciphertext-fixture/praxis-ciphertext")
        registration_sha, proposal_sha = "a6" * 32, "a5" * 32
        registration = {"instance": "a4" * 32, "signedBytesSha256": sha256(raw).hexdigest()}
        completion = {
            "schema": praxis.COMPLETION_SCHEMA, **registration, "registrationSha256": registration_sha,
            "payloadBytes": len(raw), "proposalSha256": proposal_sha,
            "ciphertextBytes": 1024, "ciphertextSha256": "b7" * 32,
        }
        paths = {work / praxis.COMPLETION, work / praxis.SEAL}
        with (
            patch.object(Path, "exists", lambda path: path in paths),
            patch.object(Path, "lstat", return_value=SimpleNamespace(st_mode=stat.S_IFREG)),
            patch.object(praxis, "pinned_record", return_value=registration),
            patch.object(praxis, "proposal_digest", return_value=proposal_sha),
            patch.object(praxis, "read_member", return_value=json.dumps(completion).encode("ascii")),
            patch.object(praxis, "run_praxis") as run,
            patch.object(praxis, "verify_ciphertext") as verify,
            patch.object(praxis, "sync_directory") as sync,
            patch.object(praxis, "write_private") as write,
            patch.object(praxis, "sync_retained_seal") as retained,
            patch("builtins.print") as log,
        ):
            with self.assertRaisesRegex(RegtestError, "ciphertext seal already exists"):
                praxis.write_seal(work, registration_sha, raw, ciphertext, 1024)
            praxis.write_seal(work, registration_sha, raw, ciphertext, 1024, recover_only=True)
            verify.assert_called_once_with(ciphertext, completion, durable=True, work=work)
            path, encoded = retained.call_args.args
            self.assertEqual(path, work / praxis.SEAL)
            self.assertEqual(json.loads(encoded), {**completion, "schema": praxis.SCHEMA})
            self.assertEqual([call.args for call in sync.call_args_list], [(ciphertext.parent,), (work,)])
            log.assert_any_call(f"NATIVE_PRAXIS_SEALED {sha256(encoded).hexdigest()} {'b7' * 32} 1024")
            verify.side_effect = lambda *args, **kwargs: paths.add(work / "acceptance.json")
            with self.assertRaisesRegex(RegtestError, "pending proposal changed"):
                praxis.write_seal(work, registration_sha, raw, ciphertext, 1024, recover_only=True)
            retained.assert_called_once()
            run.assert_not_called()
            write.assert_not_called()

    def test_retained_seal_recovery_checks_exact_bytes_and_identity(self):
        expected = b"completed seal\n"
        info = SimpleNamespace(st_mode=stat.S_IFREG, st_nlink=1, st_size=len(expected), st_dev=1, st_ino=2,
                               st_mtime_ns=0, st_ctime_ns=0)
        other = SimpleNamespace(**{**vars(info), "st_ino": 3})
        for data, after, error in (
            (expected, info, None),
            (b"x" + expected[1:], info, "seal differs from the native completion record"),
            (expected, other, "seal changed during recovery"),
        ):
            with (
                self.subTest(error=error),
                patch.object(praxis.os, "open", return_value=42),
                patch.object(praxis.os, "fdopen", return_value=BytesIO(data)),
                patch.object(praxis.os, "fstat", return_value=info),
                patch.object(praxis.os, "fsync") as sync,
            ):
                path = Mock()
                path.lstat.return_value = after
                if error is None:
                    praxis.sync_retained_seal(path, expected)
                else:
                    with self.assertRaisesRegex(RegtestError, error):
                        praxis.sync_retained_seal(path, expected)
                self.assertEqual(sync.call_count, int(data == expected))
