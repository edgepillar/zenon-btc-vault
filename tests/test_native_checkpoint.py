from contextlib import ExitStack, nullcontext, redirect_stderr
from io import StringIO
import json
from pathlib import Path
import subprocess
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from regtest import BitcoinRPC, RegtestError
from vault_evidence import native_checkpoint, regtest_release
from vault_evidence.proofs import b64, digest32, read_json
from withdrawal_authorization import REGTEST_GENESIS


class SettlementTransitionEvidenceTests(unittest.TestCase):
    def test_replays_paths_at_each_recorded_momentum(self):
        fixtures = Path(__file__).resolve().parents[1] / "research/zeno-native-checkpoint/fixture"
        acceptance = read_json(fixtures / "acceptance.json")
        pending = read_json(fixtures / "pending.json", 8192)
        commitment = b64(acceptance["commitment"])
        accepted, eligible = regtest_release.verify_eligible_batch(fixtures, commitment, pending)
        self.assertEqual((accepted["height"], eligible["height"]), (122, 151))
        end = digest32(acceptance["chainEnd"])
        for stage, path, replacement in (("resumed", "cursor", "before"), ("accepted", "anchor", "eligible")):
            with self.subTest(stage=stage, path=path):
                changed = {**acceptance, stage: {**acceptance[stage], path: acceptance[replacement][path]}}
                with self.assertRaisesRegex(RegtestError, "State proof did not reproduce the selected root"):
                    regtest_release.verify_settlement_paths(changed, commitment, end)


class NativeCheckpointReleaseTests(unittest.TestCase):
    def setUp(self):
        self.work = Path("fixture")
        self.bitcoind = self.work / "bitcoind"
        self.verifier = self.work / "verify-signatures"
        self.headers = [{"height": 20}]
        self.retain = Mock()
        self.spend = Mock()
        self.rpc = Mock(spec=BitcoinRPC)
        self.rpc.call.return_value = REGTEST_GENESIS

        patches = ExitStack()
        self.addCleanup(patches.close)
        patches.enter_context(patch.multiple(
            native_checkpoint,
            check_proposal_network=Mock(),
            read_json=Mock(return_value={"tip": "test-tip", "genesis": REGTEST_GENESIS}),
            wait_for_cut=Mock(),
            select_checkpoint=Mock(return_value={"headers": self.headers, "cut": {"height": 50}}),
            retain_checkpoint=self.retain,
        ))
        patches.enter_context(patch.multiple(
            regtest_release,
            verify_contract=Mock(return_value=(SimpleNamespace(txid="11" * 32, vout=0), None, None, None, None)),
            verify_eligible_batch=Mock(return_value=({}, {"height": 20})),
            start_regtest=Mock(return_value=nullcontext(self.rpc)),
            confirm_spend=self.spend,
        ))
        self.run_verifier = patches.enter_context(patch.object(native_checkpoint.subprocess, "run"))

    def assert_release_stopped_at_checkpoint(self):
        self.run_verifier.assert_called_once()
        self.assertEqual(self.run_verifier.call_args.args[0], [str(self.verifier)])
        self.assertEqual(json.loads(self.run_verifier.call_args.kwargs["input"]), {"headers": self.headers})
        self.rpc.call.assert_called_once_with("getblockhash", 0)
        self.retain.assert_not_called()
        self.spend.assert_not_called()

    def test_verifier_rejection_stops_release(self):
        self.run_verifier.return_value = subprocess.CompletedProcess([str(self.verifier)], 1)
        with self.assertRaisesRegex(RegtestError, "signed preimage verification failed before release"):
            native_checkpoint.release_after_checkpoint(self.work, self.bitcoind, self.verifier)
        self.assert_release_stopped_at_checkpoint()

    def test_verifier_timeout_stops_release(self):
        self.run_verifier.side_effect = subprocess.TimeoutExpired([str(self.verifier)], 10)
        with self.assertRaises(subprocess.TimeoutExpired):
            native_checkpoint.release_after_checkpoint(self.work, self.bitcoind, self.verifier)
        self.assert_release_stopped_at_checkpoint()

    def test_release_command_requires_a_verifier(self):
        stderr = StringIO()
        with patch("sys.argv", ["native_checkpoint", str(self.work), "--bitcoind", str(self.bitcoind)]):
            with redirect_stderr(stderr), self.assertRaises(SystemExit) as caught:
                native_checkpoint.main()
        self.assertEqual(caught.exception.code, 2)
        self.assertIn("--bitcoind and --verifier must be supplied together", stderr.getvalue())
        self.spend.assert_not_called()
