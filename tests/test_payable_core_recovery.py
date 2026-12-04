import json
import os
from pathlib import Path
import shutil
import subprocess
import unittest


ROOT = Path(__file__).resolve().parents[1]
PAYABLE = ROOT / "research/zeno-payable-statement"
REPO_ID = 1469913968
FIXTURE = """
timeout() { shift; "$@"; }
gh() {
  case "$2" in
    */attempts/1) printf '%s' "$RUN_RECORD" ;;
    */jobs/*) printf '%s' "$JOB_RECORD" ;;
    *'/artifacts?name='*) printf '%s' "$CORE_ARCHIVES" ;;
    */artifacts/*) printf '%s' "$CORE_INPUTS" ;;
    *) return 2 ;;
  esac
}
export -f gh timeout
exec bash "$1"
"""


@unittest.skipUnless(shutil.which("jq") and shutil.which("bash"), "The verifier needs Bash and jq")
class PayableCoreRecoveryTests(unittest.TestCase):
    def setUp(self):
        pins = json.loads((PAYABLE / "devnet/paired-capture.json").read_text())
        self.repository = pins["pairedCapture"]["repository"]
        self.proving = pins["proving"]
        run, source = self.proving["run"], self.proving["source"]
        self.run_record = {
            "id": run, "head_sha": source, "run_attempt": 1, "event": "workflow_dispatch",
            "path": ".github/workflows/research-replays.yml",
            "repository": {"id": REPO_ID}, "head_repository": {"id": REPO_ID},
            "status": "completed", "conclusion": "failure",
        }
        self.job_record = {
            "id": self.proving["coreJob"], "run_id": run, "head_sha": source, "run_attempt": 1,
            "name": "payable-core", "status": "completed", "conclusion": "failure",
        }
        inputs = self.proving["inputArchive"]
        self.archive = {
            "id": inputs["id"], "name": "payable-core-inputs-1", "size_in_bytes": inputs["bytes"],
            "digest": "sha256:" + inputs["sha256"], "expired": False,
            "workflow_run": {"id": run, "head_sha": source, "repository_id": REPO_ID, "head_repository_id": REPO_ID},
        }

    def select(self, *, run=None, job=None, archive=None, proof_count=0):
        env = dict(
            os.environ, GITHUB_ACTIONS="true", GITHUB_WORKSPACE=str(ROOT),
            GITHUB_REPOSITORY=self.repository, GITHUB_REPOSITORY_ID=str(REPO_ID),
            PAYABLE_CAPTURE_VARIANT="paired", GITHUB_OUTPUT="/dev/stdout",
            RUN_RECORD=json.dumps(run or self.run_record), JOB_RECORD=json.dumps(job or self.job_record),
            CORE_INPUTS=json.dumps(archive or self.archive),
            CORE_ARCHIVES=json.dumps({"total_count": proof_count, "artifacts": [{}] * proof_count}),
        )
        return subprocess.run(["bash", "-c", FIXTURE, "fixture", str(PAYABLE / "ziren/select-core-recovery.sh")],
                              env=env, text=True, capture_output=True, check=False, timeout=5)

    def test_failed_attempt_can_reuse_audited_inputs(self):
        result = self.select()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"artifact={self.archive['id']}", result.stdout)

    def test_refuses_recovery_while_original_is_active_or_proof_exists(self):
        active = {**self.run_record, "status": "in_progress", "conclusion": None}
        for result in (self.select(run=active), self.select(proof_count=1)):
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn("artifact=", result.stdout)

    def test_refuses_wrong_producer_and_changed_or_expired_archive(self):
        for result in (self.select(job={**self.job_record, "id": 7}),
                       self.select(archive={**self.archive, "digest": "sha256:" + "0" * 64}),
                       self.select(archive={**self.archive, "expired": True})):
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn("artifact=", result.stdout)
