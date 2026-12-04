from copy import deepcopy
import json
import os
from pathlib import Path
import shutil
import subprocess
import unittest


VERIFIER = (
    Path(__file__).resolve().parents[1]
    / "research/zeno-payable-statement/ziren/verify-stage-upload.sh"
)
SOURCE = "a" * 40
DIGEST = "b" * 64
BASH_FIXTURE = """
timeout() { shift; "$@"; }
gh() {
  case "$2" in
    */runs/123/attempts/1/jobs?per_page=50) printf '%s' "$JOBS" ;;
    */artifacts/456) printf '%s' "$ARCHIVE" ;;
    *) return 2 ;;
  esac
}
export -f timeout gh
exec bash "$1" "$2"
"""


@unittest.skipUnless(shutil.which("jq") and shutil.which("bash"), "The verifier needs Bash and jq")
class PayableStageUploadTests(unittest.TestCase):
    def setUp(self):
        self.job = {
            "name": "payable-groth16", "status": "completed", "conclusion": "success",
            "run_id": 123, "run_attempt": 1, "head_sha": SOURCE,
            "steps": [
                {"name": "Generate and verify the payable Groth16 proof", "status": "completed",
                 "number": 5, "conclusion": "success", "completed_at": "2026-12-04T01:00:10Z"},
                {"name": "Run actions/upload-artifact@b7c566a772e6b6bfb58ed0dc250532a479d7789f",
                 "status": "completed", "conclusion": "success", "number": 6,
                 "started_at": "2026-12-04T01:00:10Z", "completed_at": "2026-12-04T01:00:12Z"},
            ],
        }
        self.archive = {
            "id": 456, "name": "payable-devnet-groth16-proof-1", "expired": False,
            "digest": "sha256:" + DIGEST, "size_in_bytes": 2705, "created_at": "2026-12-04T01:00:11Z",
            "workflow_run": {"id": 123, "head_sha": SOURCE, "repository_id": 42, "head_repository_id": 42},
        }

    def verify(self, *, job=None, archive=None, consumer_attempt=2, producer_attempt=1, stage="groth16"):
        env = dict(
            os.environ, GITHUB_REPOSITORY="edgepillar/zenon-btc-vault", GITHUB_REPOSITORY_ID="42",
            GITHUB_RUN_ID="123", GITHUB_SHA=SOURCE, GITHUB_RUN_ATTEMPT=str(consumer_attempt),
            INPUT_ARTIFACT="456", INPUT_ATTEMPT=str(producer_attempt), INPUT_ARCHIVE_SHA256=DIGEST,
            JOBS=json.dumps({"total_count": 1, "jobs": [job if job is not None else self.job]}),
            ARCHIVE=json.dumps(archive if archive is not None else self.archive),
        )
        return subprocess.run(["bash", "-c", BASH_FIXTURE, "fixture", str(VERIFIER), stage],
                              capture_output=True, text=True, check=False, env=env, timeout=5)

    def test_same_attempt_and_successful_previous_attempt(self):
        for attempt in (1, 2):
            with self.subTest(consumer_attempt=attempt):
                result = self.verify(consumer_attempt=attempt)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), "2705")

    def test_refuses_future_unsuccessful_or_wrong_source_attempt(self):
        self.assertNotEqual(self.verify(consumer_attempt=1, producer_attempt=2).returncode, 0)
        for field, value in (("run_attempt", 2), ("head_sha", "c" * 40), ("conclusion", "failure")):
            with self.subTest(field=field):
                self.assertNotEqual(self.verify(job={**self.job, field: value}).returncode, 0)
        job = deepcopy(self.job)
        job["steps"][1]["conclusion"] = "failure"
        self.assertNotEqual(self.verify(job=job).returncode, 0)

    def test_refuses_archive_drift_and_oversized_input(self):
        changes = (("name", "payable-devnet-groth16-proof-2"), ("digest", "sha256:" + SOURCE),
                   ("created_at", "2026-12-04T01:00:13Z"), ("size_in_bytes", 16385), ("expired", True))
        for field, value in changes:
            with self.subTest(field=field):
                self.assertNotEqual(self.verify(archive={**self.archive, field: value}).returncode, 0)
        wrong_repo = {**self.archive["workflow_run"], "head_repository_id": 43}
        self.assertNotEqual(self.verify(archive={**self.archive, "workflow_run": wrong_repo}).returncode, 0)

    def test_proof_b_confirmation_can_reuse_successful_proof_attempt(self):
        job = deepcopy(self.job)
        job["name"] = "payable-paired-proof-b"
        job["steps"][0]["name"] = "Generate and verify Proof B for the two registered payouts"
        archive = {**self.archive, "name": "payable-paired-proof-b-1"}
        result = self.verify(job=job, archive=archive, stage="proof-b")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotEqual(self.verify(job=self.job, archive=archive, stage="proof-b").returncode, 0)
