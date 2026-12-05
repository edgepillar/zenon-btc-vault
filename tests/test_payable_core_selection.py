import json
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
import unittest


ROOT = Path(__file__).resolve().parents[1]
PAYABLE = Path("research/zeno-payable-statement")
PINS = PAYABLE / "devnet/paired-capture.json"
REPOSITORY = "fixture/vault"
REPO_ID = 42
UPLOAD_ACTION = "Run actions/upload-artifact@b7c566a772e6b6bfb58ed0dc250532a479d7789f"
FIXTURE = """
uname() {
  case "$1" in -s) printf '%s\\n' Linux ;; -m) printf '%s\\n' x86_64 ;; esac
}
awk() {
  if [[ "${2:-}" = /proc/meminfo ]]; then printf '%s\\n' 33554432; else command awk "$@"; fi
}
df() { printf 'Filesystem Size Used Available Capacity Mounted\\nfixture 0 0 107374182400 0%% /\\n'; }
timeout() { shift; "$@"; }
gh() {
  prefix="repos/$GITHUB_REPOSITORY/actions/runs/$FIXTURE_RUN"
  case "$2" in
    "$prefix/attempts/$FIXTURE_ATTEMPT") printf '%s' "$RUN_RECORD" ;;
    "$prefix/attempts/$FIXTURE_ATTEMPT/jobs?per_page=30") printf '%s' "$JOB_RECORD" ;;
    "$prefix/artifacts?name=payable-devnet-core-proof-$FIXTURE_ATTEMPT") printf '%s' "$ARCHIVE_RECORD" ;;
    *) return 2 ;;
  esac
}
export -f uname awk df timeout gh
exec bash "$1" select-core "$2"
"""


@unittest.skipUnless(shutil.which("jq") and shutil.which("bash"), "The selector needs Bash and jq")
class PayableCoreSelectionTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.workspace = Path(directory.name)
        for path in (PAYABLE / "ziren/recursion.sh", PAYABLE / "devnet/qualified-capture.sh"):
            target = self.workspace / path
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / path, target)
        self.pins = json.loads((ROOT / PINS).read_text())
        self.archive_pin = {"id": 789, "bytes": 10_000, "sha256": "b" * 64}
        self.recovered = {"run": 123, "job": 456, "attempt": 2, "source": "a" * 40, "artifact": self.archive_pin}

    def select(self, *, recovery_pin=True, pin=None, archive_fields=None, run_conclusion="success"):
        proving = self.pins["proving"]
        active = self.recovered if recovery_pin else {**proving, "job": proving["coreJob"]}
        if recovery_pin:
            proving["recoveryProof"] = active if pin is None else pin
        else:
            proving.pop("recoveryProof", None)
        (self.workspace / PINS).write_text(json.dumps(self.pins))
        run, attempt, source = active["run"], active["attempt"], active["source"]
        run_record = {
            "id": run, "run_attempt": attempt, "head_sha": source, "event": "workflow_dispatch",
            "path": ".github/workflows/research-replays.yml", "status": "completed", "conclusion": run_conclusion,
            "repository": {"id": REPO_ID}, "head_repository": {"id": REPO_ID},
        }
        job = {
            "id": active["job"], "run_id": run, "run_attempt": attempt, "head_sha": source,
            "name": "payable-core", "status": "completed", "conclusion": "success",
            "steps": [
                {"name": "Generate and verify the payable Core proof", "number": 7,
                 "conclusion": "success", "completed_at": "2026-12-05T01:00:10Z"},
                {"name": UPLOAD_ACTION, "number": 8, "conclusion": "success",
                 "started_at": "2026-12-05T01:00:11Z", "completed_at": "2026-12-05T01:00:14Z"},
            ],
        }
        archive = {
            "id": self.archive_pin["id"], "name": f"payable-devnet-core-proof-{attempt}", "expired": False,
            "size_in_bytes": self.archive_pin["bytes"], "digest": "sha256:" + self.archive_pin["sha256"],
            "created_at": "2026-12-05T01:00:12Z",
            "workflow_run": {"id": run, "head_sha": source, "repository_id": REPO_ID, "head_repository_id": REPO_ID},
            **(archive_fields or {}),
        }
        env = dict(
            os.environ, GITHUB_ACTIONS="true", GITHUB_WORKSPACE=str(self.workspace),
            GITHUB_REPOSITORY=REPOSITORY, GITHUB_REPOSITORY_ID=str(REPO_ID),
            GITHUB_OUTPUT="/dev/stdout", PAYABLE_CAPTURE_VARIANT="paired", RECURSION_TOOLS_ARCHIVE_BYTES="177115858",
            FIXTURE_RUN=str(run), FIXTURE_ATTEMPT=str(attempt), RUN_RECORD=json.dumps(run_record),
            JOB_RECORD=json.dumps({"total_count": 1, "jobs": [job]}),
            ARCHIVE_RECORD=json.dumps({"total_count": 1, "artifacts": [archive]}),
        )
        script = self.workspace / PAYABLE / "ziren/recursion.sh"
        return subprocess.run(["bash", "-c", FIXTURE, "fixture", str(script), str(self.workspace)],
                              env=env, capture_output=True, text=True, check=False, timeout=5)

    def test_selects_the_exact_recovered_archive(self):
        result = self.select()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(), ["run=123", "artifact=789", "archive_sha256=" + "b" * 64])

    def test_original_route_still_selects_successful_upload(self):
        result = self.select(recovery_pin=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"run={self.pins['proving']['run']}\n", result.stdout)

    def test_recovery_refuses_incomplete_pin_and_archive_drift(self):
        incomplete_pin = {key: value for key, value in self.recovered.items() if key != "artifact"}
        cases = {
            "incomplete pin": {"pin": incomplete_pin},
            "archive ID": {"archive_fields": {"id": 790}},
            "archive size": {"archive_fields": {"size_in_bytes": 10_001}},
            "archive digest": {"archive_fields": {"digest": "sha256:" + "c" * 64}},
            "upload time": {"archive_fields": {"created_at": "2026-12-05T01:00:15Z"}},
            "run conclusion": {"run_conclusion": "failure"},
        }
        for name, options in cases.items():
            with self.subTest(name=name):
                result = self.select(**options)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")
