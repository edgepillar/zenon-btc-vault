from collections import namedtuple
from contextlib import redirect_stderr
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest import mock

from regtest import RegtestError
from vault_evidence import archive_gh as front
from vault_evidence import evidence_archive as archive


ROOT = Path(__file__).resolve().parent.parent
FRONTEND = ROOT / ".github" / "archive-gh" / "gh"
ACTIONS = f"repos/{archive.REPOSITORY}/actions"
REPOSITORY_ID = 1469913968
PAYLOAD = b"PK\x05\x06" + bytes(18)
Result = namedtuple("Result", "code out err executed")


def manifest_item(artifact_id, name, run, payload=PAYLOAD):
    return {"artifact_id": artifact_id, "artifact_name": name, "asset": f"{artifact_id}-{name}.zip",
            "bytes": len(payload), "sha256": sha256(payload).hexdigest(), "workflow_run_id": run,
            "workflow_run_head_sha": "ab" * 20, "created_at": "2026-12-01T00:00:00Z"}


def bound(item):
    return {"runId": item["workflow_run_id"], "jobId": 140000000001, "uploadStep": 8, "id": item["artifact_id"],
            "name": item["artifact_name"], "bytes": item["bytes"], "sha256": item["sha256"],
            "createdAt": item["created_at"]}


def run_record(run, head_sha="ab" * 20, branch="evidence"):
    repository = {"id": REPOSITORY_ID, "full_name": archive.REPOSITORY}
    return {"id": run, "head_sha": head_sha, "head_branch": branch, "repository": repository,
            "head_repository": dict(repository)}


def executable(path, text):
    path.write_text(text)
    path.chmod(0o755)
    return path


class RequestTests(unittest.TestCase):
    def test_routes_every_artifact_request_to_the_archive(self):
        for argv in (["api", f"{ACTIONS}/artifacts/1"], ["api", "-X", "GET", f"{ACTIONS}/artifacts/1/zip"],
                     ["api", "repos/someone/else/actions/runs/1/artifacts"], ["api", "/repos/a/b/actions/ARTIFACTS"],
                     ["run", "download", "1"]):
            with self.subTest(argv=argv):
                self.assertTrue(front.artifact_request(argv))
        for argv in (["api", f"{ACTIONS}/runs/1"], ["api", f"{ACTIONS}/runs/1/attempts/1/jobs?per_page=20"],
                     ["api", f"{ACTIONS}/jobs/1"], ["api", f"repos/{archive.REPOSITORY}/check-runs/1/annotations"],
                     ["release", "download", archive.ARCHIVE_TAG], ["run", "view", "1"], []):
            with self.subTest(argv=argv):
                self.assertFalse(front.artifact_request(argv))

    def test_parses_the_endpoints_that_the_retained_scripts_use(self):
        self.assertEqual(front.parse(["api", f"{ACTIONS}/artifacts/15635210732"]), ("artifact", 15635210732, None))
        for argv in (["api", "--allow-escape-sequences", f"{ACTIONS}/artifacts/15635210732/zip"],
                     ["api", f"{ACTIONS}/artifacts/15635210732/zip", "--allow-escape-sequences"],
                     ["api", f"{ACTIONS}/artifacts/15635210732/zip"]):
            with self.subTest(argv=argv):
                self.assertEqual(front.parse(argv), ("zip", 15635210732, None))
        self.assertEqual(front.parse(["api", f"{ACTIONS}/runs/47012441839/artifacts?per_page=100"]),
                         ("run", 47012441839, 100))
        self.assertEqual(front.parse(["api", f"{ACTIONS}/runs/47181613501/artifacts?per_page=20"]),
                         ("run", 47181613501, 20))
        self.assertEqual(front.parse(["api", f"{ACTIONS}/runs/47181613501/artifacts"]), ("run", 47181613501, 30))

    def test_refuses_every_other_artifact_request(self):
        for argv in (["run", "download", "47012441839"], ["api", "repos/someone/else/actions/artifacts/1"],
                     ["api", f"/{ACTIONS}/artifacts/1"], ["api", f"{ACTIONS}/artifacts/01"],
                     ["api", f"{ACTIONS}/artifacts/1/"], ["api", f"{ACTIONS}/artifacts"],
                     ["api", f"{ACTIONS}/artifacts?per_page=100"], ["api", f"{ACTIONS}/runs/1/artifacts?per_page=0"],
                     ["api", f"{ACTIONS}/runs/1/artifacts?per_page=101"],
                     ["api", f"{ACTIONS}/runs/1/artifacts?per_page=20&page=2"],
                     ["api", f"{ACTIONS}/runs/1/artifacts?name=proof"], ["api", "--paginate", f"{ACTIONS}/runs/1/artifacts"],
                     ["api", "-X", "DELETE", f"{ACTIONS}/artifacts/1"],
                     ["api", "--allow-escape-sequences", "--allow-escape-sequences", f"{ACTIONS}/artifacts/1/zip"]):
            with self.subTest(argv=argv), self.assertRaises(RegtestError):
                front.parse(argv)


class FrontEndCase(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        (self.root / "bin").mkdir()
        (self.root / "front").mkdir()
        self.gh = executable(self.root / "bin" / "gh", "#!/bin/sh\nexit 0\n")
        self.front = executable(self.root / "front" / "gh", "#!/bin/sh\nexit 1\n")
        self.proof = manifest_item(15000000001, "synthetic-proof", 46000000001)
        self.log = manifest_item(15000000002, "synthetic-log", 46000000001)
        self.foreign = manifest_item(15000000003, "foreign-proof", 46000000002)
        self.manifest = {"schema": 1, "repository": archive.REPOSITORY, "release_tag": archive.ARCHIVE_TAG,
                         "artifacts": [self.proof, self.log, self.foreign], "unrecoverable": []}
        self.lineage = {"artifacts": [bound(self.proof)]}
        self.runs = {46000000001: run_record(46000000001), 46000000002: run_record(46000000002)}
        self.requested_runs, self.fetched = [], []

    def call(self, argv, lineage=True, payload=PAYLOAD):
        raw = json.dumps(self.manifest).encode("ascii")
        manifest_path = self.root / "manifest.json"
        manifest_path.write_bytes(raw)
        environ = {"PATH": os.pathsep.join([str(self.front.parent), str(self.gh.parent)])}
        if lineage is not None:
            lineage_path = self.root / "lineage.json"
            lineage_path.write_text(json.dumps(self.lineage if lineage is True else lineage))
            environ["ARCHIVE_LINEAGE"] = str(lineage_path)
        out, err, executed = io.BytesIO(), io.StringIO(), []

        def run_api(gh, run):
            self.requested_runs.append((gh, run))
            return self.runs[run]

        def fetch(name, size, gh):
            self.fetched.append((name, size, gh))
            return payload

        with mock.patch.object(archive, "MANIFEST_PATH", manifest_path), \
                mock.patch.object(archive, "MANIFEST_SHA256", sha256(raw).hexdigest()), redirect_stderr(err):
            try:
                front.main(argv, frontend=self.front, environ=environ, stdout=out,
                           execute=lambda path, args: executed.append((path, args)), run_api=run_api, fetch=fetch)
            except SystemExit as exit_:
                return Result(exit_.code, out.getvalue(), err.getvalue(), executed)
        return Result(0, out.getvalue(), err.getvalue(), executed)

    def assertRefused(self, result, message):
        self.assertEqual((result.code, result.out, result.executed), (1, b"", []))
        self.assertIn(message, result.err)


class ServeTests(FrontEndCase):
    def test_serves_the_manifest_record_with_the_producing_run(self):
        result = self.call(["api", f"{ACTIONS}/artifacts/15000000001"])
        self.assertEqual(result.code, 0, result.err)
        self.assertEqual(json.loads(result.out), {
            "id": 15000000001, "name": "synthetic-proof", "size_in_bytes": len(PAYLOAD),
            "digest": "sha256:" + sha256(PAYLOAD).hexdigest(), "created_at": "2026-12-01T00:00:00Z",
            "expired": False, "workflow_run": {"id": 46000000001, "repository_id": REPOSITORY_ID,
                                               "head_repository_id": REPOSITORY_ID, "head_branch": "evidence",
                                               "head_sha": "ab" * 20}})
        self.assertEqual(self.requested_runs, [(self.gh, 46000000001)])
        self.assertEqual(self.fetched, [])

    def test_serves_the_archived_bytes_through_the_hidden_cli(self):
        result = self.call(["api", "--allow-escape-sequences", f"{ACTIONS}/artifacts/15000000001/zip"])
        self.assertEqual((result.code, result.out, result.executed), (0, PAYLOAD, []))
        self.assertEqual(self.fetched, [(self.proof["asset"], self.proof["bytes"], self.gh)])

    def test_lists_every_archived_artifact_of_a_bound_run(self):
        result = self.call(["api", f"{ACTIONS}/runs/46000000001/artifacts?per_page=20"])
        self.assertEqual(result.code, 0, result.err)
        listing = json.loads(result.out)
        self.assertEqual(listing["total_count"], 2)
        self.assertEqual([(item["id"], item["name"]) for item in listing["artifacts"]],
                         [(15000000001, "synthetic-proof"), (15000000002, "synthetic-log")])
        self.assertTrue(all(item["workflow_run"]["repository_id"] == REPOSITORY_ID and item["expired"] is False
                            for item in listing["artifacts"]))
        self.assertEqual(self.requested_runs, [(self.gh, 46000000001)])

    def test_serves_only_archives_that_the_replay_bound(self):
        for path in (f"{ACTIONS}/artifacts/15000000002", f"{ACTIONS}/artifacts/15000000002/zip"):
            with self.subTest(path=path):
                self.assertRefused(self.call(["api", path]), "is not bound to exactly one producer upload")
        self.assertRefused(self.call(["api", f"{ACTIONS}/runs/46000000002/artifacts"]),
                           "has no producer upload bound")
        self.assertRefused(self.call(["api", f"{ACTIONS}/artifacts/15999999999"]), "is not in the evidence archive")
        self.assertEqual((self.fetched, self.requested_runs), ([], []))

    def test_refuses_a_bound_record_that_differs_from_the_manifest(self):
        for field, value in (("runId", 46000000002), ("name", "synthetic-log"), ("bytes", len(PAYLOAD) + 1),
                             ("bytes", float(len(PAYLOAD))), ("sha256", "00" * 32),
                             ("createdAt", "2026-12-01T00:00:01Z"), ("createdAt", None)):
            with self.subTest(field=field, value=value):
                lineage = {"artifacts": [{**bound(self.proof), field: value}]}
                for path in (f"{ACTIONS}/artifacts/15000000001", f"{ACTIONS}/artifacts/15000000001/zip"):
                    self.assertRefused(self.call(["api", path], lineage), "differs from its bound producer upload")
        self.assertEqual(self.fetched, [])

    def test_takes_the_run_from_the_lineage_header(self):
        entry = {key: value for key, value in bound(self.proof).items() if key != "runId"}
        result = self.call(["api", f"{ACTIONS}/artifacts/15000000001"], {"runId": 46000000001, "artifacts": [entry]})
        self.assertEqual(result.code, 0, result.err)
        self.assertRefused(self.call(["api", f"{ACTIONS}/artifacts/15000000001"],
                                     {"runId": 46000000002, "artifacts": [entry]}),
                           "differs from its bound producer upload")

    def test_requires_one_well_formed_lineage(self):
        path = f"{ACTIONS}/artifacts/15000000001"
        self.assertRefused(self.call(["api", path], lineage=None), "ARCHIVE_LINEAGE")
        for lineage in ({"artifacts": {}}, {"artifacts": [7]}, [bound(self.proof)]):
            with self.subTest(lineage=lineage):
                self.assertRefused(self.call(["api", path], lineage), "Malformed archive lineage")
        self.assertRefused(self.call(["api", path], {"artifacts": [bound(self.proof)] * 2}),
                           "is not bound to exactly one producer upload")

    def test_binds_the_repository_at_run_level(self):
        for change in ({"head_sha": "cd" * 20}, {"id": 46000000009}, {"id": "46000000001"}, {"repository": None},
                       {"head_repository": {}}, {"repository": {"id": REPOSITORY_ID, "full_name": "someone/else"}},
                       {"repository": {"id": str(REPOSITORY_ID), "full_name": archive.REPOSITORY}}):
            with self.subTest(change=change):
                self.runs[46000000001] = {**run_record(46000000001), **change}
                for path in (f"{ACTIONS}/artifacts/15000000001", f"{ACTIONS}/runs/46000000001/artifacts"):
                    result = self.call(["api", path])
                    self.assertEqual((result.code, result.out), (1, b""))
                    self.assertRegex(result.err, "Run 46000000001 (differs from the evidence manifest|"
                                                 "does not report its repository)")

    def test_refuses_runs_it_cannot_list_as_the_api_would(self):
        self.assertRefused(self.call(["api", f"{ACTIONS}/runs/46000000001/artifacts?per_page=1"]),
                           "more archived artifacts than one page holds")
        self.lineage["artifacts"].append({**bound(self.proof), "id": 15000000009, "runId": 46000000009})
        self.assertRefused(self.call(["api", f"{ACTIONS}/runs/46000000009/artifacts"]), "holds no artifacts of run")
        self.manifest["unrecoverable"] = [{"artifact_id": 15000000004, "workflow_run_id": 46000000001}]
        self.assertRefused(self.call(["api", f"{ACTIONS}/runs/46000000001/artifacts"]), "lacks artifacts of run")
        self.assertEqual(self.requested_runs, [])

    def test_refuses_changed_archive_bytes(self):
        for payload in (PAYLOAD[:-1] + b"\x01", PAYLOAD + b"\x00"):
            with self.subTest(length=len(payload)):
                self.assertRefused(self.call(["api", f"{ACTIONS}/artifacts/15000000001/zip"], payload=payload),
                                   "differs from the evidence manifest")


class PassthroughTests(FrontEndCase):
    def test_passes_every_other_call_unchanged_to_the_hidden_cli(self):
        for argv in (["api", f"{ACTIONS}/runs/47012441839/attempts/1/jobs?per_page=100"],
                     ["api", f"{ACTIONS}/jobs/143940649394"], ["release", "view", archive.ARCHIVE_TAG]):
            with self.subTest(argv=argv):
                result = self.call(argv, lineage=None)
                self.assertEqual((result.code, result.out, result.err), (0, b"", ""))
                self.assertEqual(result.executed, [(str(self.gh), ["gh", *argv])])
        self.assertEqual((self.requested_runs, self.fetched), ([], []))

    def test_finds_the_cli_behind_the_front_end(self):
        empty = self.root / "empty"
        empty.mkdir()
        alias = self.root / "alias"
        alias.mkdir()
        (alias / "gh").symlink_to(self.front)
        disabled = self.root / "disabled"
        disabled.mkdir()
        (disabled / "gh").write_text("#!/bin/sh\n")
        relative = os.path.relpath(self.gh.parent)
        search = [str(self.front.parent), "", relative, str(empty), str(alias), str(disabled), str(self.gh.parent)]
        self.assertEqual(front.next_gh(self.front, os.pathsep.join(search)), self.gh)
        with self.assertRaisesRegex(RegtestError, "not on PATH"):
            front.next_gh(self.front, os.pathsep.join(search[:-1]))


class EntryScriptTests(unittest.TestCase):
    """Run .github/archive-gh/gh as the retained scripts do, with a stand-in GitHub CLI behind it."""

    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        (self.root / "bin").mkdir()
        executable(self.root / "bin" / "gh", '#!/bin/sh\nprintf "%s\\n" "$@" >> "$GH_LOG"\n'
                                              'if [ "$1" = api ]; then cat "$RUN_RECORD"; fi\n')
        self.log = self.root / "gh.log"
        self.record = self.root / "run.json"
        self.lineage = self.root / "lineage.json"
        interpreter = os.path.dirname(sys.executable)
        self.environ = {"PATH": os.pathsep.join([str(FRONTEND.parent), str(self.root / "bin"), interpreter,
                                                 "/usr/bin", "/bin"]),
                        "GH_LOG": str(self.log), "RUN_RECORD": str(self.record), "ARCHIVE_LINEAGE": str(self.lineage)}

    def run_gh(self, *argv):
        return subprocess.run(["gh", *argv], env=self.environ, cwd=self.root, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)

    def test_front_end_is_executable(self):
        self.assertTrue(os.access(FRONTEND, os.X_OK))

    def test_passes_other_calls_to_the_cli_on_path(self):
        self.record.write_text('{"id": 1}')
        argv = ["api", f"{ACTIONS}/runs/47014554731/attempts/1/jobs?per_page=100", "--jq", ".jobs[] | .name"]
        completed = self.run_gh(*argv)
        self.assertEqual((completed.returncode, completed.stdout, completed.stderr), (0, b'{"id": 1}', b""))
        self.assertEqual(self.log.read_text().splitlines(), argv)

    def test_serves_a_committed_record_as_the_retained_recovery_script_checks_it(self):
        manifest = archive.load_manifest()
        item = archive.entry(manifest, 15683853146)
        self.lineage.write_text(json.dumps({"artifacts": [bound(item)]}))
        self.record.write_text(json.dumps(run_record(47014554731, item["workflow_run_head_sha"], "payable-proof-b-live")))
        completed = self.run_gh("api", f"{ACTIONS}/artifacts/15683853146")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        record = json.loads(completed.stdout)
        self.assertEqual((record["id"], record["name"], record["expired"], record["size_in_bytes"], record["digest"]),
                         (15683853146, "paired-devnet-proof-b", False, 2035,
                          "sha256:d3860b25422cacbad825129d2636ad733a2d624f2d7f56ba7ac7491c9a05a597"))
        self.assertEqual(record["workflow_run"], {
            "id": 47014554731, "head_sha": "1bcf3a77d0c7a82a1729bc6a5cf42ebef4b72a26", "head_branch": "payable-proof-b-live",
            "repository_id": REPOSITORY_ID, "head_repository_id": REPOSITORY_ID})
        self.assertEqual(self.log.read_text().splitlines(), ["api", f"{ACTIONS}/runs/47014554731"])

    def test_refuses_without_a_lineage_and_never_reaches_the_cli(self):
        del self.environ["ARCHIVE_LINEAGE"]
        completed = self.run_gh("api", "--allow-escape-sequences", f"{ACTIONS}/artifacts/15683853146/zip")
        self.assertEqual((completed.returncode, completed.stdout), (1, b""))
        self.assertIn(b"archive-gh: ARCHIVE_LINEAGE", completed.stderr)
        self.assertFalse(self.log.exists())


class WorkflowTests(unittest.TestCase):
    RETAINED_SCRIPTS = {
        ".github/scripts/fetch-accepted-release.sh", ".github/scripts/select-paired-payable-acceptance.sh",
        "research/zeno-payable-statement/devnet/hydrate-capture.sh",
        ".github/scripts/replay-paired-payable-acceptance.sh", ".github/scripts/recover-paired-proof-b.sh",
    }

    def test_retained_scripts_read_artifacts_through_the_front_end(self):
        calls = []
        for workflow in (ROOT / ".github" / "workflows").glob("*.yml"):
            for line in workflow.read_text().splitlines():
                match = re.search(r"\bbash ((?:\.github/scripts|research)/\S+\.sh)\b", line)
                if match and not (ROOT / match[1]).exists():
                    calls.append((match[1], line.strip()))
        self.assertEqual({script for script, _ in calls}, self.RETAINED_SCRIPTS)
        prefix = 'PATH="$GITHUB_WORKSPACE/.github/archive-gh:$PATH" bash '
        self.assertEqual([line for _, line in calls if not line.startswith(prefix)], [])


if __name__ == "__main__":
    unittest.main()
