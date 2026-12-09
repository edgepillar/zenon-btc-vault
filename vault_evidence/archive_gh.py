"""Answer the artifact requests of retained audit scripts from the evidence archive.

Some replays run fetch scripts from retained audit revisions without changing
them. Those scripts read workflow artifacts through three GitHub Actions
endpoints, which stop answering once GitHub deletes the artifacts:

    repos/{repository}/actions/runs/{run}/artifacts?per_page={count}
    repos/{repository}/actions/artifacts/{id}
    repos/{repository}/actions/artifacts/{id}/zip

The replay jobs put .github/archive-gh first on PATH while a retained script
runs, so its gh calls reach this front-end. It answers those endpoints from the
pinned evidence manifest and the release, refuses every other artifact request,
and passes all other calls unchanged to the next gh on PATH.

An artifact record carries the API fields that the retained scripts check. Its
ID, name, size, digest, upload time, run and head commit come from the manifest.
Its repository IDs and head branch come from the producing run as the Actions
API reports it, after that run's head commit matches the manifest. `expired` is
false because the release serves the original bytes.

The front-end serves an artifact record or its bytes only when the replay's
lineage file, named by ARCHIVE_LINEAGE, binds that artifact to its producer
upload step with the same record. It lists only runs that the lineage covers.
"""

import json
import os
from pathlib import Path
import re
import subprocess
import sys

from regtest import RegtestError, require

from . import evidence_archive as archive


ACTIONS = re.escape(f"repos/{archive.REPOSITORY}/actions/")
NUMBER = r"[1-9][0-9]{0,15}"
ARTIFACT = re.compile(ACTIONS + rf"artifacts/(?P<id>{NUMBER})(?P<zip>/zip)?")
RUN_ARTIFACTS = re.compile(ACTIONS + rf"runs/(?P<run>{NUMBER})/artifacts(?:\?per_page=(?P<per_page>100|[1-9][0-9]?))?")
RAW_OUTPUT = "--allow-escape-sequences"
DEFAULT_PER_PAGE = 30
RECORD_LIMIT = 1024 * 1024


def artifact_request(argv):
    """Return whether a gh invocation could read a workflow artifact."""
    if argv[:1] == ["api"]:
        return any("artifacts" in argument.lower() for argument in argv[1:])
    return argv[:2] == ["run", "download"]


def parse(argv):
    """Return the kind, identifier and page size of a supported artifact request."""
    require(argv[:1] == ["api"], "The evidence archive serves artifacts only through gh api")
    paths = [argument for argument in argv[1:] if argument != RAW_OUTPUT]
    require(len(paths) == 1 and len(argv) - len(paths) <= 2, "Unsupported options for an artifact request")
    match = ARTIFACT.fullmatch(paths[0])
    if match is not None:
        return ("zip" if match["zip"] else "artifact"), int(match["id"]), None
    match = RUN_ARTIFACTS.fullmatch(paths[0])
    require(match is not None, f"Unsupported artifact request: {paths[0]}")
    return "run", int(match["run"]), int(match["per_page"] or DEFAULT_PER_PAGE)


def load_lineage(path):
    require(bool(path), "ARCHIVE_LINEAGE must name the replay's archive lineage")
    with open(path, "rb") as source:
        raw = source.read(RECORD_LIMIT + 1)
    require(len(raw) <= RECORD_LIMIT, "The archive lineage is too large")
    lineage = json.loads(raw)
    require(isinstance(lineage, dict) and isinstance(lineage.get("artifacts"), list) and
            all(isinstance(bound, dict) for bound in lineage["artifacts"]), "Malformed archive lineage")
    return lineage


def bound_run(lineage, bound):
    return bound.get("runId", lineage.get("runId"))


def require_bound(lineage, item):
    """Require the lineage to bind this archive to its producer upload with the same record."""
    artifact_id = item["artifact_id"]
    matches = [bound for bound in lineage["artifacts"] if type(bound.get("id")) is int and bound["id"] == artifact_id]
    require(len(matches) == 1, f"Artifact {artifact_id} is not bound to exactly one producer upload in this replay")
    bound = matches[0]
    observed = [bound_run(lineage, bound), bound.get("name"), bound.get("bytes"), bound.get("sha256"),
                bound.get("createdAt")]
    recorded = [item["workflow_run_id"], item["artifact_name"], item["bytes"], item["sha256"], item["created_at"]]
    require(json.dumps(observed) == json.dumps(recorded),
            f"Artifact {artifact_id} differs from its bound producer upload")


def actions_run(gh, run):
    completed = subprocess.run([str(gh), "api", f"repos/{archive.REPOSITORY}/actions/runs/{run}"],
                               stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, timeout=20, check=True)
    require(len(completed.stdout) <= RECORD_LIMIT, f"Unexpected record size for run {run}")
    return json.loads(completed.stdout)


def producing_run(gh, run, head_sha, run_api):
    """Bind the repository at run level: the run must report the manifest's head commit."""
    record = run_api(gh, run)
    require(isinstance(record, dict) and type(record.get("id")) is int and record["id"] == run and
            record.get("head_sha") == head_sha, f"Run {run} differs from the evidence manifest")
    repository, head_repository = record.get("repository"), record.get("head_repository")
    require(isinstance(repository, dict) and isinstance(head_repository, dict) and
            repository.get("full_name") == archive.REPOSITORY and
            type(repository.get("id")) is int and type(head_repository.get("id")) is int,
            f"Run {run} does not report its repository")
    return {"id": run, "repository_id": repository["id"], "head_repository_id": head_repository["id"],
            "head_branch": record.get("head_branch"), "head_sha": head_sha}


def artifact_record(item, run):
    return {"id": item["artifact_id"], "name": item["artifact_name"], "size_in_bytes": item["bytes"],
            "digest": "sha256:" + item["sha256"], "created_at": item["created_at"], "expired": False,
            "workflow_run": run}


def encode(payload):
    return json.dumps(payload, sort_keys=True).encode("ascii") + b"\n"


def serve(argv, gh, lineage_path, run_api, fetch):
    kind, number, per_page = parse(argv)
    manifest = archive.load_manifest()
    lineage = load_lineage(lineage_path)
    if kind == "run":
        lost = {item.get("workflow_run_id") for item in manifest.get("unrecoverable", [])}
        require(number not in lost, f"The evidence archive lacks artifacts of run {number}")
        items = [archive.entry(manifest, item["artifact_id"]) for item in archive.run_entries(manifest, number)]
        require(len(items) > 0, f"The evidence archive holds no artifacts of run {number}")
        require(len(items) <= per_page, f"Run {number} has more archived artifacts than one page holds")
        require(any(bound_run(lineage, bound) == number for bound in lineage["artifacts"]),
                f"Run {number} has no producer upload bound in this replay")
        heads = {item["workflow_run_head_sha"] for item in items}
        require(len(heads) == 1, f"The evidence manifest records several head commits for run {number}")
        run = producing_run(gh, number, heads.pop(), run_api)
        return encode({"total_count": len(items), "artifacts": [artifact_record(item, run) for item in items]})
    item = archive.entry(manifest, number)
    require_bound(lineage, item)
    if kind == "zip":
        return archive.archive_bytes(manifest, number, lambda name, size: fetch(name, size, gh))
    return encode(artifact_record(item, producing_run(gh, item["workflow_run_id"], item["workflow_run_head_sha"],
                                                      run_api)))


def next_gh(frontend, search_path):
    """Find the GitHub CLI that the front-end hides on PATH."""
    hidden = Path(frontend).resolve()
    for directory in search_path.split(os.pathsep):
        if not os.path.isabs(directory):
            continue
        candidate = Path(directory) / "gh"
        if candidate.is_file() and os.access(candidate, os.X_OK) and candidate.resolve() != hidden:
            return candidate
    raise RegtestError("The GitHub CLI is not on PATH behind the archive front-end")


def main(argv=None, *, frontend, environ=None, stdout=None, execute=os.execv, run_api=actions_run,
         fetch=archive.release_asset):
    argv = sys.argv[1:] if argv is None else list(argv)
    environ = os.environ if environ is None else environ
    try:
        gh = next_gh(frontend, environ.get("PATH", ""))
        if not artifact_request(argv):
            execute(str(gh), ["gh", *argv])
            return
        payload = serve(argv, gh, environ.get("ARCHIVE_LINEAGE"), run_api, fetch)
        out = stdout if stdout is not None else sys.stdout.buffer
        out.write(payload)
        out.flush()
    except (RegtestError, OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        detail = str(exc) if isinstance(exc, RegtestError) else type(exc).__name__
        sys.stderr.write(f"archive-gh: {detail}\n")
        raise SystemExit(1)
