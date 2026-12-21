#!/usr/bin/env bash
# Select the retained Taproot release proof.
# The `release-relation` job of zeno-checks.yml runs this with the job's environment.
set -eo pipefail

umask 077
work="$(mktemp -d "$RUNNER_TEMP/release-relation.XXXXXX")"
printf 'RELATION_WORK=%s\n' "$work" >> "$GITHUB_ENV"
run="repos/$GITHUB_REPOSITORY/actions/runs/$RELATION_RUN/attempts/1"
timeout 20s gh api "$run" | jq -e '
  .id == (env.RELATION_RUN | tonumber) and .run_attempt == 1 and
  .head_sha == env.RELATION_SOURCE and .event == "workflow_dispatch" and
  .path == ".github/workflows/zeno-checks.yml" and .conclusion == "success" and
  .repository.id == (env.GITHUB_REPOSITORY_ID | tonumber)
' >/dev/null
timeout 20s gh api "$run/jobs?per_page=20" | jq -e '
  any(.jobs[]; .id == 141368838712 and .head_sha == env.RELATION_SOURCE and .conclusion == "success" and
    any(.steps[]; .name == "Verify the registered proof and confirm the exact Taproot payout" and .conclusion == "success"))
' >/dev/null
# The pinned evidence manifest records the original artifact after GitHub's retention period.
timeout 20s python3 -B -m vault_evidence.evidence_archive meta "$RELATION_ARTIFACT" | jq -e '
  .artifact_id == (env.RELATION_ARTIFACT | tonumber) and .artifact_name == "release-proof-taproot" and
  .bytes == (env.RELATION_BYTES | tonumber) and .sha256 == env.RELATION_ARCHIVE_SHA and
  .workflow_run_id == (env.RELATION_RUN | tonumber) and .workflow_run_head_sha == env.RELATION_SOURCE
' >/dev/null
timeout --kill-after=5s 120s python3 -B -m vault_evidence.evidence_archive zip "$RELATION_ARTIFACT" | python3 -B -c '
from pathlib import Path
import sys
from vault_evidence.archives import checked_archive, read_member
from vault_evidence.proofs import write_private

size, digest, destination = sys.argv[1:]
member, limit = "release-proof.json", 4096
with checked_archive(sys.stdin.buffer, int(size), digest, {member: limit}) as archive:
    write_private(Path(destination) / member, read_member(archive, member, limit))
' "$RELATION_BYTES" "$RELATION_ARCHIVE_SHA" "$work"
