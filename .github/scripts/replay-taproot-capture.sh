#!/usr/bin/env bash
# Replay the source-bound proposal archive.
# The `taproot-capture` job of zeno-checks.yml runs this with the job's environment.
set -eo pipefail

run="repos/$GITHUB_REPOSITORY/actions/runs/$CAPTURE_RUN/attempts/1"
timeout 20s gh api "$run" | jq -e '
  .id == (env.CAPTURE_RUN | tonumber) and .run_attempt == 1 and
  .head_sha == env.CAPTURE_SOURCE and .event == "workflow_dispatch" and
  .status == "completed" and .conclusion == "success" and
  .repository.id == (env.GITHUB_REPOSITORY_ID | tonumber)
' >/dev/null
timeout 20s gh api "$run/jobs?per_page=20" | jq -e '
  any(.jobs[]; .head_sha == env.CAPTURE_SOURCE and .id == 141230155676 and .conclusion == "success" and
    any(.steps[]; .name == "Verify the persisted devnet before proving" and .conclusion == "success"))
' >/dev/null
# The pinned evidence manifest records the original artifact after GitHub's retention period.
timeout 20s python3 -B -m vault_evidence.evidence_archive meta "$CAPTURE_ARTIFACT" | jq -e '
  .artifact_id == (env.CAPTURE_ARTIFACT | tonumber) and .artifact_name == "zeno-validity-release-proposal" and
  .bytes == (env.CAPTURE_BYTES | tonumber) and .sha256 == env.CAPTURE_ARCHIVE_SHA and
  .workflow_run_id == (env.CAPTURE_RUN | tonumber) and .workflow_run_head_sha == env.CAPTURE_SOURCE
' >/dev/null
result="$(timeout --kill-after=5s 120s python3 -B -m vault_evidence.evidence_archive zip "$CAPTURE_ARTIFACT" |
  python3 -B -m vault_evidence.capture_audit "$CAPTURE_BYTES" "$CAPTURE_ARCHIVE_SHA")"
jq -e '.targetFileSha256 == env.CAPTURE_TARGET_SHA and .pendingMomentum == 110 and .batch == 4' \
  <<<"$result" >/dev/null
printf 'TAPROOT_CAPTURE_REPLAY %s\n' "$result"
