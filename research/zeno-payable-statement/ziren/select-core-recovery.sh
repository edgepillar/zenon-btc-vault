#!/usr/bin/env bash
set -euo pipefail
umask 077

test "${GITHUB_ACTIONS:-}" = true
source "$GITHUB_WORKSPACE/research/zeno-payable-statement/devnet/qualified-capture.sh"
test "$PAIRED_CAPTURE_JSON" != null
origin="$(paired_core_recovery_origin)"
api="repos/$GITHUB_REPOSITORY/actions"

if ! timeout 20s gh api "$api/runs/$PAIRED_CORE_RUN/attempts/$PAIRED_CORE_ATTEMPT" | jq -e '
  .id == (env.PAIRED_CORE_RUN | tonumber) and .run_attempt == (env.PAIRED_CORE_ATTEMPT | tonumber) and
  .head_sha == env.PAIRED_CORE_SOURCE and .event == "workflow_dispatch" and
  .path == ".github/workflows/research-replays.yml" and .repository.id == (env.GITHUB_REPOSITORY_ID | tonumber) and
  .head_repository.id == .repository.id and .status == "completed" and .conclusion == "failure"
' >/dev/null; then
  printf '%s\n' "A completed failure of the original paired Core run is required." >&2
  exit 1
fi

job="$(jq -er .coreJob <<< "$origin")"
timeout 20s gh api "$api/jobs/$job" | jq -e --argjson id "$job" '
  .id == $id and .run_id == (env.PAIRED_CORE_RUN | tonumber) and
  .run_attempt == (env.PAIRED_CORE_ATTEMPT | tonumber) and .head_sha == env.PAIRED_CORE_SOURCE and
  .name == "payable-core" and .status == "completed" and .conclusion == "failure"
' >/dev/null
timeout 20s gh api "$api/runs/$PAIRED_CORE_RUN/artifacts?name=payable-devnet-core-proof-$PAIRED_CORE_ATTEMPT" |
  jq -e '.total_count == 0 and .artifacts == []' >/dev/null

artifact="$(jq -er .inputArchive.id <<< "$origin")"
timeout 20s gh api "$api/artifacts/$artifact" | jq -e --argjson selected "$origin" '
  .id == $selected.inputArchive.id and .name == ("payable-core-inputs-" + env.PAIRED_CORE_ATTEMPT) and
  .size_in_bytes == $selected.inputArchive.bytes and .size_in_bytes > 0 and .size_in_bytes <= 134348800 and
  .digest == ("sha256:" + $selected.inputArchive.sha256) and .expired == false and
  .workflow_run.id == $selected.run and .workflow_run.head_sha == $selected.source and
  .workflow_run.repository_id == (env.GITHUB_REPOSITORY_ID | tonumber) and
  .workflow_run.head_repository_id == .workflow_run.repository_id
' >/dev/null
printf 'run=%s\nartifact=%s\n' "$PAIRED_CORE_RUN" "$artifact" >> "$GITHUB_OUTPUT"
printf 'PAYABLE_CORE_RECOVERY_INPUT %s %s %s\n' "$PAIRED_CORE_RUN" "$job" "$artifact"
