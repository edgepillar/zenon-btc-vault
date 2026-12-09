#!/usr/bin/env bash
set -euo pipefail
umask 077

work="$1"
repo=edgepillar/zenon-btc-vault
test "${GITHUB_ACTIONS:-}" = true
test "${GITHUB_REPOSITORY:-}" = "$repo"
test -n "${GH_TOKEN:-}"
run=47602345901
attempt=1
job=145933190318
artifact=15968294435
head=daf55db918472b09b2dfde0fb1e923489658e023

timeout 30s gh api "repos/$repo/actions/runs/$run/attempts/$attempt" |
  jq -e --arg head "$head" --argjson attempt "$attempt" '
    .head_sha == $head and .run_attempt == $attempt and .event == "workflow_dispatch"
    and .path == ".github/workflows/zeno-release-e2e.yml" and .conclusion == "success"
  ' >/dev/null
timeout 30s gh api "repos/$repo/actions/runs/$run/attempts/$attempt/jobs" |
  jq -e --arg head "$head" --argjson job "$job" '
    any(.jobs[]; .id == $job and .head_sha == $head and .name == "multi-asset-handoff"
        and .conclusion == "success"
        and any(.steps[]; .number == 10 and (.name | startswith("Run actions/upload-artifact@"))
                and .conclusion == "success"))
  ' >/dev/null
# The pinned evidence manifest records the original artifact after GitHub's retention period.
timeout 30s python3 -B -m vault_evidence.evidence_archive meta "$artifact" |
  jq -e --arg head "$head" --argjson run "$run" '
    .artifact_name == "multi-asset-payable-capture"
    and .workflow_run_id == $run and .workflow_run_head_sha == $head
    and .sha256 == "4bdc9718d97afa2f8d534b85b50a4de37e2dc8388bc67095ff5cecadd730c25e"
    and .bytes == 9965879
  ' >/dev/null
timeout 120s python3 -B -m vault_evidence.evidence_archive zip "$artifact" |
  env -u GH_TOKEN python3 -B -m vault_evidence.payable_capture "$work/capture"
