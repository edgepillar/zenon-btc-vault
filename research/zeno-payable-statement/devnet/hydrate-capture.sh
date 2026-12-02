#!/usr/bin/env bash
set -euo pipefail

test "${GITHUB_ACTIONS:-}" = true
test "$(uname -s)" = Linux
scope="${1:-checkpoint}"
case "$scope" in
  proposal|checkpoint|release) ;;
  *) exit 2 ;;
esac

export CAPTURE_EVENT=pull_request
export CAPTURE_RUN=46907572606
export CAPTURE_JOB=143553856186
export CAPTURE_SOURCE=df417f016e275443c8680155f8166ddfeda2fa00
if [[ "$scope" = release ]]; then
  test "$GITHUB_REPOSITORY" = edgepillar/zenon-btc-vault
  export CAPTURE_EVENT=push
  export CAPTURE_RUN=46930351236
  export CAPTURE_JOB=143636947117
  export CAPTURE_SOURCE=963ecadddb77053b52d4d23f041df1d908fe8030
fi
umask 077
work="$(mktemp -d "$RUNNER_TEMP/payable-preflight.XXXXXX")"
test "$(df -PB1 "$work" | awk 'NR == 2 { print $4 }')" -ge "$((21 * 1024 * 1024 * 1024))"
mkdir "$work/recorded"
run="repos/$GITHUB_REPOSITORY/actions/runs/$CAPTURE_RUN/attempts/1"
timeout 20s gh api "$run" | jq -e '
  .id == (env.CAPTURE_RUN | tonumber) and .run_attempt == 1 and
  .head_sha == env.CAPTURE_SOURCE and .event == env.CAPTURE_EVENT and
  .path == ".github/workflows/zeno-payable-devnet.yml" and
  .repository.id == (env.GITHUB_REPOSITORY_ID | tonumber) and
  .status == "completed" and .conclusion == "success"
' >/dev/null
timeout 20s gh api "$run/jobs?per_page=20" | jq -e '
  any(.jobs[]; .head_sha == env.CAPTURE_SOURCE and .id == (env.CAPTURE_JOB | tonumber)
    and .run_attempt == 1 and .name == "capture" and .status == "completed" and .conclusion == "success"
    and any(.steps[]; .name == "Bind the pending proposal to admitted devnet inputs" and .conclusion == "success"))
' >/dev/null
hydrate() {
  local kind="$1" id="$2" size="$3" sha256="$4"
  local format="${5:-$kind}" output="${6:-$work/recorded}"
  local artifact="repos/$GITHUB_REPOSITORY/actions/artifacts/$id"
  timeout 20s gh api "$artifact" | jq -e --arg kind "$kind" --arg id "$id" \
    --arg size "$size" --arg sha256 "$sha256" '
    .id == ($id | tonumber) and .name == ("payable-devnet-" + $kind) and
    .expired == false and .size_in_bytes == ($size | tonumber) and .digest == ("sha256:" + $sha256) and
    .workflow_run.head_sha == env.CAPTURE_SOURCE and .workflow_run.id == (env.CAPTURE_RUN | tonumber) and
    .workflow_run.repository_id == (env.GITHUB_REPOSITORY_ID | tonumber)
  ' >/dev/null
  timeout 60s gh api --allow-escape-sequences "$artifact/zip" | python3 -B \
    research/zeno-payable-statement/devnet/read-capture.py "$format" "$size" "$sha256" "$output"
}
if [[ "$scope" = release ]]; then
  mkdir "$work/bitcoin"
  proposal_artifact=15635210732
  hydrate proposal "$proposal_artifact" 14923 30ee34f19ebf031558a65b02ea85a9d89cc97ca8d1bd49e625611d8213af9839
  hydrate checkpoint 15636610222 9732055 bc0d5cd36b048c1682f6dec66009434f3006ea0b034e0f0ea89d82f76b4497cc release-checkpoint
  hydrate bitcoin-handoff 15635355658 12806 29f136743c5691d6bb14b37bf98cef597f9b9eff022ca4ed1c2c2d25adac35ff bitcoin-handoff "$work/bitcoin"
  bash research/zeno-payable-statement/devnet/check-release-capture.sh "$work"
  printf 'RELEASE_CAPTURE_RUN=%s\nRELEASE_CAPTURE_SOURCE=%s\nRELEASE_CAPTURE_ARTIFACT=%s\n' \
    "$CAPTURE_RUN" "$CAPTURE_SOURCE" "$proposal_artifact" >> "$GITHUB_ENV"
else
  hydrate proposal 15622162656 14932 ff41356de911d5cc658f94815a484bb3f1f2813743d9ce62fd159ecb4f0bbc7e
  if [[ "$scope" = checkpoint ]]; then
    hydrate checkpoint 15622871682 9531857 8532c7babc40f75bb9978f537ecb688a3877eaa1f4e8b767aec14552ec9e1f46
  fi
fi
printf 'PAYABLE_RESTORE=%s\n' "$work" >> "$GITHUB_ENV"
