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
job="$(timeout 20s gh api "$run/jobs?per_page=20" | jq -ce '
  .jobs[] | select(.head_sha == env.CAPTURE_SOURCE and .id == (env.CAPTURE_JOB | tonumber)
    and .run_attempt == 1 and .name == "capture" and .conclusion == "success"
    and any(.steps[]; .name == "Bind the pending proposal to admitted devnet inputs" and .conclusion == "success"))
  | {start: .started_at, end: .completed_at}
')"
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
  artifacts="$(timeout 20s gh api "repos/$GITHUB_REPOSITORY/actions/runs/$CAPTURE_RUN/artifacts?per_page=20")"
  hydrate_release() {
    local kind="$1" format="$2" output="$3" selected id size digest
    selected="$(jq -er --arg name "payable-devnet-$kind" --argjson job "$job" '
      [.artifacts[] | select(.name == $name)] | select(length == 1) | .[0] |
      select(.created_at >= $job.start and .created_at <= $job.end and .expired == false and
        (.digest | test("^sha256:[0-9a-f]{64}$")) and .size_in_bytes > 0 and .id > 0 and
        .workflow_run.head_repository_id == (env.GITHUB_REPOSITORY_ID | tonumber)) |
      [.id, .size_in_bytes, (.digest | ltrimstr("sha256:"))] | @tsv
    ' <<<"$artifacts")"
    IFS=$'\t' read -r id size digest <<<"$selected"
    printf 'PAYABLE_CAPTURE_SELECTION %s %s %s %s\n' "$kind" "$id" "$size" "$digest"
    hydrate "$kind" "$id" "$size" "$digest" "$format" "$output"
    if [[ "$kind" = proposal ]]; then
      printf 'RELEASE_CAPTURE_ARTIFACT=%s\n' "$id" >> "$GITHUB_ENV"
    fi
  }
  hydrate_release proposal proposal "$work/recorded"
  hydrate_release checkpoint release-checkpoint "$work/recorded"
  hydrate_release bitcoin-handoff bitcoin-handoff "$work/bitcoin"
  bash research/zeno-payable-statement/devnet/check-release-capture.sh "$work"
  printf 'RELEASE_CAPTURE_RUN=%s\nRELEASE_CAPTURE_SOURCE=%s\n' "$CAPTURE_RUN" "$CAPTURE_SOURCE" >> "$GITHUB_ENV"
else
  hydrate proposal 15622162656 14932 ff41356de911d5cc658f94815a484bb3f1f2813743d9ce62fd159ecb4f0bbc7e
  if [[ "$scope" = checkpoint ]]; then
    hydrate checkpoint 15622871682 9531857 8532c7babc40f75bb9978f537ecb688a3877eaa1f4e8b767aec14552ec9e1f46
  fi
fi
printf 'PAYABLE_RESTORE=%s\n' "$work" >> "$GITHUB_ENV"
