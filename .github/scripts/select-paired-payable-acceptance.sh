#!/usr/bin/env bash
set -euo pipefail

test "$GITHUB_REPOSITORY" = edgepillar/zenon-btc-vault
api="repos/$GITHUB_REPOSITORY/actions"
run="$(timeout 20s gh api "$api/runs/$PAIRED_RUN")"
jq -e '
  .id == (env.PAIRED_RUN | tonumber) and .head_sha == env.PAIRED_REVISION and
  .run_attempt == 1 and .event == "push" and .path == ".github/workflows/zeno-payable-recursion.yml" and
  .repository.id == (env.GITHUB_REPOSITORY_ID | tonumber)
' <<< "$run" >/dev/null
status="$(jq -er '.status' <<< "$run")"
case "$status" in
  queued|in_progress|waiting|requested|pending)
    printf 'ready=false\n' >> "$GITHUB_OUTPUT"
    printf 'PAIRED_ACCEPTANCE_PENDING run=%s revision=%s status=%s\n' "$PAIRED_RUN" "$PAIRED_REVISION" "$status"
    exit 0
    ;;
  completed)
    jq -e '.conclusion == "success"' <<< "$run" >/dev/null
    ;;
  *)
    echo 'Unexpected paired Phase 2 run status' >&2
    exit 1
    ;;
esac

jobs="$(timeout 20s gh api "$api/runs/$PAIRED_RUN/attempts/1/jobs?per_page=100")"
select_job() {
  jq -er --arg name "$1" --arg first "$2" --arg last "$3" '
    [.jobs[] | select(.name == $name)] |
    if length != 1 then error("ambiguous paired Phase 2 job") else .[0] end |
    select(.run_id == (env.PAIRED_RUN | tonumber) and .head_sha == env.PAIRED_REVISION and
      .run_attempt == 1 and .status == "completed" and .conclusion == "success" and
      any(.steps[]; .name == $first and .conclusion == "success") and
      any(.steps[]; .name == $last and .conclusion == "success")) | .id
  ' <<< "$jobs"
}
case "${PAIRED_SOURCE_KIND:-generated}" in
  generated)
    groth16_job="$(select_job groth16 'Generate and verify the Groth16 proof' 'Record the Groth16 proof and its outer proof input')"
    ;;
  verified-log-recovery)
    jq -e '.head_branch == "payable-devnet-groth16-recovery"' <<< "$run" >/dev/null
    groth16_job="$(select_job recover-groth16 'Independently verify the recovered Groth16 fixture' 'Bind the recovered proof to its original outer input')"
    ;;
  *)
    echo 'Unexpected paired Proof A source kind' >&2
    exit 1
    ;;
esac
submit_job="$(select_job submit 'Replay the signed checkpoint and cut state without the nodes' 'Bind the acceptance evidence to the verified proof')"
archives="$(timeout 20s gh api "$api/runs/$PAIRED_RUN/artifacts?per_page=100")"
select_artifact() {
  jq -er --arg name "$1" --argjson limit "$2" --arg pin "$3" '
    [.artifacts[] | select(.name == $name)] |
    if length != 1 then error("ambiguous paired Phase 2 artifact") else .[0] end |
    select(.expired == false and .size_in_bytes > 0 and .size_in_bytes <= $limit and
      (.digest | test("^sha256:[0-9a-f]{64}$")) and
      ($pin == "" or .digest == ("sha256:" + $pin)) and
      .workflow_run.id == (env.PAIRED_RUN | tonumber) and .workflow_run.head_sha == env.PAIRED_REVISION and
      .workflow_run.repository_id == (env.GITHUB_REPOSITORY_ID | tonumber)) |
    [.id, .size_in_bytes, (.digest | ltrimstr("sha256:"))] | @tsv
  ' <<< "$archives"
}
groth16="$(select_artifact payable-devnet-groth16-proof 16384 "${PAIRED_GROTH16_ARCHIVE_SHA256:-}")"
acceptance="$(select_artifact payable-devnet-acceptance 262144 "${PAIRED_ACCEPTANCE_ARCHIVE_SHA256:-}")"
read -r groth16_id groth16_size groth16_sha <<< "$groth16"
read -r acceptance_id acceptance_size acceptance_sha <<< "$acceptance"
{
  printf 'groth16_job=%s\ngroth16_id=%s\ngroth16_size=%s\ngroth16_sha=%s\n' \
    "$groth16_job" "$groth16_id" "$groth16_size" "$groth16_sha"
  printf 'submit_job=%s\nacceptance_id=%s\nacceptance_size=%s\nacceptance_sha=%s\n' \
    "$submit_job" "$acceptance_id" "$acceptance_size" "$acceptance_sha"
  printf 'ready=true\n'
} >> "$GITHUB_OUTPUT"
printf 'PAIRED_ACCEPTANCE_SELECTED run=%s revision=%s groth16_artifact=%s acceptance_artifact=%s\n' \
  "$PAIRED_RUN" "$PAIRED_REVISION" "$groth16_id" "$acceptance_id"
