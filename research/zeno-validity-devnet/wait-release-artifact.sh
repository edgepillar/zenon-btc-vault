#!/usr/bin/env bash
set -euo pipefail

mode="$1"
producer_job=
producer_step=
case "$mode" in
  proposal)
    name=zeno-validity-release-proposal
    limit=102400
    wait_seconds=4500
    if [[ "${PRAXIS_RELEASE:-false}" == true ]]; then
      wait_seconds=6720
    fi
    ;;
  groth16)
    name=zeno-validity-release-groth16
    limit=12288
    wait_seconds=17400
    if [[ "${PRAXIS_RELEASE:-false}" == true ]]; then
      wait_seconds=57480
    fi
    ;;
  regtest-recipient)
    name=zeno-validity-release-regtest-recipient
    limit=8192
    wait_seconds=2700
    producer_job="Restore the sealed Bitcoin regtest handoff"
    producer_step="Publish the ephemeral regtest recipient"
    if [[ "${PRAXIS_SP1_HOSTED:-false}" == true ]]; then
      producer_job="Hosted SP1 devnet and regtest"
      wait_seconds=18000
    fi
    ;;
  regtest-handoff)
    name=zeno-validity-release-regtest-handoff
    limit=$((3 * 1024 * 1024))
    wait_seconds=4500
    producer_job="Isolated devnet and regtest"
    producer_step="Publish the sealed regtest handoff"
    ;;
  cold-devnet)
    name=zeno-validity-release-cold-devnet
    limit=$((530 * 1024 * 1024))
    wait_seconds=2700
    producer_job="Isolated devnet and regtest"
    producer_step="Retain the cold devnet checkpoint"
    ;;
  *) exit 2 ;;
esac

test "${GITHUB_RUN_ATTEMPT:-}" = 1
endpoint="repos/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID"
deadline=$((SECONDS + wait_seconds))
while ((SECONDS < deadline)); do
  if jobs="$(timeout 15s gh api "$endpoint/attempts/1/jobs?per_page=20")"; then
    failed="$(jq -r --arg mode "$mode" --arg job "$producer_job" '
      any(.jobs[]; .name == "groth16" and .status == "completed" and .conclusion != "success") as $primaryFailed |
      .jobs[] | select(.status == "completed" and .conclusion != "success") |
      select(if $job != "" then .name == $job
             elif $mode == "proposal" then .name == "Isolated devnet and regtest"
             else (.name == "tools" or .name == "core" or .name == "compress" or .name == "outer" or
                   ($primaryFailed and .name == "groth16-retry")) end) | .name
    ' <<<"$jobs")"
    if [[ -n "$failed" ]]; then
      printf 'Required job did not succeed: %s\n' "$failed" >&2
      exit 1
    fi
    if producer="$(jq -er --arg mode "$mode" --arg head "$GITHUB_SHA" --arg job "$producer_job" \
      --arg step "$producer_step" --arg archive "$name" '
      def upload_window($archive):
        if length == 1 then .[0] else empty end |
        select(.conclusion == "success" and (.started_at | type) == "string" and
          (.completed_at | type) == "string" and .started_at <= .completed_at) |
        [$archive, .started_at, .completed_at] | @tsv;
      [.jobs[] | select(.head_sha == $head)] as $same |
      if $job != "" then
        [$same[] | select(.name == $job) | .steps[] | select(.name == $step)] |
        upload_window($archive)
      elif $mode == "proposal" then
        $same[] | select(.name == "Isolated devnet and regtest" and
          any(.steps[]; .name == "Verify the persisted devnet before proving" and .conclusion == "success")) | $archive
      else
        [$same[] | select((.name == "groth16" or .name == "groth16-retry") and
          .status == "completed" and .conclusion == "success")] |
        if length == 1 then .[0] else empty end |
        (if .name == "groth16-retry" then $archive + "-retry" else $archive end) as $variant |
        [.steps[] | select(.name == "Generate and verify the Groth16 proof for the same journal" and
          .conclusion == "success") | .completed_at] as $verified |
        select(($verified | length) == 1 and ($verified[0] | type) == "string") |
        [.steps[] | select(.name | startswith("Run actions/upload-artifact@")) |
          select((.started_at | type) == "string" and .started_at >= $verified[0])] |
        upload_window($variant)
      end
    ' <<<"$jobs")" && artifacts="$(timeout 15s gh api "$endpoint/artifacts?per_page=20")"; then
      IFS=$'\t' read -r selected_name created_after created_before <<<"$producer"
      id="$(jq -r --arg name "$selected_name" --arg head "$GITHUB_SHA" --argjson run "$GITHUB_RUN_ID" --argjson limit "$limit" \
        --arg after "$created_after" --arg before "$created_before" '
        [.artifacts[] | select(.name == $name and .workflow_run.id == $run and .workflow_run.head_sha == $head and
          ($after == "" or ((.created_at | type) == "string" and .created_at >= $after and .created_at <= $before)) and
          .workflow_run.repository_id == .workflow_run.head_repository_id and
          .expired == false and .size_in_bytes > 0 and .size_in_bytes <= $limit and
          (.digest | type == "string" and test("^sha256:[0-9a-f]{64}$")))] |
        if length == 1 then .[0].id else empty end
      ' <<<"$artifacts")"
      if [[ "$id" =~ ^[1-9][0-9]*$ ]]; then
        printf 'id=%s\n' "$id" >> "$GITHUB_OUTPUT"
        printf 'Selected %s artifact %s for source %s\n' "$selected_name" "$id" "$GITHUB_SHA"
        exit 0
      fi
    fi
  fi
  sleep 30
done
printf 'Timed out waiting for %s\n' "$name" >&2
exit 1
