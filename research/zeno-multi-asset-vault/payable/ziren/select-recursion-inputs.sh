#!/usr/bin/env bash
set -euo pipefail
umask 077

stage="$1"
source_dir="$(dirname "${BASH_SOURCE[0]}")"
pins="$source_dir/qualified-recursion.json"
repo=edgepillar/zenon-btc-vault
test "${GITHUB_ACTIONS:-}" = true
test "${GITHUB_REPOSITORY:-}" = "$repo"
test -n "${GH_TOKEN:-}"
api="repos/$repo/actions"

verify_producer() {
  local producer="$1" job_name="$2" evidence_step="$3" run attempt
  read -r run attempt < <(jq -er --arg producer "$producer" '.[$producer] | [.run,.attempt] | @tsv' "$pins")
  timeout 30s gh api "$api/runs/$run" |
    jq -e --slurpfile pins "$pins" --arg producer "$producer" '
      $pins[0][$producer] as $p |
      .id == $p.run and .run_attempt == $p.attempt and .head_sha == $p.source and
      .path == ".github/workflows/zeno-release-e2e.yml" and .event == "workflow_dispatch" and
      .status == "completed" and .conclusion == "success"
    ' >/dev/null
  timeout 30s gh api "$api/runs/$run/attempts/$attempt/jobs" |
    jq -e --slurpfile pins "$pins" --arg producer "$producer" --arg name "$job_name" --arg evidence "$evidence_step" '
      $pins[0][$producer] as $p |
      any(.jobs[]; .id == $p.job and .head_sha == $p.source and .name == $name and .conclusion == "success"
          and any(.steps[]; .name == $evidence and .conclusion == "success")
          and any(.steps[]; (.name | startswith("Run actions/upload-artifact@")) and .conclusion == "success"))
    ' >/dev/null
}

case "$stage" in
  compress)
    verify_producer core payable-guest 'Generate and verify the current payable Core proof'
    input_run="$(jq -er .core.run "$pins")"
    input="$(timeout 30s gh api "$api/runs/$input_run/artifacts?per_page=100" |
      jq -ce --slurpfile pins "$pins" '
        $pins[0].core as $p |
        [.artifacts[] | select(.name == "current-payable-core" and .workflow_run.id == $p.run
            and .workflow_run.head_sha == $p.source and .expired == false and
            .size_in_bytes > 0 and .size_in_bytes <= (2147483648 + 16384)
            and (.digest | test("^sha256:[0-9a-f]{64}$")))] |
        select(length == 1) | .[0]
      ')"
    tool=compressor
    floor=16
    ;;
  outer|groth16)
    [[ "$INPUT_ARTIFACT" =~ ^[1-9][0-9]*$ ]]
    [[ "$INPUT_SHA256" =~ ^[0-9a-f]{64}$ ]]
    tool=wrapper
    floor=16
    if [[ "$stage" == outer ]]; then
      predecessor=compressed
      limit="$((16 * 1024**2 + 16 * 1024))"
    else
      predecessor=outer
      limit="$((256 * 1024**2 + 16 * 1024))"
      floor=42
    fi
    input_run="$GITHUB_RUN_ID"
    input="$(timeout 30s gh api "$api/artifacts/$INPUT_ARTIFACT" |
      jq -ce --arg predecessor "$predecessor" --argjson limit "$limit" '
        select((.name | test("^current-payable-" + $predecessor + "-[1-9][0-9]*$")) and
          .id == (env.INPUT_ARTIFACT | tonumber) and .workflow_run.id == (env.GITHUB_RUN_ID | tonumber) and
          .workflow_run.head_sha == env.GITHUB_SHA and .expired == false and
          .size_in_bytes > 0 and .size_in_bytes <= $limit and (.digest | test("^sha256:[0-9a-f]{64}$")))
      ')"
    ;;
  *) exit 2 ;;
esac

verify_producer tools tools 'Build the selected proving tools from pinned sources with empty caches'
tool_id="$(jq -er --arg tool "$tool" '.tools[$tool].artifact' "$pins")"
tool_run="$(jq -er .tools.run "$pins")"
timeout 30s gh api "$api/artifacts/$tool_id" |
  jq -e --slurpfile pins "$pins" --arg tool "$tool" '
    $pins[0].tools as $run | $run[$tool] as $p |
    .id == $p.artifact and .name == ("current-payable-" + $tool) and
    .workflow_run.id == $run.run and .workflow_run.head_sha == $run.source and
    .expired == false and .size_in_bytes == $p.bytes and .digest == ("sha256:" + $p.archiveSha256)
  ' >/dev/null

base="$RUNNER_TEMP"
free="$(df -PB1 "$base" | awk 'NR == 2 {print $4}')"
if [[ "$stage" == groth16 && -d /mnt && -w /mnt ]]; then
  mounted="$(df -PB1 /mnt | awk 'NR == 2 {print $4}')"
  if (( mounted > free )); then
    base=/mnt
    free="$mounted"
  fi
fi
test "$free" -ge "$((floor * 1024**3))"
work="$(mktemp -d "$base/payable-$stage.XXXXXX")"
input_id="$(jq -er .id <<< "$input")"
jq -n --slurpfile pins "$pins" --arg stage "$stage" --arg tool "$tool" --argjson input "$input" '
  {stage:$stage, input:($input | {id,name,bytes:.size_in_bytes,archiveDigest:.digest,
                           run:.workflow_run.id,source:.workflow_run.head_sha}),
   tool:($pins[0].tools[$tool] + ($pins[0].tools | {run,attempt,job,source}))}
' > "$work/selected.json"
printf 'VALIDITY_WORK=%s\n' "$work" >> "$GITHUB_ENV"
printf 'input_id=%s\ninput_run=%s\ntool_id=%s\ntool_run=%s\n' \
  "$input_id" "$input_run" "$tool_id" "$tool_run" >> "$GITHUB_OUTPUT"
printf 'PAYABLE_RECURSION_INPUT %s %s %s\n' "$stage" "$input_run" "$input_id"
