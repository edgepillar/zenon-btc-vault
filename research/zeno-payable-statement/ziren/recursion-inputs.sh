#!/usr/bin/env bash
set -euo pipefail
umask 077

test "${GITHUB_ACTIONS:-}" = true
test "$(uname -m)" = x86_64

select_artifact() {
  local run="$1" job="$2" source="$3" workflow="$4" job_name="$5" step="$6" artifact="$7" cap="$8"
  local api="repos/$GITHUB_REPOSITORY/actions"
  timeout 20s gh api "$api/runs/$run" | jq -e --argjson run "$run" --arg source "$source" --arg workflow "$workflow" '
    .id == $run and .run_attempt == 1 and .head_sha == $source and .path == $workflow and
    .event == "push" and .status == "completed" and .conclusion == "success"
  ' >/dev/null || return
  timeout 20s gh api "$api/jobs/$job" | jq -e --argjson run "$run" --argjson job "$job" --arg source "$source" \
    --arg name "$job_name" --arg step "$step" '
    .id == $job and .run_id == $run and .run_attempt == 1 and .head_sha == $source and .name == $name and
    .status == "completed" and .conclusion == "success" and
    any(.steps[]; .name == $step and .conclusion == "success")
  ' >/dev/null || return
  timeout 20s gh api "$api/runs/$run/artifacts?name=$artifact" | jq -er \
    --argjson run "$run" --arg source "$source" --arg name "$artifact" --argjson cap "$cap" '
    select(.total_count == 1) | .artifacts[0] |
    select(.name == $name and .expired == false and .size_in_bytes > 0 and .size_in_bytes <= $cap and
      (.digest | test("^sha256:[0-9a-f]{64}$")) and .workflow_run.id == $run and .workflow_run.head_sha == $source and
      .workflow_run.repository_id == (env.GITHUB_REPOSITORY_ID | tonumber)) |
    [.id, .size_in_bytes, .digest] | @tsv
  '
}

case "$1" in
  select)
    core="$(select_artifact "$CORE_RUN" "$CORE_JOB" "$CORE_SOURCE" .github/workflows/zeno-payable-guest.yml \
      core 'Generate and verify the payable Core proof' payable-devnet-core-proof 2148532224)"
    tools="$(select_artifact "$TOOLS_RUN" "$TOOLS_JOB" "$TOOLS_SOURCE" .github/workflows/zeno-payable-recursion.yml \
      tools 'Bind the binaries to the guest and this build' payable-devnet-recursion-tools 537919488)"
    IFS=$'\t' read -r core_id core_bytes core_digest <<<"$core"
    IFS=$'\t' read -r tools_id tools_bytes tools_digest <<<"$tools"
    test "$tools_id" = "$TOOLS_ARTIFACT"
    test "$tools_digest" = "sha256:$TOOLS_ARCHIVE_SHA256"
    work="$(mktemp -d "$RUNNER_TEMP/payable-recursion.XXXXXX")"
    test "$(df -PB1 "$work" | awk 'NR == 2 { print $4 }')" -ge "$((12 * 1024**3 + 2 * (core_bytes + tools_bytes)))"
    printf 'PAYABLE_RECURSION=%s\n' "$work" >> "$GITHUB_ENV"
    printf 'core_id=%s\ntools_id=%s\n' "$core_id" "$tools_id" >> "$GITHUB_OUTPUT"
    printf 'PAYABLE_RECURSION_ARCHIVES core %s %s tools %s %s\n' "$core_id" "$core_digest" "$tools_id" "$tools_digest"
    ;;
  check)
    cd "$2"
    for file in proof.json tools.json proof.bin validity-compressor validity-wrapper; do
      [[ -f "$file" && ! -L "$file" ]]
    done
    for manifest in proof.json tools.json; do
      test "$(stat -c%s "$manifest")" -le 4096
    done
    jq -e --argjson bytes "$(stat -c%s proof.bin)" '
      .repository == env.GITHUB_REPOSITORY and .source == env.CORE_SOURCE and .run == (env.CORE_RUN | tonumber) and
      .attempt == 1 and .captureRun == (env.CAPTURE_RUN | tonumber) and
      .captureArtifact == (env.CAPTURE_ARTIFACT | tonumber) and .captureSource == env.CAPTURE_SOURCE and
      .witnessSha256 == env.WITNESS_SHA256 and .journal == env.JOURNAL and .guestKey == env.GUEST_KEY and
      .guestElfSha256 == env.GUEST_ELF and .bytes == $bytes and $bytes > 0 and $bytes <= 2147483648 and
      (.sha256 | test("^[0-9a-f]{64}$")) and (.coreToolSha256 | test("^[0-9a-f]{64}$"))
    ' proof.json >/dev/null
    jq -e '
      .schema == 1 and .repository == env.GITHUB_REPOSITORY and .source == env.TOOLS_SOURCE and
      .run == (env.TOOLS_RUN | tonumber) and .attempt == 1 and .platform == "linux-x86_64" and
      .guestKey == env.GUEST_KEY and .guestElfSha256 == env.GUEST_ELF and
      (.tools | keys == ["validity-compressor", "validity-wrapper"]) and
      .tools["validity-compressor"].sha256 == env.PINNED_COMPRESSOR_SHA256 and
      .tools["validity-wrapper"].sha256 == env.PINNED_WRAPPER_SHA256
    ' tools.json >/dev/null
    input_sha="$(jq -er '.sha256' proof.json)"
    printf '%s  %s\n' "$input_sha" proof.bin | sha256sum --check --strict
    for tool in validity-compressor validity-wrapper; do
      digest="$(jq -er --arg tool "$tool" --argjson bytes "$(stat -c%s "$tool")" '
        .tools[$tool] | select(.bytes == $bytes and $bytes > 0 and $bytes <= 268435456) |
        .sha256 | select(test("^[0-9a-f]{64}$"))
      ' tools.json)"
      printf '%s  %s\n' "$digest" "$tool" | sha256sum --check --strict
    done
    printf 'input_sha256=%s\n' "$input_sha" >> "$GITHUB_OUTPUT"
    printf 'compressor_sha256=%s\n' "$(jq -er '.tools["validity-compressor"].sha256' tools.json)" >> "$GITHUB_OUTPUT"
    ;;
  *) exit 2 ;;
esac
