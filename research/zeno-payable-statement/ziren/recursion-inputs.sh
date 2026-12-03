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

proof_file() {
  case "$1" in
    compressed) printf '%s\n' compressed.bin ;;
    outer) printf '%s\n' outer.bin ;;
    groth16) printf '%s\n' fixture.json ;;
    *) return 2 ;;
  esac
}

proof_bytes() {
  local name="$1" file="$2" cap size
  case "$name" in
    compressed) cap=16777216 ;;
    outer) cap=268435456 ;;
    groth16) cap=8192 ;;
    *) return 2 ;;
  esac
  [[ -f "$file" && ! -L "$file" ]] || return
  size="$(stat -c%s "$file")" || return
  test "$size" -gt 0 && test "$size" -le "$cap" || return
  printf '%s\n' "$size"
}

check_groth16_fixture() {
  jq -e '
    .schema == "zeno-settlement-r4-groth16-v1" and .version == "v2.0.0" and
    .verificationKeySha256 == env.CIRCUIT_VK_SHA256 and
    .journal == env.JOURNAL and .guestKey == env.GUEST_KEY and (.proof | test("^[0-9a-f]{512}$"))
  ' "$1" >/dev/null
}

case "$1" in
  select)
    core="$(select_artifact "$CORE_RUN" "$CORE_JOB" "$CORE_SOURCE" .github/workflows/zeno-payable-guest.yml \
      release-core 'Execute the new witness and prove its exact journal' payable-devnet-release-core-proof 2148532224)"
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
    witness_sha="$(sha256sum <"$PAYABLE_RESTORE/recorded/proposal.json")"
    release_sha="$(sha256sum <"$PAYABLE_RESTORE/bitcoin/release-capture.sha256")"
    witness_sha="${witness_sha%% *}"
    release_sha="${release_sha%% *}"
    cd "$2"
    for file in proof.json tools.json proof.bin validity-compressor validity-wrapper; do
      [[ -f "$file" && ! -L "$file" ]]
    done
    for manifest in proof.json tools.json; do
      test "$(stat -c%s "$manifest")" -le 4096
    done
    jq -e --arg witness "$witness_sha" --arg release "$release_sha" --argjson bytes "$(stat -c%s proof.bin)" '
      .repository == env.GITHUB_REPOSITORY and .source == env.CORE_SOURCE and .run == (env.CORE_RUN | tonumber) and
      .attempt == 1 and .captureRun == (env.CAPTURE_RUN | tonumber) and
      .captureArtifact == (env.CAPTURE_ARTIFACT | tonumber) and .captureSource == env.CAPTURE_SOURCE and
      .witnessSha256 == $witness and .releaseCaptureSha256 == $release and
      .coreToolArchiveSha256 == env.CORE_TOOL_ARCHIVE_SHA256 and .journal == env.JOURNAL and .guestKey == env.GUEST_KEY and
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
    printf 'capture_sha256=%s\n' "$release_sha" >> "$GITHUB_OUTPUT"
    ;;
  allocate)
    [[ "$INPUT_ARTIFACT" =~ ^[1-9][0-9]*$ && "$INPUT_ATTEMPT" =~ ^[1-9][0-9]*$ && "$INPUT_SHA256" =~ ^[0-9a-f]{64}$ ]] || exit 1
    case "$2" in
      outer) target_gib=32; circuit_bytes=0 ;;
      groth16)
        target_gib=42
        # Total size of the four retained members of the pinned v2.0.0 circuit archive.
        circuit_bytes=15535514416
        ;;
      *) exit 2 ;;
    esac
    memory_kib="$(awk '/^(MemTotal|SwapTotal):/ {sum += $2} END {print sum}' /proc/meminfo)"
    swap_gib="$((target_gib - memory_kib / 1024 / 1024))"
    if [[ "$swap_gib" -lt 0 ]]; then
      swap_gib=0
    fi
    # Account for the prover's 12 GiB spill floor and 1 GiB for proof and tool transport.
    minimum="$((circuit_bytes + (13 + swap_gib) * 1024**3))"
    base="$RUNNER_TEMP"
    free_bytes="$(df -PB1 "$base" | awk 'NR == 2 { print $4 }')"
    if [[ "$2" = groth16 && -d /mnt && -w /mnt ]]; then
      mounted="$(df -PB1 /mnt | awk 'NR == 2 { print $4 }')"
      if [[ "$mounted" -gt "$free_bytes" ]]; then
        base=/mnt
        free_bytes="$mounted"
      fi
    fi
    printf 'PAYABLE_STAGE_DISK phase=%s free=%s required=%s swapGiB=%s\n' "$2" "$free_bytes" "$minimum" "$swap_gib"
    test "$free_bytes" -ge "$minimum"
    work="$(mktemp -d "$base/payable-$2.XXXXXX")"
    printf 'PAYABLE_RECURSION=%s\n' "$work" >> "$GITHUB_ENV"
    ;;
  verify-handoff)
    stage="$2"
    cd "$3"
    [[ "$RELEASE_CAPTURE_SHA256" =~ ^[0-9a-f]{64}$ ]]
    file="$(proof_file "$stage")"
    bytes="$(proof_bytes "$stage" "$file")"
    manifest="$stage.json"
    [[ -f "$manifest" && ! -L "$manifest" ]]
    test "$(stat -c%s "$manifest")" -le 4096
    jq -e --arg stage "$stage" --argjson bytes "$bytes" '
      .schema == 1 and .repository == env.GITHUB_REPOSITORY and .source == env.GITHUB_SHA and
      .run == (env.GITHUB_RUN_ID | tonumber) and .attempt == (env.INPUT_ATTEMPT | tonumber) and
      .toolsRun == (env.TOOLS_RUN | tonumber) and .toolsArtifact == (env.TOOLS_ARTIFACT | tonumber) and
      .inputRun == ((if $stage == "compressed" then env.CORE_RUN
                     elif $stage == "groth16" then (env.OUTER_RUN // env.GITHUB_RUN_ID)
                     else env.GITHUB_RUN_ID end) | tonumber) and
      .guestElfSha256 == env.GUEST_ELF and .guestKey == env.GUEST_KEY and .journal == env.JOURNAL and
      .releaseCaptureSha256 == env.RELEASE_CAPTURE_SHA256 and
      .bytes == $bytes and .sha256 == env.INPUT_SHA256 and
      .toolSha256 == (if $stage == "compressed" then env.PINNED_COMPRESSOR_SHA256 else env.PINNED_WRAPPER_SHA256 end)
    ' "$manifest" >/dev/null
    [[ "$INPUT_SHA256" =~ ^[0-9a-f]{64}$ ]]
    printf '%s  %s\n' "$INPUT_SHA256" "$file" | sha256sum --check --strict
    if [[ "$stage" = groth16 ]]; then
      jq -e '
        .inputArtifact == (env.OUTER_ARTIFACT | tonumber) and .inputAttempt == (env.OUTER_ATTEMPT | tonumber) and
        .inputSha256 == env.OUTER_SHA256 and (.inputSha256 | test("^[0-9a-f]{64}$"))
      ' "$manifest" >/dev/null
      cmp fixture.sha256 <(printf '%s  %s\n' "$INPUT_SHA256" "$file")
      check_groth16_fixture "$file"
    fi
    ;;
  record-handoff)
    stage="$2"
    cd "$3"
    file="$(proof_file "$stage")"
    bytes="$(proof_bytes "$stage" "$file")"
    [[ "$OUTPUT_SHA256" =~ ^[0-9a-f]{64}$ && "$INPUT_SHA256" =~ ^[0-9a-f]{64}$ && "$RELEASE_CAPTURE_SHA256" =~ ^[0-9a-f]{64}$ ]]
    tool_sha="$PINNED_WRAPPER_SHA256"
    if [[ "$stage" = compressed ]]; then
      tool_sha="$PINNED_COMPRESSOR_SHA256"
    fi
    if [[ "$stage" = groth16 ]]; then
      check_groth16_fixture "$file"
      printf '%s  %s\n' "$OUTPUT_SHA256" "$file" > fixture.sha256
    fi
    printf '%s  %s\n' "$OUTPUT_SHA256" "$file" | sha256sum --check --strict
    jq -n --arg repository "$GITHUB_REPOSITORY" --arg source "$GITHUB_SHA" \
      --argjson run "$GITHUB_RUN_ID" --argjson attempt "$GITHUB_RUN_ATTEMPT" \
      --argjson inputRun "${INPUT_RUN:-$GITHUB_RUN_ID}" --argjson inputArtifact "$INPUT_ARTIFACT" \
      --argjson inputAttempt "$INPUT_ATTEMPT" --arg inputSha256 "$INPUT_SHA256" \
      --argjson toolsRun "$TOOLS_RUN" --argjson toolsArtifact "$TOOLS_ARTIFACT" --arg toolSha256 "$tool_sha" \
      --arg elf "$GUEST_ELF" --arg key "$GUEST_KEY" --arg journal "$JOURNAL" \
      --arg release "$RELEASE_CAPTURE_SHA256" \
      --argjson bytes "$bytes" --arg sha256 "$OUTPUT_SHA256" \
      '{schema:1,repository:$repository,source:$source,run:$run,attempt:$attempt,
        inputRun:$inputRun,inputArtifact:$inputArtifact,inputAttempt:$inputAttempt,inputSha256:$inputSha256,
        toolsRun:$toolsRun,toolsArtifact:$toolsArtifact,toolSha256:$toolSha256,
        guestElfSha256:$elf,guestKey:$key,journal:$journal,releaseCaptureSha256:$release,bytes:$bytes,sha256:$sha256}' > "$stage.json"
    printf 'attempt=%s\n' "$GITHUB_RUN_ATTEMPT" >> "$GITHUB_OUTPUT"
    printf 'capture_sha256=%s\n' "$RELEASE_CAPTURE_SHA256" >> "$GITHUB_OUTPUT"
    ;;
  *) exit 2 ;;
esac
