#!/usr/bin/env bash
set -euo pipefail
umask 077

test "${GITHUB_ACTIONS:-}" = true
test "$(uname -s):$(uname -m)" = Linux:x86_64

export TOOLS_RUN=46922071821 TOOLS_JOB=143606191633 TOOLS_ARTIFACT=15631151152
export TOOLS_SOURCE=eb84b340b5dffccfbbfe1785f41157a563bd2130
export TOOLS_ARCHIVE_BYTES=177115858
export TOOLS_ARCHIVE_SHA256=9e07d7dca17705b98ef07481f989f4f8192ba6d5b78002a231bec1b25c2b1e31
export GUEST_ELF=bede918cd3d285cd5cca9b6806f2767797a66df0a924e5a822b5eb47bc0616dd
export GUEST_KEY=0x00c06ba6d395193064d37dc4532633650cea85727adc972bf767575b88ee87da
export COMPRESSOR_SHA256=c42c0d298d1b54d00b81ae51a3b9e239575f417c1fe3c35e25d5c8aa95846475
export WRAPPER_SHA256=b9a3bcd8bc976455864feffaba4c9dfbb458192fe8df14f91d90120264f94f1c

case "$1" in
  select)
    api="repos/$GITHUB_REPOSITORY/actions"
    timeout 20s gh api "$api/runs/$TOOLS_RUN/attempts/1" | jq -e '
      .id == (env.TOOLS_RUN | tonumber) and .run_attempt == 1 and .head_sha == env.TOOLS_SOURCE and
      .path == ".github/workflows/zeno-payable-recursion.yml" and .event == "push" and
      .status == "completed" and .conclusion == "success"
    ' >/dev/null
    timeout 20s gh api "$api/jobs/$TOOLS_JOB" | jq -e '
      .id == (env.TOOLS_JOB | tonumber) and .run_id == (env.TOOLS_RUN | tonumber) and
      .head_sha == env.TOOLS_SOURCE and .run_attempt == 1 and .name == "tools" and .conclusion == "success" and
      any(.steps[]; .name == "Bind the binaries to the guest and this build" and .conclusion == "success")
    ' >/dev/null
    timeout 20s gh api "$api/artifacts/$TOOLS_ARTIFACT" | jq -e '
      .id == (env.TOOLS_ARTIFACT | tonumber) and .name == "payable-devnet-recursion-tools" and
      .expired == false and .size_in_bytes == (env.TOOLS_ARCHIVE_BYTES | tonumber) and
      .digest == ("sha256:" + env.TOOLS_ARCHIVE_SHA256) and
      .workflow_run.id == (env.TOOLS_RUN | tonumber) and .workflow_run.head_sha == env.TOOLS_SOURCE and
      .workflow_run.repository_id == (env.GITHUB_REPOSITORY_ID | tonumber)
    ' >/dev/null
    free_bytes="$(df -PB1 "$RUNNER_TEMP" | awk 'NR == 2 { print $4 }')"
    test "$free_bytes" -ge "$((10 * 1024**3 + 2 * TOOLS_ARCHIVE_BYTES))"
    work="$(mktemp -d "$RUNNER_TEMP/payable-recursion-tools.XXXXXX")"
    printf 'run=%s\nartifact=%s\ndirectory=%s\n' "$TOOLS_RUN" "$TOOLS_ARTIFACT" "$work" >> "$GITHUB_OUTPUT"
    ;;
  check)
    cd "$2"
    for file in tools.json validity-compressor validity-wrapper; do
      [[ -f "$file" && ! -L "$file" ]]
    done
    test "$(stat -c%s tools.json)" -le 4096
    compressor_size="$(stat -c%s validity-compressor)"
    wrapper_size="$(stat -c%s validity-wrapper)"
    jq -e --argjson compressor "$compressor_size" --argjson wrapper "$wrapper_size" '
      .schema == 1 and .source == env.TOOLS_SOURCE and .run == (env.TOOLS_RUN | tonumber) and
      .repository == env.GITHUB_REPOSITORY and .attempt == 1 and .platform == "linux-x86_64" and
      .guestElfSha256 == env.GUEST_ELF and .guestKey == env.GUEST_KEY and
      .tools == {"validity-compressor": {bytes:$compressor, sha256:env.COMPRESSOR_SHA256},
                 "validity-wrapper": {bytes:$wrapper, sha256:env.WRAPPER_SHA256}} and
      ([$compressor, $wrapper] | all(. > 0 and . <= 268435456))
    ' tools.json >/dev/null
    printf '%s  %s\n' "$COMPRESSOR_SHA256" validity-compressor "$WRAPPER_SHA256" validity-wrapper |
      sha256sum --check --strict
    chmod 0500 validity-wrapper
    timeout 90s ./validity-wrapper guest-key | grep -Fx "SETTLEMENT_GUEST_KEY $GUEST_KEY"
    printf 'PAYABLE_RECURSION_TOOLS_VERIFIED %s %s %s\n' "$TOOLS_SOURCE" "$TOOLS_RUN" "$TOOLS_ARTIFACT"
    ;;
  *) exit 2 ;;
esac
