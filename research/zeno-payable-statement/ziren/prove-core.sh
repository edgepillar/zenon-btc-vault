#!/usr/bin/env bash
set -euo pipefail
umask 077

test "${GITHUB_ACTIONS:-}" = true
test "$(uname -s)" = Linux
work="$1"
source "$GITHUB_WORKSPACE/research/zeno-settlement-proof/prover-resources.sh"
cd "$work"
host=target/release/simple-go-host
[[ "$CORE_TOOL_SHA256" =~ ^[0-9a-f]{64}$ && "$WITNESS_SHA256" =~ ^[0-9a-f]{64}$ ]]
if [[ -n "${RELEASE_CAPTURE_SHA256:-}${CORE_TOOL_ARCHIVE_SHA256:-}" ]]; then
  [[ "$RELEASE_CAPTURE_SHA256" =~ ^[0-9a-f]{64}$ && "$CORE_TOOL_ARCHIVE_SHA256" =~ ^[0-9a-f]{64}$ ]]
fi
printf '%s  %s\n' "$CORE_TOOL_SHA256" "$host" "$WITNESS_SHA256" witness.json | sha256sum --check --strict
chmod 0500 "$host"
timeout 90s "$host" guest-key | grep -Fx "BATCH_GUEST_KEY $GUEST_KEY"

enable_prover_swap "$work" 32
test "$(awk '/^(MemTotal|SwapTotal):/ {sum += $2} END {print sum}' /proc/meminfo)" -ge "$((32 * 1024 * 1024))"
# Reserve the floor, the 2 GiB proof and space for artifact transport.
test "$(df -PB1 "$work" | awk 'NR == 2 { print $4 }')" -ge "$((14 * 1024 * 1024 * 1024))"
test "$ZENO_CORE_MAX_BYTES" -eq 2147483648
ulimit -f 2097152
printf 'PAYABLE_CORE_ATTEMPT %s %s %s\n' "$GITHUB_RUN_ID" "$GITHUB_RUN_ATTEMPT" "$JOURNAL"
/usr/bin/time -f 'PAYABLE_CORE_SECONDS %e MAX_RSS_KIB %M EXIT %x' \
  timeout --kill-after=20s 320m nice -n 8 "$host" prove witness.json "$JOURNAL" proof.bin
timeout --kill-after=10s 10m "$host" verify "$JOURNAL" proof.bin

size="$(stat -c%s proof.bin)"
test "$size" -gt 0 && test "$size" -le "$ZENO_CORE_MAX_BYTES"
digest="$(sha256sum < proof.bin | cut -d ' ' -f 1)"
jq -n --arg repo "$GITHUB_REPOSITORY" --arg source "$GITHUB_SHA" \
  --argjson run "$GITHUB_RUN_ID" --argjson attempt "$GITHUB_RUN_ATTEMPT" \
  --argjson capture "$CAPTURE_RUN" --argjson artifact "$CAPTURE_ARTIFACT" --arg captureSource "$CAPTURE_SOURCE" \
  --arg witness "$WITNESS_SHA256" --arg journal "$JOURNAL" --arg elf "$GUEST_ELF" \
  --arg guestKey "$GUEST_KEY" --arg tool "$CORE_TOOL_SHA256" --argjson bytes "$size" --arg sha256 "$digest" \
  --arg release "${RELEASE_CAPTURE_SHA256:-}" --arg toolArchive "${CORE_TOOL_ARCHIVE_SHA256:-}" \
  '{repository:$repo,source:$source,run:$run,attempt:$attempt,captureRun:$capture,captureArtifact:$artifact,
    captureSource:$captureSource,witnessSha256:$witness,journal:$journal,guestElfSha256:$elf,
    guestKey:$guestKey,coreToolSha256:$tool,bytes:$bytes,sha256:$sha256} +
    if $release == "" then {} else {releaseCaptureSha256:$release,coreToolArchiveSha256:$toolArchive} end' > proof.json
printf 'PAYABLE_CORE_SHA256 %s %s\n' "$size" "$digest"
