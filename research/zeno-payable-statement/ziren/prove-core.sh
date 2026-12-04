#!/usr/bin/env bash
set -euo pipefail
umask 077

test "${GITHUB_ACTIONS:-}" = true
test "$(uname -s):$(uname -m)" = Linux:x86_64
work="$1"
source "$GITHUB_WORKSPACE/research/zeno-settlement-proof/prover-resources.sh"
cd "$work"
host=target/release/simple-go-host

[[ "$CORE_INPUTS_SHA256" =~ ^[0-9a-f]{64}$ ]]
test "$(stat -c%s core-inputs.json)" -le 4096
printf '%s  core-inputs.json\n' "$CORE_INPUTS_SHA256" | sha256sum --check --strict
jq -e --arg repo "$GITHUB_REPOSITORY" --arg source "$GITHUB_SHA" \
  --argjson run "$GITHUB_RUN_ID" --argjson attempt "$GITHUB_RUN_ATTEMPT" '
    .schema == 1 and .platform == "linux-x86_64" and
    .repository == $repo and .source == $source and .run == $run and .attempt == $attempt and
    (.guestKey | test("^0x[0-9a-f]{64}$")) and
    ([.journal, .witnessSha256, .coreToolSha256] | all(test("^[0-9a-f]{64}$")))
  ' core-inputs.json >/dev/null
journal="$(jq -r .journal core-inputs.json)"
guest_key="$(jq -r .guestKey core-inputs.json)"
tool_digest="$(jq -r .coreToolSha256 core-inputs.json)"
witness_digest="$(jq -r .witnessSha256 core-inputs.json)"
printf '%s  %s\n' "$tool_digest" "$host" "$witness_digest" witness.json | sha256sum --check --strict
chmod 0500 "$host"
timeout 90s "$host" guest-key | grep -Fx "BATCH_GUEST_KEY $guest_key"

enable_prover_swap "$work" 32
test "$(awk '/^(MemTotal|SwapTotal):/ {sum += $2} END {print sum}' /proc/meminfo)" -ge "$((32 * 1024 * 1024))"
# Reserve the storage floor plus space for the proof and its upload.
test "$(df -PB1 "$work" | awk 'NR == 2 { print $4 }')" -ge "$((14 * 1024 * 1024 * 1024))"
test "$ZENO_CORE_MAX_BYTES" -eq 2147483648
ulimit -f 2097152
printf 'PAYABLE_CORE_ATTEMPT %s %s %s\n' "$GITHUB_RUN_ID" "$GITHUB_RUN_ATTEMPT" "$journal"
/usr/bin/time -f 'PAYABLE_CORE_SECONDS %e MAX_RSS_KIB %M EXIT %x' \
  timeout --kill-after=20s 320m nice -n 8 "$host" prove witness.json "$journal" proof.bin
timeout --kill-after=10s 10m "$host" verify "$journal" proof.bin

size="$(stat -c%s proof.bin)"
test "$size" -gt 0 && test "$size" -le "$ZENO_CORE_MAX_BYTES"
digest="$(sha256sum < proof.bin | cut -d ' ' -f 1)"
jq --argjson bytes "$size" --arg sha256 "$digest" \
  '. + {$bytes, $sha256}' core-inputs.json > proof.json
printf 'PAYABLE_CORE_SHA256 %s %s\n' "$size" "$digest"
