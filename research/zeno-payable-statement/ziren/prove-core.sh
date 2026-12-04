#!/usr/bin/env bash
set -euo pipefail
umask 077

test "${GITHUB_ACTIONS:-}" = true
test "$(uname -s):$(uname -m)" = Linux:x86_64
work="$1"
source "$GITHUB_WORKSPACE/research/zeno-settlement-proof/prover-resources.sh"
source "$GITHUB_WORKSPACE/research/zeno-payable-statement/ziren/core-runner.sh"
cd "$work"
host=target/release/simple-go-host

test "$(stat -c%s core-inputs.json)" -le 4096
profile="${PAYABLE_CORE_PROFILE:-payable-core}"
input_source="$GITHUB_SHA"
input_run="$GITHUB_RUN_ID"
input_attempt="$GITHUB_RUN_ATTEMPT"
recovery_origin=null
if [[ "$profile" = payable-paired-core-recovery ]]; then
  export PAYABLE_CAPTURE_VARIANT=paired
  source "$GITHUB_WORKSPACE/research/zeno-payable-statement/devnet/qualified-capture.sh"
  recovery_origin="$(paired_core_recovery_origin)"
  original_sha="$(jq -er '.inputManifestSha256 | select(test("^[0-9a-f]{64}$"))' <<< "$recovery_origin")"
  test "$(jq -S -c . core-inputs.json | sha256sum | cut -d ' ' -f 1)" = "$original_sha"
  profile=payable-paired-core
  input_source="$PAIRED_CORE_SOURCE"
  input_run="$PAIRED_CORE_RUN"
  input_attempt="$PAIRED_CORE_ATTEMPT"
else
  [[ "$CORE_INPUTS_SHA256" =~ ^[0-9a-f]{64}$ ]]
  printf '%s  core-inputs.json\n' "$CORE_INPUTS_SHA256" | sha256sum --check --strict
fi
jq -e --arg repo "$GITHUB_REPOSITORY" --arg source "$input_source" \
  --arg profile "$profile" --argjson run "$input_run" --argjson attempt "$input_attempt" '
    def sha256: type == "string" and test("^[0-9a-f]{64}$");
    def positive_integer: type == "number" and . > 0 and floor == .;
    def archive($limit):
      (.id | positive_integer) and (.bytes | positive_integer and . <= $limit) and (.sha256 | sha256);
    .schema == 1 and .platform == "linux-x86_64" and
    .repository == $repo and .source == $source and .run == $run and .attempt == $attempt and
    (.guestKey | test("^0x[0-9a-f]{64}$")) and
    ([.journal, .witnessSha256, .coreToolSha256] | all(sha256)) and
    (if $profile == "payable-paired-core" then
       . as $input | .pairedCapture |
       .schema == 1 and .repository == $repo and .run == $input.captureRun and
       (.run | positive_integer) and (.job | positive_integer) and
       .source == $input.captureSource and (.source | test("^[0-9a-f]{40}$")) and
       .attempt == 1 and .attempt == $input.captureAttempt and .journal == $input.journal and
       (.releaseCaptureSha256 | sha256) and
       (.proposal | archive(32768)) and (.checkpoint | archive(10485760)) and (.bitcoinHandoff | archive(32768)) and
       .proposal.id == $input.captureArtifact and .proposal.sha256 == $input.captureArchiveSha256 and
       ([.proposal.id, .checkpoint.id, .bitcoinHandoff.id, .registration.artifact] | unique | length == 4) and
       (. as $capture | .registration |
        (.artifact | positive_integer) and .journal == $capture.journal and
        .releaseCaptureSha256 == $capture.releaseCaptureSha256 and
        ([.instance, .authorizationsSha256, .bitcoinRegistrationSha256, .archiveSha256] | all(sha256)))
     else $profile == "payable-core" and .pairedCapture == null end)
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
run_isolated_core 321min /usr/bin/time -f 'PAYABLE_CORE_SECONDS %e MAX_RSS_KIB %M EXIT %x' \
  timeout --kill-after=20s 320m nice -n 8 "$host" prove witness.json "$journal" proof.bin
run_isolated_core 11min timeout --kill-after=10s 10m "$host" verify "$journal" proof.bin

size="$(stat -c%s proof.bin)"
test "$size" -gt 0 && test "$size" -le "$ZENO_CORE_MAX_BYTES"
digest="$(sha256sum < proof.bin | cut -d ' ' -f 1)"
jq --argjson bytes "$size" --arg sha256 "$digest" --argjson recoveryOrigin "$recovery_origin" '
  . + {$bytes,$sha256} |
  if $recoveryOrigin == null then . else
    . + {source:env.GITHUB_SHA,run:(env.GITHUB_RUN_ID|tonumber),attempt:(env.GITHUB_RUN_ATTEMPT|tonumber),$recoveryOrigin}
  end
' core-inputs.json > proof.json
printf 'PAYABLE_CORE_SHA256 %s %s\n' "$size" "$digest"
