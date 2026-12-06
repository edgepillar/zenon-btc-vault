#!/usr/bin/env bash
set -euo pipefail
umask 077

work="$1"
test "${GITHUB_ACTIONS:-}" = true
test "$(uname -s):$(uname -m)" = Linux:x86_64
pin="$GITHUB_WORKSPACE/research/zeno-multi-asset-vault/payable/ziren/qualified-guest.json"
source "$GITHUB_WORKSPACE/research/zeno-settlement-proof/prover-resources.sh"
cd "$work"

jq -e --slurpfile pin "$pin" '
  $pin[0] as $p | .schema == 1 and .repository == env.GITHUB_REPOSITORY
  and .platform == "linux-x86_64" and .source == $p.source and .run == $p.run and .attempt == $p.attempt
  and .guestKey == $p.guestKey and .guestElfSha256 == $p.guestElfSha256
  and .hostSha256 == $p.hostSha256 and .witnessSha256 == $p.witnessSha256 and .journal == $p.journal
  and .capture == {run:47602345901,artifact:15968294435,
                    sha256:"4bdc9718d97afa2f8d534b85b50a4de37e2dc8388bc67095ff5cecadd730c25e"}
' guest/guest.json >/dev/null
journal="$(jq -er .journal "$pin")"
key="$(jq -er .guestKey "$pin")"
printf '%s  %s\n' "$(jq -er .witnessSha256 "$pin")" capture/proposal.json \
  "$(jq -er .hostSha256 "$pin")" guest/payable-host | sha256sum --check --strict
test "$(jq -er .journal capture/statement.json)" = "$journal"
chmod 0500 guest/payable-host
timeout 90s guest/payable-host guest-key | grep -Fx "BATCH_GUEST_KEY $key"

enable_prover_swap "$work" 32
test "$(awk '/^(MemTotal|SwapTotal):/ {sum += $2} END {print sum}' /proc/meminfo)" -ge "$((32 * 1024 * 1024))"
test "$(df -PB1 "$work" | awk 'NR == 2 {print $4}')" -ge "$((14 * 1024**3))"
grep -qw memory /sys/fs/cgroup/cgroup.controllers
grep -qw cpu /sys/fs/cgroup/cgroup.controllers
memory_kib="$(awk '$1 == "MemTotal:" {print $2}' /proc/meminfo)"
high_kib="$((memory_kib - 2 * 1024 * 1024))"
max_kib="$((memory_kib - 1536 * 1024))"
cpu_quota="$((100 * $(getconf _NPROCESSORS_ONLN) - 50))"
test "$high_kib" -gt 0 && test "$cpu_quota" -gt 0
printf 'PAYABLE_CORE_RUNNER total_kib=%s high_kib=%s max_kib=%s cpu_percent=%s\n' \
  "$memory_kib" "$high_kib" "$max_kib" "$cpu_quota"

run_core() {
  local runtime="$1"
  shift
  sudo -n systemd-run --wait --pipe --collect --same-dir --uid="$(id -u)" --gid="$(id -g)" \
    --property="MemoryHigh=${high_kib}K" --property="MemoryMax=${max_kib}K" \
    --property="CPUQuota=${cpu_quota}%" --property="RuntimeMaxSec=$runtime" --property=OOMPolicy=stop \
    --property=UMask=0077 --property=LimitFSIZE=2147483648 \
    --setenv=RAYON_NUM_THREADS=4 --setenv=ELEMENT_THRESHOLD=55000000 --setenv=TRACE_GEN_WORKERS=1 \
    --setenv=CHECKPOINTS_CHANNEL_CAPACITY=2 --setenv=RECORDS_AND_TRACES_CHANNEL_CAPACITY=1 \
    --setenv=RUST_LOG=zkm_core_machine::utils::prove=info,zkm_prover=info "$@"
}

mkdir qualified-core
printf 'PAYABLE_CORE_ATTEMPT %s %s %s\n' "$GITHUB_RUN_ID" "$GITHUB_RUN_ATTEMPT" "$journal"
run_core 335min /usr/bin/time -f 'PAYABLE_CORE_SECONDS %e MAX_RSS_KIB %M EXIT %x' \
  timeout --kill-after=20s 333m nice -n 8 ./guest/payable-host prove capture/proposal.json "$journal" qualified-core/proof.bin
run_core 10min timeout --kill-after=10s 9m ./guest/payable-host verify "$journal" qualified-core/proof.bin
bytes="$(stat -c%s qualified-core/proof.bin)"
test "$bytes" -gt 0 && test "$bytes" -le 2147483648
digest="$(sha256sum < qualified-core/proof.bin | cut -d ' ' -f 1)"
jq -n --slurpfile guest guest/guest.json --slurpfile pin "$pin" --argjson bytes "$bytes" --arg sha256 "$digest" '
  {schema:1, repository:env.GITHUB_REPOSITORY, source:env.GITHUB_SHA,
   run:(env.GITHUB_RUN_ID|tonumber), attempt:(env.GITHUB_RUN_ATTEMPT|tonumber),
   guest:($guest[0] + {artifact:$pin[0].artifact, archiveSha256:$pin[0].archiveSha256}),
   proof:{$bytes,$sha256}}
' > qualified-core/proof.json
printf 'PAYABLE_CORE_SHA256 %s %s\n' "$bytes" "$digest"
