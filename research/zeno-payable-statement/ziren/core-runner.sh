#!/usr/bin/env bash

# Reserve physical memory and part of a CPU for the hosted runner agent.
run_isolated_core() {
  local runtime="$1" memory_kib high_kib max_kib cpu_count cpu_quota
  shift
  test "${GITHUB_ACTIONS:-}" = true &&
    test "$(uname -s):$(uname -m)" = Linux:x86_64 &&
    grep -qw memory /sys/fs/cgroup/cgroup.controllers &&
    grep -qw cpu /sys/fs/cgroup/cgroup.controllers || return 1
  memory_kib="$(awk '$1 == "MemTotal:" { print $2 }' /proc/meminfo)"
  high_kib="$((memory_kib - 2 * 1024 * 1024))"
  max_kib="$((memory_kib - 1536 * 1024))"
  cpu_count="$(getconf _NPROCESSORS_ONLN)"
  cpu_quota="$((100 * cpu_count - 50))"
  test "$high_kib" -gt 0 && test "$cpu_quota" -gt 0 || return 1

  local -a settings=()
  local name
  for name in ELEMENT_THRESHOLD TRACE_GEN_WORKERS CHECKPOINTS_CHANNEL_CAPACITY \
    RECORDS_AND_TRACES_CHANNEL_CAPACITY RAYON_NUM_THREADS ZENO_GUEST_MAX_CYCLES ZENO_CORE_MAX_BYTES RUST_LOG; do
    if [[ -n "${!name+x}" ]]; then
      settings+=(--setenv="$name=${!name}")
    fi
  done
  printf 'PAYABLE_CORE_RUNNER total_kib=%s high_kib=%s max_kib=%s cpu_percent=%s\n' \
    "$memory_kib" "$high_kib" "$max_kib" "$cpu_quota"
  sudo -n systemd-run --wait --pipe --collect --same-dir \
    --uid="$(id -u)" --gid="$(id -g)" \
    --property="MemoryHigh=${high_kib}K" --property="MemoryMax=${max_kib}K" \
    --property="CPUQuota=${cpu_quota}%" --property="RuntimeMaxSec=$runtime" \
    --property=OOMPolicy=stop --property=UMask=0077 --property=LimitFSIZE=2147483648 \
    --setenv="CORE_EXPECTED_MEMORY_HIGH=$((high_kib * 1024))" \
    --setenv="CORE_EXPECTED_MEMORY_MAX=$((max_kib * 1024))" \
    --setenv="CORE_EXPECTED_CPU_PERCENT=$cpu_quota" \
    "${settings[@]}" "$@"
}
