#!/usr/bin/env bash
set -euo pipefail

# This runs inside the systemd unit so the counters include every prover
# descendant, including the native executor and short-lived workers.
group="$(awk -F: '$1 == "0" && $2 == "" { print $3 }' /proc/self/cgroup)"
[[ -n "$group" && "$group" != / ]]
cgroup="/sys/fs/cgroup$group"
[[ -r "$cgroup/memory.current" && -r "$cgroup/memory.peak" &&
   -r "$cgroup/memory.swap.current" && -r "$cgroup/memory.stat" &&
   -r "$cgroup/memory.events" && -r "$cgroup/cpu.stat" ]]

sample_memory() {
  while true; do
    printf 'RELEASE_SP1_CGROUP elapsed_seconds=%d current=%s peak=%s swap=%s %s%s%s\n' \
      "$SECONDS" "$(cat "$cgroup/memory.current")" "$(cat "$cgroup/memory.peak")" \
      "$(cat "$cgroup/memory.swap.current")" \
      "$(awk '$1 ~ /^(anon|file|kernel|shmem)$/ { printf "%s=%s ", $1, $2 }' "$cgroup/memory.stat")" \
      "$(awk '$1 ~ /^(high|max|oom|oom_kill)$/ { printf "memory_event_%s=%s ", $1, $2 }' "$cgroup/memory.events")" \
      "$(awk '$1 ~ /^(usage_usec|throttled_usec)$/ { printf "cpu_%s=%s ", $1, $2 }' "$cgroup/cpu.stat")"
    sleep 30
  done
}

sample_memory &
observer=$!
trap 'kill "$observer" 2>/dev/null || true; wait "$observer" 2>/dev/null || true' EXIT
"$@"
