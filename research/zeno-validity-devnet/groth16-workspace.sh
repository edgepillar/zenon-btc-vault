#!/usr/bin/env bash
set -euo pipefail

umask 077
base="$RUNNER_TEMP"
free_bytes="$(df -PB1 "$base" | awk 'NR == 2 { print $4 }')"
if [[ -d /mnt && -w /mnt ]]; then
  mounted="$(df -PB1 /mnt | awk 'NR == 2 { print $4 }')"
  if [[ "$mounted" -gt "$free_bytes" ]]; then
    base=/mnt
    free_bytes="$mounted"
  fi
fi
test "$free_bytes" -ge "$((42 * 1024 * 1024 * 1024))"
work="$(mktemp -d "$base/zeno-live-groth16.XXXXXX")"
printf 'VALIDITY_WORK=%s\n' "$work" >> "$GITHUB_ENV"
