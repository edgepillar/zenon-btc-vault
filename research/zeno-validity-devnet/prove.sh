#!/usr/bin/env bash
set -euo pipefail

stage="$1"
work="$2"
research="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$research/zeno-settlement-proof/prover-resources.sh"
cd "$work"
umask 077

check_digest() {
  local expected="$1" name="$2"
  [[ "$expected" =~ ^[0-9a-f]{64}$ ]]
  printf '%s  %s\n' "$expected" "$name" | sha256sum --check --strict
}

use_prover() {
  check_digest "$1" "$2"
  chmod 0500 "$2"
}

reserve_spill() {
  enable_prover_swap "$work" "$1"
  test "$(awk '/^(MemTotal|SwapTotal):/ {sum += $2} END {print sum}' /proc/meminfo)" -ge "$(( $1 * 1024 * 1024 ))"
}

save_digest() {
  local digest
  digest="$(sha256sum < "$1" | cut -d ' ' -f 1)"
  printf 'VALIDITY_PROOF_SHA256 %s %s\n' "$1" "$digest"
  printf 'sha256=%s\n' "$digest" >> "$GITHUB_OUTPUT"
}

prepare_groth16_circuit() {
  timeout --kill-after=15s 45m python3 -B "$research/zeno-settlement-proof/install-circuit.py" circuit
  python3 -B "$research/zeno-settlement-proof/set-fft-cache.py" circuit/groth16_pk.bin
  touch circuit/.prepared
}

if [[ "$stage" == groth16-prepare ]]; then
  prepare_groth16_circuit
  exit 0
fi

[[ "$JOURNAL" =~ ^[0-9a-f]{64}$ ]]
case "$stage" in
  core)
    check_digest "$PROPOSAL_SHA256" proposal.json
    check_digest "$STATEMENT_SHA256" statement.json
    test "$(jq -er '.journal' statement.json)" = "$JOURNAL"
    use_prover "$CORE_TOOL_SHA256" simple-go-host
    test "$(timeout 90s ./simple-go-host guest-key | awk '$1 == "BATCH_GUEST_KEY" {print $2}')" = "$GUEST_KEY"
    reserve_spill 32
    ulimit -f 524288
    /usr/bin/time -f 'VALIDITY_CORE_SECONDS %e MAX_RSS_KIB %M EXIT %x' \
      timeout --kill-after=20s 120m nice -n 8 ./simple-go-host prove proposal.json "$JOURNAL" proof.bin
    timeout --kill-after=10s 8m ./simple-go-host verify "$JOURNAL" proof.bin
    save_digest proof.bin
    ;;
  compress)
    check_digest "$INPUT_SHA256" proof.bin
    use_prover "$COMPRESSOR_SHA256" validity-compressor
    compress_timeout=170m
    if [[ "${PAYABLE_RECURSION:-}" == true ]]; then
      timeout 90s ./validity-compressor guest-key | grep -Fxq "SETTLEMENT_COMPRESSOR_GUEST_KEY $GUEST_KEY"
      compress_timeout=320m
    fi
    reserve_spill 32
    ulimit -f 16384
    /usr/bin/time -f 'VALIDITY_RECURSION_SECONDS %e MAX_RSS_KIB %M EXIT %x' \
      timeout --kill-after=20s "$compress_timeout" nice -n 8 ./validity-compressor compress-live "$JOURNAL" proof.bin compressed.bin
    timeout --kill-after=10s 7m ./validity-compressor verify-compressed "$JOURNAL" compressed.bin
    save_digest compressed.bin
    ;;
  outer)
    check_digest "$INPUT_SHA256" compressed.bin
    use_prover "$WRAPPER_SHA256" validity-wrapper
    timeout 90s ./validity-wrapper guest-key | grep -Fxq "SETTLEMENT_GUEST_KEY $GUEST_KEY"
    reserve_spill 32
    ulimit -f 262144
    /usr/bin/time -f 'VALIDITY_OUTER_SECONDS %e MAX_RSS_KIB %M EXIT %x' \
      timeout --kill-after=20s 120m nice -n 8 ./validity-wrapper outer "$JOURNAL" compressed.bin outer.bin
    save_digest outer.bin
    ;;
  groth16)
    check_digest "$INPUT_SHA256" outer.bin
    use_prover "$WRAPPER_SHA256" validity-wrapper
    timeout 90s ./validity-wrapper guest-key | grep -Fxq "SETTLEMENT_GUEST_KEY $GUEST_KEY"
    if [[ ! -f circuit/.prepared ]]; then
      prepare_groth16_circuit
    fi
    reserve_spill 42
    mkdir tmp
    export TMPDIR="$work/tmp"
    ulimit -f 2097152
    groth16_command=(
      /usr/bin/time -f 'VALIDITY_GROTH16_SECONDS %e MAX_RSS_KIB %M EXIT %x'
      timeout --kill-after=30s 150m nice -n 8 ./validity-wrapper groth16 "$JOURNAL" outer.bin circuit fixture.json
    )
    if [[ "${GITHUB_ACTIONS:-}" == true ]]; then
      grep -qw memory /sys/fs/cgroup/cgroup.controllers
      grep -qw cpu /sys/fs/cgroup/cgroup.controllers
      memory_kib="$(awk '$1 == "MemTotal:" { print $2 }' /proc/meminfo)"
      # Keep physical memory available to the runner while allowing prover swap.
      memory_high_kib="$((memory_kib - 2 * 1024 * 1024))"
      memory_max_kib="$((memory_kib - 1536 * 1024))"
      test "$memory_high_kib" -gt 0
      printf 'VALIDITY_GROTH16_RUNNER_KIB total=%s high=%s max=%s\n' \
        "$memory_kib" "$memory_high_kib" "$memory_max_kib"
      sudo -n systemd-run --wait --pipe --collect --same-dir \
        --uid="$(id -u)" --gid="$(id -g)" \
        --property="MemoryHigh=${memory_high_kib}K" \
        --property="MemoryMax=${memory_max_kib}K" \
        --property=CPUQuota=300% --property=RuntimeMaxSec=151min \
        --property=UMask=0077 --property=LimitFSIZE=2147483648 \
        --setenv="TMPDIR=$TMPDIR" --setenv=GOMAXPROCS=3 --setenv=RAYON_NUM_THREADS=3 \
        --setenv="GOGC=${GOGC:-60}" --setenv="RUST_LOG=${RUST_LOG:-info}" \
        --setenv="ZKM_IMM_WRAP_VK=${ZKM_IMM_WRAP_VK:-false}" \
        "${groth16_command[@]}"
    else
      "${groth16_command[@]}"
    fi
    test "$(stat -c%s fixture.json)" -le 8192
    jq -e --arg journal "$JOURNAL" --arg key "$GUEST_KEY" \
      '.journal == $journal and .guestKey == $key and (.proof | test("^[a-f0-9]{512}$"))' fixture.json >/dev/null
    save_digest fixture.json
    printf 'VALIDITY_GROTH16_FIXTURE '
    cat fixture.json
    printf '\n'
    ;;
  *) exit 2 ;;
esac
