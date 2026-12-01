#!/usr/bin/env bash

# Use spill space only inside this hosted proof job's disposable workspace.
enable_prover_swap() {
  local work="$1" target_gib="$2" fit_to_disk="${3:-false}"
  local gib=1073741824 reserve_gib=12 free_bytes memory_kib swap_gib available_gib
  free_bytes="$(df -PB1 "$work" | awk 'NR == 2 {print $4}')"
  [[ "$free_bytes" =~ ^[0-9]+$ ]] || return 1
  printf 'PROVER_SWAP_DISK available_bytes=%d reserve_bytes=%d\n' "$free_bytes" "$((reserve_gib * gib))"
  (( free_bytes >= reserve_gib * gib )) || return 1
  memory_kib="$(awk '/^(MemTotal|SwapTotal):/ { sum += $2 } END { print sum }' /proc/meminfo)"
  swap_gib="$((target_gib - memory_kib / 1024 / 1024))"
  available_gib="$((free_bytes / gib - reserve_gib))"
  if [[ "$fit_to_disk" == true ]] && (( swap_gib > available_gib )); then
    swap_gib="$available_gib"
  fi
  if (( swap_gib > 0 && swap_gib <= available_gib )); then
    SETTLEMENT_SWAP="$work/prover-swap"
    fallocate -l "${swap_gib}G" "$SETTLEMENT_SWAP"
    chmod 0600 "$SETTLEMENT_SWAP"
    sudo chown 0:0 "$SETTLEMENT_SWAP"
    sudo mkswap "$SETTLEMENT_SWAP"
    if sudo swapon "$SETTLEMENT_SWAP"; then
      trap 'sudo swapoff "$SETTLEMENT_SWAP"' EXIT
    fi
  fi
  awk '/^(MemTotal|SwapTotal):/ { print }' /proc/meminfo
}
