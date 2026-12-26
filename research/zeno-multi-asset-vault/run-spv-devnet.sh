#!/usr/bin/env bash
# Runs a vault on an isolated devnet with a live Bitcoin Core node, on a
# disposable GitHub runner: the SPV-checked one, or with `light` the one that
# holds a light client. With `signet` the latter follows the public Signet
# through the caller's nodes, and the flow alone gets the key of the coins that
# LANE_A_SIGNET_FUNDING holds. With `mainnet` the vault has mainnet's rules and
# follows mainnet through the caller's nodes of headers. It takes the module
# that contract-spv/check.sh or contract-light-client/check.sh built and the
# devnet that check-relayer.sh staged, both in <work-dir>, and leaves <work-dir>/spv-vault-devnet.json,
# <work-dir>/light-vault-devnet.json, <work-dir>/light-vault-signet.json or
# <work-dir>/light-vault-mainnet.json.
# Usage: run-spv-devnet.sh <work-dir> [light | (signet | mainnet) <rpc port> <cookie> ...]
set -euo pipefail

funding="${LANE_A_SIGNET_FUNDING:-}"
unset LANE_A_SIGNET_FUNDING
work="$(cd "${1:?usage: run-spv-devnet.sh <work-dir> [light | (signet | mainnet) <rpc port> <cookie> ...]}" && pwd)"
limit=170m
case "${2:-spv}" in
  spv) flow=spv-vault-devnet module=multi_asset_vault_spv ;;
  light) flow=light-vault-devnet module=btc_vault_light ;;
  # Signet's blocks come every ten minutes on average, and the run takes a dozen.
  signet) flow=light-vault-signet module=btc_vault_light_signet limit=270m ;;
  # The way from four days behind takes over an hour, and then the flow looks on for another.
  mainnet) flow=light-vault-mainnet module=btc_vault_light_mainnet limit=290m ;;
  *) exit 64 ;;
esac
# The modules of the vault on a light client come from one crate.
crate="${module%_signet}"
crate="${crate%_mainnet}"
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
test "${GITHUB_ACTIONS:-}" = true
test "$(uname -s)" = Linux
artifact="$work/sdk/examples/$crate/artifacts/$module"
test -s "$artifact.wasm"
test -s "$work/devnet/flows/$flow.ts"
test "$(df -PB1 "$work" | awk 'NR == 2 { print $4 }')" -ge "$((21 * 1024 * 1024 * 1024))"

[[ "$flow" == light-vault-signet || "$flow" == light-vault-mainnet ]] || (cd "$repo" && bash .github/scripts/install-bitcoind.sh "$work")

cd "$work/devnet"
finish() {
  local result=$?
  trap - EXIT
  if (( result )); then
    for service in executor gateway executor-dev2 gateway-dev2; do
      echo "=== the last lines of $service"
      timeout 20s docker compose -p zeno-devnet logs --no-color --tail 60 "$service" || true
    done
  fi
  timeout 5m scripts/devnet.sh wipe || result=1
  exit "$result"
}
trap finish EXIT
# Its images come from several servers, and each can fail for a moment.
timeout 45m scripts/devnet.sh up || {
  timeout 5m scripts/devnet.sh wipe
  timeout 45m scripts/devnet.sh up
}
# Each call waits for its batch, the delivery for the vault's delay and then
# for finalization. In the longer flow a pause outlasts a proposal's life, and
# an outage a second executor's way through every batch.
LANE_A_SIGNET_FUNDING="$funding" timeout "$limit" npm exec --offline -- tsx "flows/$flow.ts" "$artifact" "$work" "$repo" "${@:3}"
