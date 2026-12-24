#!/usr/bin/env bash
# Runs a vault on an isolated devnet with a live Bitcoin Core node, on a
# disposable GitHub runner: the SPV-checked one, or with `light` the one that
# holds a light client. It takes the module that contract-spv/check.sh or
# contract-light-client/check.sh built and the devnet that check-relayer.sh
# staged, both in <work-dir>, and leaves <work-dir>/spv-vault-devnet.json or
# <work-dir>/light-vault-devnet.json.
# Usage: run-spv-devnet.sh <work-dir> [light]
set -euo pipefail

work="$(cd "${1:?usage: run-spv-devnet.sh <work-dir> [light]}" && pwd)"
case "${2:-spv}" in
  spv) flow=spv-vault-devnet module=multi_asset_vault_spv ;;
  light) flow=light-vault-devnet module=btc_vault_light ;;
  *) exit 64 ;;
esac
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
test "${GITHUB_ACTIONS:-}" = true
test "$(uname -s)" = Linux
artifact="$work/sdk/examples/$module/artifacts/$module"
test -s "$artifact.wasm"
test -s "$work/devnet/flows/$flow.ts"
test "$(df -PB1 "$work" | awk 'NR == 2 { print $4 }')" -ge "$((21 * 1024 * 1024 * 1024))"

(cd "$repo" && bash .github/scripts/install-bitcoind.sh "$work")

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
timeout 45m scripts/devnet.sh up
# Each call waits for its batch, the delivery for the vault's delay and then
# for finalization. In the longer flow a pause outlasts a proposal's life, and
# an outage a second executor's way through every batch.
timeout 170m npm exec --offline -- tsx "flows/$flow.ts" "$artifact" "$work" "$repo"
