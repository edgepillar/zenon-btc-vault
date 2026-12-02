#!/usr/bin/env bash
set -euo pipefail
umask 077

work="$1"
test "${GITHUB_ACTIONS:-}" = true
test "$(uname -s)" = Linux
test "$(df -PB1 "$work" | awk 'NR == 2 { print $4 }')" -ge "$((21 * 1024 * 1024 * 1024))"

export ZENO_DEVNET_SRC="$work"
export DEVNET_BIND_ADDRESS=127.0.0.1
compose=(docker compose -p zeno-devnet -f "$work/zenon-network/go-zenon/docker-compose.yml")

devnet_command() (
  local limit="$1"
  shift
  cd "$work/devnet"
  timeout "$limit" npm exec --offline -- tsx "$@"
)

stop_owned_devnet() {
  local result=$?
  trap - EXIT
  devnet_command 90s flows/validity-submit.ts stop-devnet || result=1
  exit "$result"
}

bash .github/scripts/install-bitcoind.sh "$work"
handoff=()
if [[ "${REGTEST_HANDOFF:-false}" = true ]]; then
  handoff=(--handoff)
fi
timeout 4m python3 -B -m vault_evidence.multi_asset_regtest prepare "$work" "$work/bitcoind" "${handoff[@]}"

trap stop_owned_devnet EXIT
timeout 12m "${compose[@]}" build pillar
devnet_command 15m flows/validity-submit.ts build-executor
timeout 4m "${compose[@]}" up -d --no-build --pull never pillar pillar2 pillar3 observer rpc
timeout 10m python3 -B research/zeno-withdrawal/bootstrap.py
devnet_command 14m src/cli.ts configure
devnet_command 4m flows/validity-submit.ts start-executor

ready=0
for ((attempt = 0; attempt < 90; attempt++)); do
  reply="$(curl -fsS --max-time 4 --max-filesize 16384 -H 'Content-Type: application/json' \
    -d '{"jsonrpc":"2.0","id":1,"method":"zeno_getHead","params":[1]}' http://127.0.0.1:35999 || true)"
  if jq -e '.result.status == "OK"' >/dev/null <<<"$reply"; then
    ready=1
    break
  fi
  sleep 2
done
test "$ready" = 1

artifact="$work/sdk/examples/multi_asset_vault/artifacts/multi_asset_vault"
# The two asset configurations and the Phase 1 finalization delay run at devnet block cadence.
devnet_command 25m flows/multi-asset-capture.ts "$artifact" "$work/targets.json" "$work/verified-authorizations.json"
timeout 4m python3 -B -m vault_evidence.multi_asset_regtest confirm "$work" "$work/bitcoind" "${handoff[@]}"
