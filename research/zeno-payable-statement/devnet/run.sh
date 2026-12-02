#!/usr/bin/env bash
set -euo pipefail
umask 077

test "${GITHUB_ACTIONS:-}" = true
test "$(uname -s)" = Linux
work="$1"
test "$(df -PB1 "$work" | awk 'NR == 2 { print $4 }')" -ge "$((21 * 1024 * 1024 * 1024))"
research="$GITHUB_WORKSPACE/research"
source="$research/zeno-payable-statement"
source "$source/sources.sh"

export ZENO_DEVNET_SRC="$work" DEVNET_BIND_ADDRESS=127.0.0.1
node="$work/zenon-network/go-zenon"
executor="$work/zeno/zeno-executor"
devnet="$work/devnet"
checkout "$node" https://github.com/digitalSloth/go-zenon.git 2835c436b197fece5c76adf4ba8dc1decca2e3ea
checkout "$executor" https://github.com/Zeno-L2/zeno-executor.git a14bf0e08dad8eabeb1a0e0add9bbaf1e2adac9f
checkout "$devnet" https://github.com/Zeno-L2/zeno-devnet.git cf1c9c0e0f0ca3b257bdbd019c5589c2c27f748f

build_vault "$work"
shared="$node/common/vaultvalidity"
command="$executor/cmd/payable-capture"
mkdir -p "$shared" "$command"
cp "$research/zeno-validity-statement/statement/statement.go" "$source/statement/payable.go" "$shared/"
cp "$research/zeno-validity-statement/proposal.go" "$research/zeno-batch-proof/batch-witness.go" \
  "$research/zeno-validity-devnet/witness.go" "$source/executor/payable.go" "$source/executor/replay.go" \
  "$source/devnet/capture-main.go" "$command/"
(
  cd "$executor"
  timeout 5m go build -mod=readonly -trimpath -o "$work/capture-witness" ./cmd/payable-capture
)

cp "$research/zeno-validity-devnet/submit.ts" "$devnet/flows/validity-submit.ts"
cp "$source/devnet/capture.ts" "$devnet/flows/payable-capture.ts"
chmod 0644 "$devnet/config/gateway.json"
(
  cd "$devnet"
  timeout 8m npm ci --no-audit --no-fund
  timeout 2m npm run typecheck
)
(
  cd "$work/vault-pr-19"
  bash .github/scripts/install-bitcoind.sh "$work"
  handoff=()
  if [[ "${PAYABLE_BITCOIN_HANDOFF:-false}" = true ]]; then
    handoff=(--handoff)
  fi
  timeout 4m python3 -B -m vault_evidence.multi_asset_regtest prepare "$work" "$work/bitcoind" "${handoff[@]}"
  if [[ ${#handoff[@]} -gt 0 ]]; then
    timeout 2m python3 -B -m vault_evidence.multi_asset_regtest check-handoff "$work" "$work/bitcoind"
  fi
)

compose=(docker compose -p zeno-devnet -f "$node/docker-compose.yml")
nodes=(pillar pillar2 pillar3 observer rpc)

devnet_command() (
  local limit="$1"
  shift
  cd "$devnet"
  timeout "$limit" npm exec --offline -- tsx "$@"
)

stop_owned_devnet() {
  local result=$?
  trap - EXIT
  devnet_command 90s flows/validity-submit.ts stop-devnet || result=1
  exit "$result"
}

trap stop_owned_devnet EXIT
timeout 12m "${compose[@]}" build pillar
devnet_command 15m flows/validity-submit.ts build-executor
timeout 4m "${compose[@]}" up -d --no-build --pull never "${nodes[@]}"
timeout 10m python3 -B "$research/zeno-withdrawal/bootstrap.py"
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
devnet_command 25m flows/payable-capture.ts "$artifact" "$work/targets.json" "$work/pending.json"
timeout 120s "$work/capture-witness" "$work"
timeout 4m "${compose[@]}" stop --timeout 45 "${nodes[@]}"
sudo timeout 3m python3 -B "$research/zeno-validity-devnet/checkpoint.py" save "$work/checkpoint.tar"
sudo chown --reference="$work" "$work/checkpoint.tar"
chmod 0600 "$work/checkpoint.tar"
(
  cd "$work"
  sha256sum pending.json assigned-inputs.json proposal.json statement.json targets.json checkpoint.tar > capture.sha256
  if [[ "${PAYABLE_BITCOIN_HANDOFF:-false}" = true ]]; then
    sha256sum capture.sha256 bitcoin-handoff.json > release-capture.sha256
  fi
)
