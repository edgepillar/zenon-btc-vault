#!/usr/bin/env bash
set -euo pipefail

umask 077
work="$MULTI_ASSET_WORK"
test "$(df -PB1 "$work" | awk 'NR == 2 { print $4 }')" -ge "$((13 * 1024 * 1024 * 1024))"
research="$GITHUB_WORKSPACE/research"
shared="$work/zenon-network/go-zenon/common/vaultvalidity"
executor="$work/zeno/zeno-executor"
command="$executor/cmd/vault-payable-replay"
mkdir -p "$shared" "$command"
cp "$research/zeno-validity-statement/statement/statement.go" \
  "$research/zeno-multi-asset-vault/payable/statement/payable.go" "$shared/"
cp "$research/zeno-validity-statement/proposal.go" "$research/zeno-batch-proof/batch-witness.go" \
  "$research/zeno-multi-asset-vault/payable/"*.go "$command/"
if [[ "$MULTI_ASSET_MODE" == multi-asset-payable-* ]]; then
  cp "$research/zeno-validity-devnet/witness.go" "$research/zeno-multi-asset-vault/payable/capture/main.go" "$command/"
  (cd "$executor" && timeout 5m go build -mod=readonly -trimpath -o "$work/capture-witness" ./cmd/vault-payable-replay)
  exit
fi
export VAULT_PAYABLE_WASM="$work/sdk/examples/multi_asset_vault/artifacts/multi_asset_vault"
export VAULT_PAYABLE_WITNESS="$work/payable-witness.json"
(cd "$executor" && timeout 5m go test -mod=readonly -count=1 -v -run '^TestCurrentVaultPayableReplay$' ./cmd/vault-payable-replay)
(cd "$work" && sha256sum payable-witness.json > payable-witness.sha256 && cat payable-witness.sha256)
