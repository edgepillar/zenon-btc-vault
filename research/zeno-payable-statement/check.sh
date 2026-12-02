#!/usr/bin/env bash
set -euo pipefail
umask 077

test "${GITHUB_ACTIONS:-}" = true
test "$(uname -s)" = Linux
work="$(mktemp -d "$RUNNER_TEMP/payable-statement.XXXXXX")"
test "$(df -PB1 "$work" | awk 'NR == 2 { print $4 }')" -ge "$((13 * 1024 * 1024 * 1024))"

research="$GITHUB_WORKSPACE/research"
source="$research/zeno-payable-statement"
source "$source/sources.sh"
node="$work/zenon-network/go-zenon"
executor="$work/zeno/zeno-executor"
checkout "$node" https://github.com/digitalSloth/go-zenon.git 2835c436b197fece5c76adf4ba8dc1decca2e3ea
checkout "$executor" https://github.com/Zeno-L2/zeno-executor.git a14bf0e08dad8eabeb1a0e0add9bbaf1e2adac9f

shared="$node/common/vaultvalidity"
mkdir -p "$shared/fixture" "$executor/cmd/vault-payable-conformance"
cp "$research/zeno-validity-statement/statement/statement.go" "$shared/"
cp "$source/statement/payable.go" "$shared/"
cp "$source/fixture/fixture.go" "$shared/fixture/"
cp "$source/executor/"*.go "$executor/cmd/vault-payable-conformance/"
cp "$research/zeno-validity-statement/proposal.go" "$research/zeno-batch-proof/batch-witness.go" \
  "$executor/cmd/vault-payable-conformance/"
cp "$source/node/payable.go" "$node/vm/embedded/implementation/vault_payable.go"
cp "$source/node/payable_test.go" "$node/vm/embedded/implementation/vault_payable_test.go"

export VAULT_PAYABLE_VECTORS="$work/vectors.json"
(
  cd "$executor"
  timeout 5m go test -mod=readonly -count=1 -v -run '^TestPayableExecutor$' ./cmd/vault-payable-conformance
)
(
  cd "$node"
  timeout 5m go test -mod=readonly -count=1 -v -run '^TestPayableSettlement$' ./vm/embedded/implementation
)

build_vault "$work"
export VAULT_PAYABLE_WASM="$work/sdk/examples/multi_asset_vault/artifacts/multi_asset_vault"
export VAULT_PAYABLE_WITNESS="$work/payable-wasm-witness.json"
(
  cd "$executor"
  timeout 5m go test -mod=readonly -count=1 -v -run '^TestTwoVaultWasmReplay$' ./cmd/vault-payable-conformance
)
printf 'PAYABLE_WASM_WITNESS=%s\n' "$VAULT_PAYABLE_WITNESS" >> "$GITHUB_ENV"
