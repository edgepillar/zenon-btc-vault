#!/usr/bin/env bash
set -euo pipefail
umask 077

test "${GITHUB_ACTIONS:-}" = true
test "$(uname -s)" = Linux
work="$(mktemp -d "$RUNNER_TEMP/payable-statement.XXXXXX")"
test "$(df -PB1 "$work" | awk 'NR == 2 { print $4 }')" -ge "$((13 * 1024 * 1024 * 1024))"

checkout() {
  mkdir -p "$1"
  git init --quiet "$1"
  timeout 120s git -C "$1" fetch --quiet --depth 1 "$2" "$3"
  git -C "$1" checkout --quiet --detach FETCH_HEAD
  test "$(git -C "$1" rev-parse HEAD)" = "$3"
}

node="$work/zenon-network/go-zenon"
executor="$work/zeno/zeno-executor"
checkout "$node" https://github.com/digitalSloth/go-zenon.git 2835c436b197fece5c76adf4ba8dc1decca2e3ea
checkout "$executor" https://github.com/Zeno-L2/zeno-executor.git a14bf0e08dad8eabeb1a0e0add9bbaf1e2adac9f

research="$GITHUB_WORKSPACE/research"
source="$research/zeno-payable-statement"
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

sdk="$work/sdk"
vault="$work/vault-pr-19"
checkout "$sdk" https://github.com/Zeno-L2/zeno-contract-sdk-rs.git bc1548d75473797f24bb3eb79f5594969c596e39
checkout "$vault" https://github.com/edgepillar/zenon-btc-vault.git 063eb81102b4646d49fed1cde66925f6e7123e44
(
  cd "$executor"
  timeout 5m go build -mod=readonly -trimpath -o "$work/zeno-exec" ./cmd/zeno-exec
)
(
  cd "$sdk"
  timeout 4m cargo fetch --locked
  cp -R "$vault/research/zeno-multi-asset-vault/contract" examples/multi_asset_vault
  cargo update --workspace --offline
  python3 -B - <<'PY'
import subprocess
import tomllib
from pathlib import Path

original = tomllib.loads(subprocess.check_output(["git", "show", "HEAD:Cargo.lock"], text=True))
lock = tomllib.loads(Path("Cargo.lock").read_text(encoding="utf-8"))
lock["package"].remove({
    "name": "multi_asset_vault", "version": "0.1.0",
    "dependencies": ["zeno-contract", "zeno-testing"],
})
if lock != original:
    raise SystemExit("Only the vault package may change the pinned SDK lock")
PY
  timeout 5m cargo build --locked --package cargo-zeno
  ZENO_EXEC="$work/zeno-exec" timeout 5m target/debug/cargo-zeno build
)
export VAULT_PAYABLE_WASM="$sdk/examples/multi_asset_vault/artifacts/multi_asset_vault"
export VAULT_PAYABLE_WITNESS="$work/payable-wasm-witness.json"
(
  cd "$executor"
  timeout 5m go test -mod=readonly -count=1 -v -run '^TestTwoVaultWasmReplay$' ./cmd/vault-payable-conformance
)
printf 'PAYABLE_WASM_WITNESS=%s\n' "$VAULT_PAYABLE_WITNESS" >> "$GITHUB_ENV"
