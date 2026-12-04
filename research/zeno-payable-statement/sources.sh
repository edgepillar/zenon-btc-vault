#!/usr/bin/env bash

checkout() {
  mkdir -p "$1"
  git init --quiet "$1"
  timeout 120s git -C "$1" fetch --quiet --depth 1 "$2" "$3"
  git -C "$1" checkout --quiet --detach FETCH_HEAD
  test "$(git -C "$1" rev-parse HEAD)" = "$3"
  printf 'PAYABLE_SOURCE %s %s\n' "$2" "$3"
}

checkout_capture_sources() {
  local work="$1"
  checkout "$work/zenon-network/go-zenon" https://github.com/digitalSloth/go-zenon.git 2835c436b197fece5c76adf4ba8dc1decca2e3ea
  checkout "$work/zeno/zeno-executor" https://github.com/Zeno-L2/zeno-executor.git a14bf0e08dad8eabeb1a0e0add9bbaf1e2adac9f
}

build_capture_witness() (
  local work="$1" research="$2"
  local source="$research/zeno-payable-statement"
  local shared="$work/zenon-network/go-zenon/common/vaultvalidity"
  local executor="$work/zeno/zeno-executor"
  local command="$executor/cmd/payable-capture"
  mkdir -p "$shared" "$command"
  cp "$research/zeno-validity-statement/statement/statement.go" "$source/statement/payable.go" "$shared/"
  cp "$research/zeno-validity-statement/proposal.go" "$research/zeno-batch-proof/batch-witness.go" \
    "$research/zeno-validity-devnet/witness.go" "$source/executor/payable.go" "$source/executor/replay.go" \
    "$source/devnet/capture-main.go" "$command/"
  cd "$executor"
  timeout 5m go build -mod=readonly -trimpath -o "$work/capture-witness" ./cmd/payable-capture
)

build_vault() (
  local work="$1"
  local vault_revision="${2:-063eb81102b4646d49fed1cde66925f6e7123e44}"
  local sdk="$work/sdk" vault="$work/vault-pr-19"
  checkout "$sdk" https://github.com/Zeno-L2/zeno-contract-sdk-rs.git bc1548d75473797f24bb3eb79f5594969c596e39
  checkout "$vault" https://github.com/edgepillar/zenon-btc-vault.git "$vault_revision"
  cd "$work/zeno/zeno-executor"
  timeout 5m go build -mod=readonly -trimpath -o "$work/zeno-exec" ./cmd/zeno-exec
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
