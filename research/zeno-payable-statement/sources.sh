#!/usr/bin/env bash

checkout() {
  mkdir -p "$1"
  git init --quiet "$1"
  timeout 120s git -C "$1" fetch --quiet --depth 1 "$2" "$3"
  git -C "$1" checkout --quiet --detach FETCH_HEAD
  test "$(git -C "$1" rev-parse HEAD)" = "$3"
  printf 'PAYABLE_SOURCE %s %s\n' "$2" "$3"
}

build_vault() (
  local work="$1"
  local sdk="$work/sdk" vault="$work/vault-pr-19"
  checkout "$sdk" https://github.com/Zeno-L2/zeno-contract-sdk-rs.git bc1548d75473797f24bb3eb79f5594969c596e39
  checkout "$vault" https://github.com/edgepillar/zenon-btc-vault.git b2c12f9d3abf05a2dc1da7bf975a51ce6100e88c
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
