#!/usr/bin/env bash
set -euo pipefail

umask 077
work="$(mktemp -d "$RUNNER_TEMP/multi-asset-vault.XXXXXX")"
printf 'MULTI_ASSET_WORK=%s\n' "$work" >> "$GITHUB_ENV"
fetch_source() {
  mkdir -p "$(dirname "$1")"
  git init --quiet "$1"
  timeout 120s git -C "$1" fetch --quiet --depth 1 "$2" "$3"
  git -C "$1" checkout --quiet --detach FETCH_HEAD
  test "$(git -C "$1" rev-parse HEAD)" = "$3"
}
fetch_source "$work/zenon-network/go-zenon" https://github.com/digitalSloth/go-zenon.git "$NODE_SHA"
fetch_source "$work/zeno/zeno-executor" https://github.com/Zeno-L2/zeno-executor.git "$EXECUTOR_SHA"
fetch_source "$work/sdk" https://github.com/Zeno-L2/zeno-contract-sdk-rs.git "$SDK_SHA"
if [[ "$MULTI_ASSET_MODE" == multi-asset-handoff || "$MULTI_ASSET_MODE" == multi-asset-payable-* ||
      "$MULTI_ASSET_MODE" == spv-vault-devnet ]]; then
  fetch_source "$work/devnet" https://github.com/Zeno-L2/zeno-devnet.git "$DEVNET_SHA"
fi
if [[ "$MULTI_ASSET_MODE" == spv-vault-devnet ]]; then
  # The SPV-checked vault pins the same node, executor and SDK. Its script
  # builds the module and runs the executor tests before the devnet uses it.
  timeout 10m rustup toolchain install 1.99.1 --profile minimal \
    --target wasm32v1-none --component rust-src,clippy,rustfmt
  timeout 30m bash "$GITHUB_WORKSPACE/research/zeno-multi-asset-vault/contract-spv/check.sh" "$work" 2>&1 |
    tee "$work/vault.log"
  grep -q 'test result: ok. 10 passed' "$work/vault.log"
  exit
fi
(
  cd "$work/zeno/zeno-executor"
  GOTOOLCHAIN=local GOWORK=off timeout 5m go build \
    -mod=readonly -trimpath -o "$work/zeno-exec" ./cmd/zeno-exec
)
cd "$work/sdk"
rustc --version
cargo fetch --locked
cp -R "$GITHUB_WORKSPACE/research/zeno-multi-asset-vault/contract" examples/multi_asset_vault
cargo update --workspace --offline
python3 -B - <<'PY'
import subprocess
import tomllib
from pathlib import Path

old = tomllib.loads(subprocess.check_output(["git", "show", "HEAD:Cargo.lock"], text=True))
new = tomllib.loads(Path("Cargo.lock").read_text(encoding="utf-8"))
new["package"].remove({
    "name": "multi_asset_vault", "version": "0.1.0",
    "dependencies": ["sha3", "zeno-contract", "zeno-testing"],
})
if new != old:
    raise SystemExit("Only the local vault package may change the SDK lock")
PY
cargo build --locked --package cargo-zeno
ZENO_EXEC="$work/zeno-exec" target/debug/cargo-zeno build
ZENO_EXEC="$work/zeno-exec" ZENO_FRESH=1 cargo test --lib --locked --package multi_asset_vault
