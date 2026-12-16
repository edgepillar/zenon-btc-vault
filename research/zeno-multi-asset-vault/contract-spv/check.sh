#!/usr/bin/env bash
# Builds the SPV-checked vault with the Zeno SDK and executor that the
# multi-asset handoff pins, then runs its executor tests, which print the
# gas of every evidence-carrying call.
# Usage: check.sh <work-dir>
set -euo pipefail

SDK_SHA=bc1548d75473797f24bb3eb79f5594969c596e39
EXECUTOR_SHA=a14bf0e08dad8eabeb1a0e0add9bbaf1e2adac9f
NODE_SHA=2835c436b197fece5c76adf4ba8dc1decca2e3ea

work="$1"
research="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
mkdir -p "$work"
fetch_source() {
  [[ -d "$1/.git" ]] && [[ "$(git -C "$1" rev-parse HEAD)" == "$3" ]] && return
  rm -rf "$1"
  mkdir -p "$(dirname "$1")"
  git init --quiet "$1"
  timeout 120s git -C "$1" fetch --quiet --depth 1 "$2" "$3"
  git -C "$1" checkout --quiet --detach FETCH_HEAD
  test "$(git -C "$1" rev-parse HEAD)" = "$3"
}
fetch_source "$work/zenon-network/go-zenon" https://github.com/digitalSloth/go-zenon.git "$NODE_SHA"
fetch_source "$work/zeno/zeno-executor" https://github.com/Zeno-L2/zeno-executor.git "$EXECUTOR_SHA"
fetch_source "$work/sdk" https://github.com/Zeno-L2/zeno-contract-sdk-rs.git "$SDK_SHA"
# The executor's harness runs every call at Momentum zero, and zeno-testing
# cannot choose one (Zeno-L2/zeno-executor#3). These patches add an optional
# momentum to call and deposit commands and TestDomain::set_momentum. They
# leave execution and metering unchanged.
git -C "$work/zeno/zeno-executor" reset --quiet --hard
git -C "$work/zeno/zeno-executor" clean -fdq
git -C "$work/zeno/zeno-executor" apply "$research/contract-spv/harness/zeno-executor-momentum.patch"
git -C "$work/sdk" checkout --quiet -- crates/zeno-testing
git -C "$work/sdk" apply "$research/contract-spv/harness/zeno-testing-momentum.patch"
(
  cd "$work/zeno/zeno-executor"
  GOTOOLCHAIN=local GOWORK=off timeout 5m go build \
    -mod=readonly -trimpath -o "$work/zeno-exec" ./cmd/zeno-exec
)

cd "$work/sdk"
# Drop crates that earlier runs copied into the SDK, so the workspace
# holds only its own members and the one under test.
git clean -fdq -- examples
rm -rf "$work/vault-spv"
git checkout --quiet -- Cargo.lock
rustc --version
cargo fetch --locked
# The verifier stays outside the SDK workspace; only the vault joins it.
cp -R "$research/vault-spv" "$work/vault-spv"
rm -rf "$work/vault-spv/target"
cp -R "$research/contract-spv" examples/multi_asset_vault_spv
rm -rf examples/multi_asset_vault_spv/target
# The tests read the probe's committed evidence.
cp "$research/vault-spv-probe/fixture.txt" examples/multi_asset_vault_spv/fixture.txt
manifest=examples/multi_asset_vault_spv/Cargo.toml
sed 's#path = "../vault-spv"#path = "../../../vault-spv"#' "$manifest" > "$manifest.new"
mv "$manifest.new" "$manifest"
cargo update --workspace --offline
python3 -B - <<'PY'
import re
import subprocess
from pathlib import Path


def packages(lock):
    return {block.strip() for block in lock.split("[[package]]")[1:]}


old = packages(subprocess.check_output(["git", "show", "HEAD:Cargo.lock"], text=True))
new = packages(Path("Cargo.lock").read_text(encoding="utf-8"))
added = sorted(re.search(r'^name = "([^"]+)"', block, re.M).group(1) for block in new - old)
if added != ["multi_asset_vault_spv", "vault-spv"] or old - new:
    raise SystemExit(f"Only the vault and verifier may change the SDK lock: {added}")
PY
cargo build --locked --package cargo-zeno
ZENO_EXEC="$work/zeno-exec" target/debug/cargo-zeno build
ls -l examples/multi_asset_vault_spv/artifacts
ZENO_EXEC="$work/zeno-exec" ZENO_FRESH=1 cargo test --lib --locked --package multi_asset_vault_spv \
  -- --nocapture --test-threads=1
