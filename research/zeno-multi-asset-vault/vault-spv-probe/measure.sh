#!/usr/bin/env bash
# Builds the SPV probe with the Zeno SDK and executor that the multi-asset
# handoff pins, then runs its tests, which print the gas of every call.
# Usage: measure.sh <work-dir>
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
(
  cd "$work/zeno/zeno-executor"
  GOTOOLCHAIN=local GOWORK=off timeout 5m go build \
    -mod=readonly -trimpath -o "$work/zeno-exec" ./cmd/zeno-exec
)

cd "$work/sdk"
# Drop crates that earlier runs copied into the SDK, so the workspace
# holds only its own members and the one under test.
git clean -fdq -- examples
rm -rf vault-spv
git checkout --quiet -- Cargo.lock Cargo.toml
rustc --version
cargo fetch --locked
# The verifier's dev-dependencies are not in the SDK lock, so it stays out of
# the SDK workspace; only the probe joins it. It still sits inside the SDK's
# directory: Cargo hashes the absolute path of a path dependency outside that
# directory into the crate's symbols, and the module built from a different
# work directory would hash differently.
cp -R "$research/vault-spv" vault-spv
rm -rf vault-spv/target
python3 -B - <<'PY'
from pathlib import Path

path = Path("Cargo.toml")
text = path.read_text(encoding="utf-8")
members = 'members = ["crates/*", "examples/*", "tests/*"]\n'
if text.count(members) != 1:
    raise SystemExit("The SDK's workspace members changed")
path.write_text(text.replace(members, members + 'exclude = ["vault-spv"]\n'), encoding="utf-8")
PY
cp -R "$research/vault-spv-probe" examples/vault_spv_probe
# The registrar-backed contract, for its per-call floor.
cp -R "$research/contract" examples/multi_asset_vault
manifest=examples/vault_spv_probe/Cargo.toml
sed 's#path = "../vault-spv"#path = "../../vault-spv"#' "$manifest" > "$manifest.new"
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
if added != ["multi_asset_vault", "vault-spv", "vault_spv_probe"] or old - new:
    raise SystemExit(f"Only the probe and verifier may change the SDK lock: {added}")
PY
cargo build --locked --package cargo-zeno
ZENO_EXEC="$work/zeno-exec" target/debug/cargo-zeno build
# The harness deploys from the tested crate's own artifacts directory.
cp examples/multi_asset_vault/artifacts/multi_asset_vault.* examples/vault_spv_probe/artifacts/
ls -l examples/vault_spv_probe/artifacts
ZENO_EXEC="$work/zeno-exec" ZENO_FRESH=1 cargo test --lib --locked --package vault_spv_probe \
  -- --nocapture --test-threads=1
