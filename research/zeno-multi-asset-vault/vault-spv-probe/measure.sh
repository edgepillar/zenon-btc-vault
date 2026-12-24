#!/usr/bin/env bash
# Builds the SPV probe and ../hash-probe with the Zeno SDK and executor that
# ../upstream.sh pins, then runs their tests, which print the gas.
# Usage: measure.sh <work-dir>
set -euo pipefail

work="$1"
research="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
mkdir -p "$work"
work="$(cd "$work" && pwd)"
source "$research/upstream.sh"
fetch_zeno "$work"
build_zeno_exec "$work"

cd "$work/sdk"
# Drop crates that earlier runs copied into the SDK, so the workspace
# holds only its own members and the one under test.
git clean -fdq -- examples
rm -rf vault-spv
git checkout --quiet -- Cargo.lock Cargo.toml
rustc --version
cargo fetch --locked
# The verifier's dev-dependencies are not in the SDK lock, so it stays out of
# the SDK workspace; only the probes join it. It still sits inside the SDK's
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
cp -R "$research/hash-probe" examples/hash_probe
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
if added != ["hash_probe", "multi_asset_vault", "vault-spv", "vault_spv_probe"] or old - new:
    raise SystemExit(f"Only the probes and the verifier may change the SDK lock: {added}")
PY
cargo build --locked --package cargo-zeno
ZENO_EXEC="$work/zeno-exec" target/debug/cargo-zeno build
# The harness deploys from the tested crate's own artifacts directory.
cp examples/multi_asset_vault/artifacts/multi_asset_vault.* examples/vault_spv_probe/artifacts/
ls -l examples/vault_spv_probe/artifacts examples/hash_probe/artifacts
for probe in vault_spv_probe hash_probe; do
  ZENO_FRESH="$(fresh_artifacts "examples/$probe/artifacts")"
  export ZENO_FRESH
  ZENO_EXEC="$work/zeno-exec" cargo test --lib --locked --package "$probe" -- --nocapture --test-threads=1
done
