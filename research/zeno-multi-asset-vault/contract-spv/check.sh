#!/usr/bin/env bash
# Builds the SPV-checked vault with the Zeno SDK and executor that
# ../upstream.sh pins, then runs its executor tests, which print the
# gas of every evidence-carrying call, and RANDOM_WORLDS random worlds of
# each kind, 6 by default, from the world RANDOM_FIRST on, 1 by default.
# Usage: check.sh <work-dir>
set -euo pipefail

work="$1"
research="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
mkdir -p "$work"
work="$(cd "$work" && pwd)"
source "$research/upstream.sh"
fetch_zeno "$work"
# The executor's harness runs every call at Momentum zero, and zeno-testing
# cannot choose one (Zeno-L2/zeno-executor#3). Two patches add an optional
# momentum to call and deposit commands and TestDomain::set_momentum. A third
# lets the harness send a call of more than 8,192 bytes as Settlement takes
# one, as a chunked input. They leave execution and metering unchanged. The
# fourth is part of the module: it gives a contract 96 KiB for its payload
# instead of 8 KiB, and a stack of 128 KiB instead of 32 KiB. The runtime
# writes a call's frame at address 0, so a longer one than the stack would
# overwrite the module's constants, which follow it.
git -C "$work/zeno/zeno-executor" reset --quiet --hard
git -C "$work/zeno/zeno-executor" clean -fdq
git -C "$work/zeno/zeno-executor" apply "$research/contract-spv/harness/zeno-executor-momentum.patch"
git -C "$work/zeno/zeno-executor" apply "$research/contract-spv/harness/zeno-executor-chunked.patch"
git -C "$work/sdk" checkout --quiet -- crates
git -C "$work/sdk" apply "$research/contract-spv/harness/zeno-testing-momentum.patch"
git -C "$work/sdk" apply "$research/contract-spv/harness/zeno-contract-payload.patch"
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
# the SDK workspace; only the vault joins it. It still sits inside the SDK's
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
cp -R "$research/contract-spv" examples/multi_asset_vault_spv
rm -rf examples/multi_asset_vault_spv/target
# The tests read the probe's committed evidence.
cp "$research/vault-spv-probe/fixture.txt" examples/multi_asset_vault_spv/fixture.txt
manifest=examples/multi_asset_vault_spv/Cargo.toml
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
if added != ["multi_asset_vault_spv", "vault-spv"] or old - new:
    raise SystemExit(f"Only the vault and verifier may change the SDK lock: {added}")
PY
cargo build --locked --package cargo-zeno
ZENO_EXEC="$work/zeno-exec" target/debug/cargo-zeno build
ls -l examples/multi_asset_vault_spv/artifacts
# On one kind of machine the module depends only on the pinned sources and
# toolchain, so its hash changes only when its code or a pin does. Cargo orders
# its functions otherwise on another kind.
python3 -B - "$research/contract-spv/code-hash.txt" \
  examples/multi_asset_vault_spv/artifacts/multi_asset_vault_spv.wasm <<'PY'
import hashlib
import platform
import sys
from pathlib import Path

recorded = Path(sys.argv[1]).read_text(encoding="ascii").strip()
built = hashlib.sha3_256(Path(sys.argv[2]).read_bytes()).hexdigest()
if built != recorded and (platform.system(), platform.machine()) != ("Linux", "x86_64"):
    print(f"The vault's module hashes to {built} here. code-hash.txt records {recorded}, from Linux on x86-64")
    raise SystemExit
if built != recorded:
    raise SystemExit(f"The vault's module hashes to {built}, not the {recorded} that code-hash.txt records")
print(f"The vault's module hashes to {built}, as code-hash.txt records")
PY
export ZENO_EXEC="$work/zeno-exec"
ZENO_FRESH="$(fresh_artifacts examples/multi_asset_vault_spv/artifacts)"
export ZENO_FRESH
cargo test --lib --locked --package multi_asset_vault_spv -- \
  --nocapture --test-threads=1 --skip random_
cargo test --lib --locked --package multi_asset_vault_spv -- --nocapture random_
