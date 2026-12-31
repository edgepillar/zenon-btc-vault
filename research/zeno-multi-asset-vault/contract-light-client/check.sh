#!/usr/bin/env bash
# Builds the vault on a light client with the Zeno SDK and executor that
# ../upstream.sh pins, then runs its tests on two executors: the pinned one, and
# one with the starting values of Zeno's next gas table, where no call may use
# more than the 2 million gas that an input gets there. With a file of mainnet's
# headers from block 687,456 on, 80 bytes each, the contract also follows them.
# With other headers and the first one's height, the module for mainnet gets a
# root among them, 1,844 blocks above the first.
# Usage: check.sh <work-dir> [<mainnet headers> [<first height>]]
set -euo pipefail

work="$1"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
research="$(dirname "$here")"
mkdir -p "$work"
work="$(cd "$work" && pwd)"
ignored=()
if [[ $# -gt 1 ]]; then
  MAINNET_HEADERS="$(cd "$(dirname "$2")" && pwd)/$(basename "$2")"
  export MAINNET_HEADERS
  ignored=(--include-ignored)
fi
if [[ $# -gt 2 ]]; then
  export MAINNET_FIRST="$3"
fi
source "$research/upstream.sh"
fetch_zeno "$work"
cd "$work/sdk"
# Another compiler builds another module, and nobody could compare its hash.
rust="$(sed -n 's/^channel = "\(.*\)"$/\1/p' rust-toolchain.toml)"
if [[ "$(rustc --version)" != "rustc $rust "* ]]; then
  echo "The module needs Rust $rust, and rustc here is $(command -v rustc): $(rustc --version). It has to be rustup's," \
    "without RUSTUP_TOOLCHAIN in the environment." >&2
  exit 1
fi
# The patches that let a test choose a call's Momentum leave execution and
# metering unchanged. The third is part of the module: the SDK stores values of
# up to 32 bytes, and the runtime takes 16 KiB, so it adds functions for values
# of any length.
executor="$work/zeno/zeno-executor"
harness="$research/contract-spv/harness"
for table in next today; do
  git -C "$executor" reset --quiet --hard
  git -C "$executor" clean -fdq
  git -C "$executor" apply "$harness/zeno-executor-momentum.patch"
  [[ "$table" == today ]] || python3 -B "$here/harness/next_gas_table.py" "$executor"
  build_zeno_exec "$work"
  mv "$work/zeno-exec" "$work/zeno-exec-$table"
done

cd "$work/sdk"
git checkout --quiet -- crates Cargo.lock Cargo.toml
git clean -fdq -- examples
rustc --version
# What the machine's own configuration may say about both.
export CARGO_TARGET_DIR="$work/sdk/target"
unset CARGO_BUILD_TARGET
cargo fetch --locked
git apply "$harness/zeno-testing-momentum.patch" "$here/harness/zeno-contract-values.patch"
# The verifier's and the client's dev-dependencies are not in the SDK's lock, so
# both stay out of its workspace. They still sit in its directory, since Cargo
# hashes the path of a crate outside it into the module.
rm -rf vault-spv light-client
cp -R "$research/vault-spv" "$research/light-client" .
rm -rf vault-spv/target light-client/target
python3 -B - <<'PY'
from pathlib import Path

path = Path("Cargo.toml")
text = path.read_text(encoding="utf-8")
members = 'members = ["crates/*", "examples/*", "tests/*"]\n'
if text.count(members) != 1:
    raise SystemExit("The SDK's workspace members changed")
path.write_text(text.replace(members, members + 'exclude = ["vault-spv", "light-client"]\n'), encoding="utf-8")
PY
contract=examples/btc_vault_light
cp -R "$here" "$contract"
# The tests read Signet's headers and mine with the light client's miner.
cp "$research/vault-spv/tests/signet.txt" "$contract/"
cp "$research/light-client/tests/common/mod.rs" "$contract/miner.rs"
if [[ -n "${MAINNET_FIRST:-}" ]]; then
  PYTHONPATH="$research/../.." python3 -B -m vault_evidence.light_root "$MAINNET_HEADERS" "$MAINNET_FIRST" \
    "$((MAINNET_FIRST + 1844))" "$contract/src/mainnet.rs"
fi
sed -E 's#path = "../(light-client|vault-spv)"#path = "../../\1"#' "$here/Cargo.toml" > "$contract/Cargo.toml"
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
if added != ["btc-light-client", "btc_vault_light", "vault-spv"] or old - new:
    raise SystemExit(f"Only the vault, its client and the verifier may change the SDK lock: {added}")
PY
cargo build --locked --package cargo-zeno
# With this wrapper every machine builds the same module.
RUSTC_WRAPPER="$here/harness/rustc-any-host.sh" ZENO_EXEC="$work/zeno-exec-today" target/debug/cargo-zeno build
# What the programs have to know of each module.
PYTHONPATH="$research/../.." python3 -B -m vault_evidence.light_rules "$contract"
ls -l "$contract/artifacts"
ZENO_FRESH="$(fresh_artifacts "$contract/artifacts")"
export ZENO_FRESH
for table in today next; do
  echo "GAS with the table of $table"
  [[ "$table" == today ]] || export INPUT_GAS=2000000
  ZENO_EXEC="$work/zeno-exec-$table" cargo test --lib --locked --package btc_vault_light -- \
    --nocapture --test-threads=1 ${ignored[@]+"${ignored[@]}"}
done
