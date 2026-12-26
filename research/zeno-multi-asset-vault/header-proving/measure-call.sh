#!/usr/bin/env bash
# Measures what it costs to prove calls of the vault on a light client. The
# pinned executor, with the starting values of Zeno's next gas table, runs the
# contract's cost test and writes each call down. A guest in the SP1 release that
# Zeno's own measurements used then runs the calls again, in the interpreter that
# Zeno has chosen and on a proven state. With PROVE=<name> it also proves that
# call, which takes a machine with 16 GB some minutes.
# Usage: measure-call.sh <work-dir> <name of a call>...
set -euo pipefail

mkdir -p "${1:?usage: measure-call.sh <work-dir> <name of a call>...}"
work="$(cd "$1" && pwd)"
shift
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
research="$(dirname "$here")"
harness="$research/contract-light-client/harness"
bash "$research/contract-light-client/check.sh" "$work"

source "$research/upstream.sh"
executor="$work/zeno/zeno-executor"
python3 -B "$harness/next_gas_table.py" "$executor"
python3 -B "$harness/record_calls.py" "$executor"
build_zeno_exec "$work"
mv "$work/zeno-exec" "$work/zeno-exec-record"
mkdir "$work/calls"
(
  cd "$work/sdk"
  ZENO_FRESH="$(fresh_artifacts examples/btc_vault_light/artifacts)"
  export ZENO_FRESH ZENO_RECORD="$work/calls" ZENO_EXEC="$work/zeno-exec-record" INPUT_GAS=2000000
  cargo test --lib --locked --package btc_vault_light -- --nocapture --test-threads=1 what_each_call_costs
) | tee "$work/calls.log"

source "$here/sp1.sh"
CALLS="$work/calls" CARGO_TARGET_DIR="$work/call-target" cargo +1.96.0 test --release --locked \
  --manifest-path "$here/call/Cargo.toml" --features recorded -- --include-ignored
# What the interpreter does in each call, counted by a changed copy of it.
wasmi=("${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/wasmi-2.0.6)
mkdir -p "$work/steps/header-proving"
cp -R "${wasmi[0]}" "$work/steps/wasmi"
cp -R "$here/call" "$work/steps/header-proving"
cp -R "$research/state-tree" "$work/steps"
python3 -B "$here/count_steps.py" "$work/steps/wasmi"
CARGO_TARGET_DIR="$work/call-target" cargo +1.96.0 run --release --config "patch.crates-io.wasmi.path='$work/steps/wasmi'" \
  --manifest-path "$work/steps/header-proving/call/Cargo.toml" --features steps --bin steps -- \
  "$work/calls" "$work/calls.log" "$@"
# The interpreter needs its crates optimized as one.
export CARGO_PROFILE_RELEASE_LTO=fat CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1
build_guest call-guest
unset CARGO_PROFILE_RELEASE_LTO CARGO_PROFILE_RELEASE_CODEGEN_UNITS
run call-host -- "$work/call-guest" "$work/calls" "$work/calls.log" "$@"
