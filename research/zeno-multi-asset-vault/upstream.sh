# Sourced by the scripts that build, test and relay the SPV-checked vault: the
# Zeno sources that they use, and how to fetch and build them. The release
# workflow's other modes keep the older sources of their recorded runs.

SDK_SHA=af3ca6a3cd6e9c1fd10d7f00f9b64d12e862adff
EXECUTOR_SHA=f229340d6544e69a1fd94a090ba32579f9bf1d2f
# The commit that the executor's go.mod names.
NODE_SHA=1622f4339e3aa6729714234dab002cdc5d946d0c
# Its sources.txt names the three above.
DEVNET_SHA=ffe87b4ec856555fd342afb264598480bea71b1b

# within <time> <command> ...: ends a command that hangs, and says so. A small machine needs many times as long as a large one,
# so the time only has to be shorter than anybody would wait. macOS comes without `timeout`.
within() {
  local time="$1" status=0
  shift
  if command -v timeout > /dev/null; then timeout "$time" "$@" || status=$?; else "$@" || status=$?; fi
  [[ $status != 124 ]] || echo "It took longer than $time: $*" >&2
  return "$status"
}

# fetch_source <dir> <repository> <commit>
fetch_source() {
  [[ -d "$1/.git" ]] && [[ "$(git -C "$1" rev-parse HEAD)" == "$3" ]] && return
  rm -rf "$1"
  mkdir -p "$(dirname "$1")"
  git init --quiet "$1"
  within 15m git -C "$1" fetch --quiet --depth 1 "$2" "$3"
  git -C "$1" checkout --quiet --detach FETCH_HEAD
  test "$(git -C "$1" rev-parse HEAD)" = "$3"
}

# fetch_zeno <work-dir>: the node, the executor and the SDK.
fetch_zeno() {
  fetch_source "$1/zenon-network/go-zenon" https://github.com/digitalSloth/go-zenon.git "$NODE_SHA"
  fetch_source "$1/zeno/zeno-executor" https://github.com/Zeno-L2/zeno-executor.git "$EXECUTOR_SHA"
  fetch_source "$1/sdk" https://github.com/Zeno-L2/zeno-contract-sdk-rs.git "$SDK_SHA"
}

# build_zeno_exec <work-dir>: <work-dir>/zeno-exec from the executor there.
build_zeno_exec() (
  cd "$1/zeno/zeno-executor"
  test "$(sh scripts/check-go-zenon.sh --pin)" = "$NODE_SHA"
  GOTOOLCHAIN=local GOWORK=off within 1h go build \
    -mod=readonly -trimpath -o "$1/zeno-exec" ./cmd/zeno-exec
)

# fresh_artifacts <artifacts-dir>: what zeno-testing's ZENO_FRESH lists, each
# artifact's name with its code hash, which `cargo zeno test` would set.
fresh_artifacts() {
  python3 -B - "$1" <<'PY'
import json
from pathlib import Path
import sys

SUFFIX = ".hashes.json"
paths = sorted(Path(sys.argv[1]).glob(f"*{SUFFIX}"))
if not paths:
    raise SystemExit(f"No artifact in {sys.argv[1]}")
print(",".join(f"{path.name.removesuffix(SUFFIX)}={json.loads(path.read_text(encoding='utf-8'))['code_hash']}"
               for path in paths))
PY
}
