#!/usr/bin/env bash
# Type-checks the standing relayer against the pinned devnet's packages and
# runs its tests, without starting a devnet. The release workflow runs the
# same checks before its devnet flow; this script lets every pull request run
# them. Usage: check-relayer.sh <work-dir>, with DEVNET_SHA set.
set -euo pipefail

work="${1:?usage: check-relayer.sh <work-dir>}"
: "${DEVNET_SHA:?DEVNET_SHA must name the pinned zeno-devnet commit}"
spv="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
devnet="$work/devnet"

git init --quiet "$devnet"
timeout 120s git -C "$devnet" fetch --quiet --depth 1 https://github.com/Zeno-L2/zeno-devnet.git "$DEVNET_SHA"
git -C "$devnet" checkout --quiet --detach FETCH_HEAD
test "$(git -C "$devnet" rev-parse HEAD)" = "$DEVNET_SHA"

bash "$spv/stage-flows.sh" "$devnet"
