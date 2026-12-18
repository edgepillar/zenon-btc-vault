#!/usr/bin/env bash
# Type-checks the standing relayer against the pinned devnet's packages and
# runs its tests, without starting a devnet. The release workflow runs the
# same checks before its devnet flow; this script lets every pull request run
# them. Usage: check-relayer.sh <work-dir>, with DEVNET_SHA set.
set -euo pipefail

work="${1:?usage: check-relayer.sh <work-dir>}"
: "${DEVNET_SHA:?DEVNET_SHA must name the pinned zeno-devnet commit}"
spv="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
research="$(dirname "$spv")"
devnet="$work/devnet"

git init --quiet "$devnet"
timeout 120s git -C "$devnet" fetch --quiet --depth 1 https://github.com/Zeno-L2/zeno-devnet.git "$DEVNET_SHA"
git -C "$devnet" checkout --quiet --detach FETCH_HEAD
test "$(git -C "$devnet" rev-parse HEAD)" = "$DEVNET_SHA"

# The same flows as the release workflow, so the type check covers them all.
cp "$spv/capture.ts" "$devnet/flows/multi-asset-capture.ts"
cp "$spv/spv-devnet.ts" "$devnet/flows/spv-vault-devnet.ts"
cp "$spv/spv-relayer.ts" "$spv/spv-relayer.test.ts" "$devnet/flows/"
cp "$spv/spv-relayer-service.ts" "$spv/spv-relayer-service.test.ts" "$devnet/flows/"
cp "$research/zeno-withdrawal/batch-proof.ts" "$devnet/flows/"
cp "$research/zeno-validity-devnet/submit.ts" "$devnet/flows/validity-submit.ts"

cd "$devnet"
timeout 8m npm ci --no-audit --no-fund
timeout 2m npm run typecheck
timeout 2m npm exec --offline -- tsx --test flows/spv-relayer.test.ts flows/spv-relayer-service.test.ts
