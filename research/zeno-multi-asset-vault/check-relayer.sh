#!/usr/bin/env bash
# Copies the vault's devnet flow and its standing relayer into a checkout of
# the zeno-devnet that upstream.sh pins, <work-dir>/devnet, installs the
# devnet's packages, type-checks the flow and the relayer against them and
# runs the relayer's tests, without starting a devnet. Every pull request
# runs it, and run-spv-devnet.sh runs the flow in the same checkout.
# Usage: check-relayer.sh <work-dir>
set -euo pipefail

mkdir -p "${1:?usage: check-relayer.sh <work-dir>}"
work="$(cd "$1" && pwd)"
spv="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$spv/upstream.sh"
devnet="$work/devnet"

fetch_source "$devnet" https://github.com/Zeno-L2/zeno-devnet.git "$DEVNET_SHA"
# The devnet runs the sources that the vault is built and tested with.
for commit in "$NODE_SHA" "$EXECUTOR_SHA" "$SDK_SHA"; do
  grep -q " $commit\$" "$devnet/sources.txt"
done
cp "$spv/spv-devnet.ts" "$devnet/flows/spv-vault-devnet.ts"
cp "$spv/spv-relayer.ts" "$spv/spv-relayer.test.ts" \
  "$spv/spv-relayer-service.ts" "$spv/spv-relayer-service.test.ts" "$devnet/flows/"

cd "$devnet"
timeout 8m npm ci --no-audit --no-fund
timeout 2m npm run typecheck
timeout 2m npm exec --offline -- tsx --test flows/spv-relayer.test.ts flows/spv-relayer-service.test.ts
