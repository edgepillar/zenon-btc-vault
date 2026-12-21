#!/usr/bin/env bash
# Copies this repository's flows into a checkout of the pinned zeno-devnet,
# installs its packages, type-checks every flow against them and runs the
# relayer's tests. The release workflow runs it before its devnet flow, and
# check-relayer.sh runs it for every pull request, so both check the same
# files. Usage: stage-flows.sh <devnet-dir>.
set -euo pipefail

devnet="${1:?usage: stage-flows.sh <devnet-dir>}"
spv="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
research="$(dirname "$spv")"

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
