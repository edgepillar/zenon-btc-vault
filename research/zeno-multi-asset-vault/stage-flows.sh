#!/usr/bin/env bash
# Copies the registrar-backed vault's flows into a checkout of the zeno-devnet
# that the release workflow pins, installs its packages and type-checks every
# flow against them. The SPV-checked vault runs on a newer devnet, which
# check-relayer.sh stages. Usage: stage-flows.sh <devnet-dir>.
set -euo pipefail

devnet="${1:?usage: stage-flows.sh <devnet-dir>}"
vault="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
research="$(dirname "$vault")"

cp "$vault/capture.ts" "$devnet/flows/multi-asset-capture.ts"
cp "$research/zeno-withdrawal/batch-proof.ts" "$devnet/flows/"
cp "$research/zeno-validity-devnet/submit.ts" "$devnet/flows/validity-submit.ts"

cd "$devnet"
timeout 8m npm ci --no-audit --no-fund
timeout 2m npm run typecheck
