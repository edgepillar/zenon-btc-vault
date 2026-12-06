#!/usr/bin/env bash
set -euo pipefail

cd "$MULTI_ASSET_WORK/devnet"
cp "$GITHUB_WORKSPACE/research/zeno-multi-asset-vault/capture.ts" flows/multi-asset-capture.ts
cp "$GITHUB_WORKSPACE/research/zeno-withdrawal/batch-proof.ts" flows/
cp "$GITHUB_WORKSPACE/research/zeno-validity-devnet/submit.ts" flows/validity-submit.ts
chmod 0644 config/gateway.json
timeout 8m npm ci --no-audit --no-fund
timeout 2m npm run typecheck
