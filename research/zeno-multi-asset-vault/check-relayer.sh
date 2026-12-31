#!/usr/bin/env bash
# Copies the devnet flows of both vaults, their relayers and the owner's two
# programs into a checkout of the zeno-devnet that upstream.sh pins,
# <work-dir>/devnet, installs the devnet's packages, type-checks them all and
# runs the programs' tests, without starting a devnet. Every pull request
# runs it, and run-spv-devnet.sh runs the flow in the same checkout.
# Usage: check-relayer.sh <work-dir>
set -euo pipefail

mkdir -p "${1:?usage: check-relayer.sh <work-dir>}"
work="$(cd "$1" && pwd)"
spv="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$spv/upstream.sh"
devnet="$work/devnet"

# npm builds two packages from their sources at once, and one of them needs the other and builds it once more. Where the
# memory does not do for that, Linux ends a program to make room, and that may be a node on the same machine.
if [[ -r /proc/meminfo ]]; then
  free="$(awk '/^(MemAvailable|SwapFree):/ {kib += $2} END {print int(kib / 1024)}' /proc/meminfo)"
  if ((free < 2560)); then
    echo "The install takes 2560 MiB of memory, and this machine has $free free with its swap. Give it more swap" \
      "for as long as that takes, or install the programs on another machine of the same kind and copy them." >&2
    exit 1
  fi
fi

# Whoever has turned the packages' scripts off decides about it.
if [[ "$(npm config get ignore-scripts)" == true ]]; then
  echo "npm's configuration has ignore-scripts, and Zeno's two packages build themselves with a script when they are" \
    "installed. To let them, start this command again with NPM_CONFIG_IGNORE_SCRIPTS=false before it." >&2
  exit 1
fi

fetch_source "$devnet" https://github.com/Zeno-L2/zeno-devnet.git "$DEVNET_SHA"
# The devnet runs the sources that the vault is built and tested with.
for commit in "$NODE_SHA" "$EXECUTOR_SHA" "$SDK_SHA"; do
  grep -q " $commit\$" "$devnet/sources.txt"
done
cp "$spv/spv-devnet.ts" "$devnet/flows/spv-vault-devnet.ts"
cp "$spv/light-devnet.ts" "$devnet/flows/light-vault-devnet.ts"
cp "$spv/light-signet.ts" "$devnet/flows/light-vault-signet.ts"
cp "$spv/light-mainnet.ts" "$devnet/flows/light-vault-mainnet.ts"
cp "$spv/light-flow.ts" "$spv/light-service.ts" "$spv/light-link.ts" "$spv/light-link.test.ts" "$devnet/flows/"
cp "$spv/light-account.test.ts" "$spv/light-relayer.ts" "$spv/light-relayer.test.ts" "$spv/light-relayer-service.ts" "$devnet/flows/"
cp "$spv/light-rules.ts" "$spv/light-rules.test.ts" "$spv/light-owner.ts" "$spv/light-owner.test.ts" "$spv/light-deposit.ts" "$spv/light-refund.ts" \
  "$spv/light-release.ts" "$spv/light-status.ts" "$spv/light-deploy.ts" "$spv/light-deploy.test.ts" "$devnet/flows/"
# A test reads the configuration that this page shows.
cp "$spv/contract-light-client/README.md" "$devnet/flows/light-relayer.md"
cp "$spv/vault-key.ts" "$spv/vault-key.test.ts" "$spv/vault-receive.ts" "$spv/vault-receive.test.ts" \
  "$spv/vault-withdraw.ts" "$spv/vault-withdraw.test.ts" "$devnet/flows/"
cp "$spv/random-draws.ts" "$spv/spv-account.ts" "$spv/spv-account.test.ts" "$spv/spv-client.ts" \
  "$spv/spv-relayer.ts" "$spv/spv-relayer.test.ts" \
  "$spv/spv-relayer-service.ts" "$spv/spv-relayer-service.test.ts" \
  "$spv/spv-owner.ts" "$spv/spv-owner.test.ts" "$spv/spv-deposit.ts" "$spv/spv-deposit.test.ts" \
  "$spv/spv-refund.ts" "$spv/spv-refund.test.ts" "$devnet/flows/"

cd "$devnet"
# The programs run with a package that only developers need elsewhere, and NODE_ENV=production would leave that out.
within 1h npm ci --no-audit --no-fund --include=dev
within 30m npm run typecheck
within 30m npm exec --offline -- tsx --test flows/spv-relayer.test.ts flows/spv-relayer-service.test.ts \
  flows/light-relayer.test.ts flows/light-link.test.ts flows/light-owner.test.ts flows/light-deploy.test.ts \
  flows/light-rules.test.ts flows/light-account.test.ts \
  flows/spv-owner.test.ts \
  flows/spv-deposit.test.ts flows/spv-refund.test.ts flows/spv-account.test.ts flows/vault-key.test.ts \
  flows/vault-receive.test.ts flows/vault-withdraw.test.ts
