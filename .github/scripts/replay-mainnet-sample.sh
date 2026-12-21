#!/usr/bin/env bash
# Replay the recorded mainnet sample against pinned SPV source.
# The `evidence` job of zeno-checks.yml runs this with the job's environment.
set -eo pipefail

umask 077
work="$(mktemp -d "$RUNNER_TEMP/vault-mainnet-replay.XXXXXX")"
spv="$work/spv"
git init --quiet "$spv"
timeout 120s git -C "$spv" fetch --quiet --depth 1 https://github.com/edgepillar/zenon-spv.git "$SPV_SHA"
git -C "$spv" checkout --quiet --detach FETCH_HEAD
test "$(git -C "$spv" rev-parse HEAD)" = "$SPV_SHA"
mkdir "$spv/tools/vault-mainnet-observation"
cp research/mainnet-readiness/*.go "$spv/tools/vault-mainnet-observation/"
evidence="$GITHUB_WORKSPACE/research/mainnet-readiness"
cd "$spv"
timeout 3m go test -mod=readonly -count=1 -v ./tools/vault-mainnet-observation
timeout 90s go build -mod=readonly -trimpath -o "$work/observe" ./tools/vault-mainnet-observation
timeout 30s "$work/observe" replay "$evidence/evidence.json" "$(cat "$evidence/evidence.sha256")"
