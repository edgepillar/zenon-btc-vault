#!/usr/bin/env bash
# Verify the proposal and acceptance rules against the pinned node.
# The `settlement` job of zeno-checks.yml runs this with the job's environment.
set -eo pipefail

umask 077
work="$(mktemp -d "$RUNNER_TEMP/zeno-settlement-checks.XXXXXX")"
test "$(df -PB1 "$work" | awk 'NR == 2 { print $4 }')" -ge "$((13 * 1024 * 1024 * 1024))"
node="$work/node"
git init --quiet "$node"
timeout 120s git -C "$node" fetch --quiet --depth 1 https://github.com/digitalSloth/go-zenon.git "$NODE_SHA"
git -C "$node" checkout --quiet --detach FETCH_HEAD
test "$(git -C "$node" rev-parse HEAD)" = "$NODE_SHA"
recorded="$GITHUB_WORKSPACE/research/zeno-settlement-proof/groth16-fixture.json"
printf '%s  %s\n' "$(cat "${recorded%.json}.sha256")" "$recorded" | sha256sum --check --strict
vector="$GITHUB_WORKSPACE/research/zeno-native-checkpoint/fixture"
(cd "$vector" && sha256sum --check --strict checksums.sha256)
export VAULT_RECORDED_GROTH16="$recorded"
export VAULT_PROPOSAL_WITNESS="$vector/proposal.json"
export VAULT_PROPOSAL_JOURNAL="$(jq -er '.journal' "$vector/statement.json")"
export VAULT_PROPOSAL_CHAIN_END="$(jq -er '.chainEnd' "$vector/statement.json")"
python3 -B research/zeno-settlement-proof/prepare-node.py "$node" \
  "$(jq -er '.guestKey' "$recorded")" "$(jq -er '.guestKey' "$vector/fixture.json")"
cd "$node"
timeout 14m go test -mod=mod -tags devnet -count=1 -v \
  -run '^(TestVaultValidity.*|TestAcceptBatch_.*|TestSubmitBatchValidateSendBlock)$' \
  ./vm/embedded ./vm/embedded/implementation
