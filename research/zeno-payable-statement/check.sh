#!/usr/bin/env bash
set -euo pipefail
umask 077

test "${GITHUB_ACTIONS:-}" = true
test "$(uname -s)" = Linux
mode="${1:-all}"
case "$mode" in
  all|settlement) ;;
  *) exit 2 ;;
esac
work="$(mktemp -d "$RUNNER_TEMP/payable-statement.XXXXXX")"
test "$(df -PB1 "$work" | awk 'NR == 2 { print $4 }')" -ge "$((13 * 1024 * 1024 * 1024))"

research="$GITHUB_WORKSPACE/research"
source="$research/zeno-payable-statement"
source "$source/sources.sh"
node="$work/zenon-network/go-zenon"
executor="$work/zeno/zeno-executor"
export GOMODCACHE="$work/go-modules" GOCACHE="$work/go-build"
checkout_capture_sources "$work"

export VAULT_RECORDED_GROTH16="$research/zeno-settlement-proof/groth16-fixture.json"
printf '%s  %s\n' "$(cat "${VAULT_RECORDED_GROTH16%.json}.sha256")" "$VAULT_RECORDED_GROTH16" | sha256sum --check --strict
legacy="$research/zeno-native-checkpoint/fixture"
(cd "$legacy" && sha256sum --check --strict checksums.sha256)
export VAULT_PROPOSAL_WITNESS="$legacy/proposal.json"
VAULT_PROPOSAL_JOURNAL="$(jq -er '.journal' "$legacy/statement.json")"
VAULT_PROPOSAL_CHAIN_END="$(jq -er '.chainEnd' "$legacy/statement.json")"
export VAULT_PROPOSAL_JOURNAL VAULT_PROPOSAL_CHAIN_END
python3 -B "$research/zeno-settlement-proof/prepare-node.py" "$node" \
  "$(jq -er '.guestKey' "$VAULT_RECORDED_GROTH16")" \
  0x00c06ba6d395193064d37dc4532633650cea85727adc972bf767575b88ee87da --payable
mkdir "$executor/cmd/vault-payable-conformance"
cp "$source/executor/"*.go "$executor/cmd/vault-payable-conformance/"
cp "$research/zeno-validity-statement/proposal.go" "$research/zeno-batch-proof/batch-witness.go" \
  "$executor/cmd/vault-payable-conformance/"

export VAULT_PAYABLE_VECTORS="$work/vectors.json"
(
  cd "$executor"
  timeout 5m go test -mod=readonly -count=1 -v -run '^TestPayableExecutor$' ./cmd/vault-payable-conformance
)
if [[ "$mode" = all ]]; then
  build_vault "$work"
  export VAULT_PAYABLE_WASM="$work/sdk/examples/multi_asset_vault/artifacts/multi_asset_vault"
  export VAULT_PAYABLE_WITNESS="$work/payable-wasm-witness.json"
  (
    cd "$executor"
    timeout 5m go test -mod=readonly -count=1 -v -run '^TestTwoVaultWasmReplay$' ./cmd/vault-payable-conformance
  )
fi
# The executor uses this local node module. Finish its read-only builds before
# the node tests resolve the devnet verifier dependencies with -mod=mod.
(
  cd "$node"
  timeout 10m go test -mod=mod -tags devnet -count=1 -v \
    -run '^(TestPayableSettlement|TestVaultValidity.*|TestAcceptBatch_.*|TestSubmitBatchValidateSendBlock)$' \
    ./vm/embedded ./vm/embedded/implementation
)
if [[ "$mode" = all ]]; then
  printf 'PAYABLE_WASM_WITNESS=%s\n' "$VAULT_PAYABLE_WITNESS" >> "$GITHUB_ENV"
fi
