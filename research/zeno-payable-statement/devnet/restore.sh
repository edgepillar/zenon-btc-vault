#!/usr/bin/env bash
set -euo pipefail
umask 077

test "${GITHUB_ACTIONS:-}" = true
test "$(uname -s)" = Linux
work="$1"
submit_mode="${PAYABLE_SUBMIT_MODE:-}"
case "$submit_mode" in
  ""|preflight-payable|submit-payable) ;;
  *) exit 2 ;;
esac
test "$(df -PB1 "$work" | awk 'NR == 2 { print $4 }')" -ge "$((21 * 1024 * 1024 * 1024))"
recorded="$work/recorded"
if [[ "$submit_mode" = submit-payable ]]; then
  test -s "$recorded/fixture.json"
fi
(
  cd "$recorded"
  sha256sum --check --strict capture.sha256
)

research="$GITHUB_WORKSPACE/research"
source_dir="$research/zeno-payable-statement"
source "$source_dir/sources.sh"
export DEVNET_BIND_ADDRESS=127.0.0.1 ZENO_DEVNET_SRC="$work"
export GOMODCACHE="$work/go-modules" GOCACHE="$work/go-build"
node="$work/zenon-network/go-zenon"
checkout_capture_sources "$work"
if [[ "${PAYABLE_NATIVE_PREFLIGHT:-false}" = true ]]; then
  recorded_proof="$research/zeno-settlement-proof/groth16-fixture.json"
  printf '%s  %s\n' "$(cat "${recorded_proof%.json}.sha256")" "$recorded_proof" | sha256sum --check --strict
  python3 -B "$research/zeno-settlement-proof/prepare-node.py" "$node" \
    "$(jq -er '.guestKey' "$recorded_proof")" \
    0x00c06ba6d395193064d37dc4532633650cea85727adc972bf767575b88ee87da --payable
  cp "$source_dir/devnet/native-implementation.go" "$node/vm/embedded/implementation/vault_payable_checkpoint_devnet.go"
  cp "$source_dir/devnet/native-rpc.go" "$node/rpc/api/vault_payable_checkpoint_devnet.go"
fi
if [[ "$submit_mode" = submit-payable ]]; then
  native_checkpoint="$research/zeno-native-checkpoint"
  cp "$native_checkpoint/native_checkpoint_devnet.go" "$node/rpc/api/"
  GOPROXY=off GOSUMDB=off timeout 3m go build -trimpath -o "$work/verify-signatures" "$native_checkpoint/verify-signatures.go"
fi
build_capture_witness "$work" "$research"
if [[ "${PAYABLE_NATIVE_PREFLIGHT:-false}" = true ]]; then
  (cd "$node" && timeout 8m go mod tidy -go=1.23.0)
fi
if [[ -n "$submit_mode" ]]; then
  test "${PAYABLE_NATIVE_PREFLIGHT:-false}" = true
  devnet="$work/devnet"
  checkout "$devnet" https://github.com/Zeno-L2/zeno-devnet.git cf1c9c0e0f0ca3b257bdbd019c5589c2c27f748f
  cp "$research/zeno-validity-devnet/submit.ts" "$devnet/flows/validity-submit.ts"
  (
    cd "$devnet"
    timeout 8m npm ci --no-audit --no-fund
    timeout 2m npm run typecheck
  )
fi

compose=(docker compose -p zeno-devnet -f "$node/docker-compose.yml")
nodes=(pillar pillar2 pillar3 observer rpc)
stop_owned_devnet() {
  local result=$?
  trap - EXIT
  timeout 90s "${compose[@]}" down --timeout 45 || result=1
  exit "$result"
}
trap stop_owned_devnet EXIT
timeout 12m "${compose[@]}" build pillar
timeout 2m "${compose[@]}" create --no-build "${nodes[@]}"
sudo timeout 3m python3 -B "$research/zeno-validity-devnet/checkpoint.py" restore "$recorded/checkpoint.tar"
timeout 4m "${compose[@]}" up -d --no-build --pull never "${nodes[@]}"
timeout 10m python3 -B "$research/zeno-withdrawal/bootstrap.py"
if [[ "${PAYABLE_NATIVE_PREFLIGHT:-false}" = true ]]; then
  timeout 40s python3 -B "$source_dir/devnet/check-native.py" "$recorded" "$recorded/native.json"
fi

replay="$work/replay"
mkdir "$replay"
cp "$recorded/pending.json" "$replay/"
timeout 120s "$work/capture-witness" "$replay"
for name in proposal.json statement.json assigned-inputs.json; do
  cmp "$recorded/$name" "$replay/$name"
done
cd "$replay"
printf 'PAYABLE_RESTORED proposal, statement and assigned proofs match\n'
sha256sum proposal.json statement.json assigned-inputs.json
if [[ "$submit_mode" = submit-payable ||
      ( "$submit_mode" = preflight-payable && -n "${PAYABLE_REGISTRATION_SHA256:-}" ) ]]; then
  (
    cd "$GITHUB_WORKSPACE"
    timeout 90s "$work/capture-witness" --authorizations "$recorded"
    timeout 30s python3 -B -m vault_evidence.payable_authorizations "$recorded"
    if [[ -n "${PAYABLE_REGISTRATION_SHA256:-}" ]]; then
      [[ "$PAYABLE_REGISTRATION_SHA256" =~ ^[0-9a-f]{64}$ ]]
      timeout 20s python3 -B -m vault_evidence.payable_registration "$work"
      printf '%s  %s\n' "$PAYABLE_REGISTRATION_SHA256" "$recorded/bitcoin-registration.json" |
        sha256sum --check --strict
    fi
  )
fi
if [[ -n "$submit_mode" ]]; then
  submit_timeout=5m
  if [[ "$submit_mode" = submit-payable ]]; then
    submit_timeout=18m
  fi
  (
    cd "$devnet"
    timeout "$submit_timeout" npm exec --offline -- tsx flows/validity-submit.ts "$submit_mode" "$recorded"
  )
fi
if [[ "$submit_mode" = submit-payable ]]; then
  cd "$GITHUB_WORKSPACE"
  timeout 10m python3 -B -m vault_evidence.native_checkpoint "$recorded" --payable "$work/verify-signatures"
fi
