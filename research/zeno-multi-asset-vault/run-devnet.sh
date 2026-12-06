#!/usr/bin/env bash
set -euo pipefail
umask 077

work="$1"
profile="${2:-multi-asset-handoff}"
case "$profile" in
  multi-asset-handoff|multi-asset-payable-capture|multi-asset-payable-restore|multi-asset-payable-preflight|multi-asset-payable-submit) ;;
  *) exit 2 ;;
esac
repo="$(pwd -P)"
test "${GITHUB_ACTIONS:-}" = true
test "$(uname -s)" = Linux
test "$(df -PB1 "$work" | awk 'NR == 2 { print $4 }')" -ge "$((21 * 1024 * 1024 * 1024))"

export ZENO_DEVNET_SRC="$work"
export DEVNET_BIND_ADDRESS=127.0.0.1
node="$work/zenon-network/go-zenon"
# The ingress node can be behind the transport switch when all of its seeders
# have already moved to libp2p. Use the pinned node's late-join setting here.
jq -e 'select(.Net.P2PBackend == null and (.Net.BootstrapPeers | length) == 3)
       | .Net.P2PBackend = "libp2p"' "$node/docker/devnet/rpc/config.json" > "$work/rpc-libp2p.json"
cat > "$work/rpc-compose.yml" <<'YAML'
services:
  rpc:
    volumes:
      - "${ZENO_DEVNET_SRC:?}/rpc-libp2p.json:/devnet/rpc/config.json:ro"
YAML
compose=(docker compose -p zeno-devnet -f "$node/docker-compose.yml" -f "$work/rpc-compose.yml")

devnet_command() (
  local limit="$1"
  shift
  cd "$work/devnet"
  timeout "$limit" npm exec --offline -- tsx "$@"
)

stop_owned_devnet() {
  local result=$?
  trap - EXIT
  devnet_command 90s flows/validity-submit.ts stop-devnet || result=1
  exit "$result"
}

artifact="$work/sdk/examples/multi_asset_vault/artifacts/multi_asset_vault"
if [[ "$profile" == multi-asset-payable-restore || "$profile" == multi-asset-payable-preflight || "$profile" == multi-asset-payable-submit ]]; then
  capture="$work/capture"
  test -s "$capture/checkpoint.tar"
  if [[ "$profile" == multi-asset-payable-submit ]]; then
    [[ "${VAULT_FIXTURE_SHA256:?expected a selected proof fixture digest}" =~ ^[0-9a-f]{64}$ ]]
    printf '%s  %s\n' "$VAULT_FIXTURE_SHA256" "$work/groth16/fixture.json" | sha256sum --check --strict
  fi
  if [[ "$profile" != multi-asset-payable-restore ]]; then
    guest_pin="$repo/research/zeno-multi-asset-vault/payable/ziren/qualified-guest.json"
    recorded_key="$(jq -er .guestKey research/zeno-settlement-proof/groth16-fixture.json)"
    guest_key="$(jq -er .guestKey "$guest_pin")"
    python3 -B research/zeno-settlement-proof/prepare-node.py "$node" "$recorded_key" "$guest_key" --payable
    (
      cd "$node"
      timeout 6m go mod tidy -go=1.23.0
      export VAULT_PAYABLE_WITNESS="$capture/proposal.json"
      export VAULT_RECORDED_FIXTURE="$repo/research/zeno-settlement-proof/groth16-fixture.json"
      export VAULT_PAYABLE_JOURNAL="$(jq -er .journal "$guest_pin")"
      if [[ "$profile" == multi-asset-payable-submit ]]; then
        export VAULT_PAYABLE_FIXTURE="$work/groth16/fixture.json"
      fi
      timeout 5m go test -mod=readonly -tags devnet -v \
        -run '^TestVaultPayable(RequiresProofAtCapturedBatch|RefusesRecordedProof|Groth16BindsJournal)$' ./vm/embedded/implementation
    )
  fi
  nodes=(pillar pillar2 pillar3 observer rpc)
  trap 'result=$?; timeout 90s "${compose[@]}" down --timeout 45 || result=1; exit "$result"' EXIT
  timeout 12m "${compose[@]}" build pillar
  timeout 2m "${compose[@]}" create --no-build "${nodes[@]}"
  sudo timeout 3m python3 -B research/zeno-validity-devnet/checkpoint.py restore "$capture/checkpoint.tar"
  timeout 4m "${compose[@]}" up -d --no-build --pull never "${nodes[@]}"
  timeout 10m python3 -B research/zeno-withdrawal/bootstrap.py

  if [[ "$profile" != multi-asset-payable-restore ]]; then
    timeout 3m python3 -B -m vault_evidence.payable_preflight "$work"
    if [[ "$profile" == multi-asset-payable-submit ]]; then
      devnet_command 18m flows/validity-submit.ts submit-payable "$work" "$guest_pin" "$VAULT_FIXTURE_SHA256"
      python3 -B -m vault_evidence.payable_groth16 receipt "$work"
    else
      devnet_command 5m flows/validity-submit.ts preflight-payable "$work" "$guest_pin"
    fi
    exit
  fi

  replay="$work/replayed"
  mkdir -m 0700 "$replay"
  cp "$capture/pending.json" "$replay/"
  timeout 2m "$work/capture-witness" "$replay" "$artifact.wasm"
  for name in proposal.json assigned-inputs.json statement.json; do
    cmp "$capture/$name" "$replay/$name"
  done
  printf '%s\n' 'VAULT_PAYABLE_RESTORE_VERIFIED proposal, assigned proofs and journal match the original capture'
  exit
fi

bash .github/scripts/install-bitcoind.sh "$work"
(
  export CARGO_HOME="$work/spv-cargo" CARGO_TARGET_DIR="$work/spv-target"
  rustup toolchain install 1.96.0 --profile minimal
  timeout 4m cargo +1.96.0 build --locked --manifest-path research/phase-a-bitcoin-spv/Cargo.toml
)

trap stop_owned_devnet EXIT
timeout 12m "${compose[@]}" build pillar
devnet_command 15m flows/validity-submit.ts build-executor
timeout 4m "${compose[@]}" up -d --no-build --pull never pillar pillar2 pillar3 observer rpc
timeout 10m python3 -B research/zeno-withdrawal/bootstrap.py
timeout 10s "${compose[@]}" exec -T rpc cat /root/.znn/config.json |
  jq -e '.Net.P2PBackend == "libp2p"' >/dev/null
printf '%s\n' 'The isolated RPC node caught up using libp2p.'
devnet_command 14m src/cli.ts configure
devnet_command 4m flows/validity-submit.ts start-executor

ready=0
for ((attempt = 0; attempt < 90; attempt++)); do
  reply="$(curl -fsS --max-time 4 --max-filesize 16384 -H 'Content-Type: application/json' \
    -d '{"jsonrpc":"2.0","id":1,"method":"zeno_getHead","params":[1]}' http://127.0.0.1:35999 || true)"
  if jq -e '.result.status == "OK"' >/dev/null <<<"$reply"; then
    ready=1
    break
  fi
  sleep 2
done
test "$ready" = 1

if [[ "$profile" == multi-asset-payable-capture ]]; then
  devnet_command 28m flows/multi-asset-capture.ts "$artifact" "$work" "$repo" "$profile"
  timeout 2m "$work/capture-witness" "$work" "$artifact.wasm"
  timeout 4m "${compose[@]}" stop --timeout 45 pillar pillar2 pillar3 observer rpc
  sudo timeout 3m python3 -B research/zeno-validity-devnet/checkpoint.py save "$work/checkpoint.tar"
  sudo chown --reference="$work" "$work/checkpoint.tar"
  chmod 0600 "$work/checkpoint.tar"
  (
    cd "$work"
    sha256sum pending.json assigned-inputs.json proposal.json statement.json checkpoint.tar \
      bitcoin-handoff.json bitcoin-blocks.json registrations.json targets.json verified-funding.json > capture.sha256
    cat capture.sha256
  )
  exit
fi
# The approval batch finalizes separately, then the L1 receive and receipt trackers settle.
devnet_command 70m flows/multi-asset-capture.ts "$artifact" "$work" "$repo" "$profile"
