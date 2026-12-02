#!/usr/bin/env bash
set -euo pipefail
umask 077

test "${GITHUB_ACTIONS:-}" = true
test "$(uname -s)" = Linux
work="$1"
test "$(df -PB1 "$work" | awk 'NR == 2 { print $4 }')" -ge "$((21 * 1024 * 1024 * 1024))"
recorded="$work/recorded"
(
  cd "$recorded"
  sha256sum --check --strict capture.sha256
)

research="$GITHUB_WORKSPACE/research"
source "$research/zeno-payable-statement/sources.sh"
export DEVNET_BIND_ADDRESS=127.0.0.1
export GOMODCACHE="$work/go-modules" GOCACHE="$work/go-build"
checkout_capture_sources "$work"
build_capture_witness "$work" "$research"

compose=(docker compose -p zeno-devnet -f "$work/zenon-network/go-zenon/docker-compose.yml")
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
