#!/usr/bin/env bash
# Build the pinned release verifiers and install Bitcoin Core regtest.
# The `cutoff` job of research-replays.yml runs this with the job's environment.
set -eo pipefail

umask 077
work="$PAYABLE_RESTORE"
export GOCACHE="$work/go-cache" GOMODCACHE="$work/modules"
test "$(git -C retained-prover rev-parse HEAD)" = "$PROVER_REVISION"
test "$(git -C retained-handoff rev-parse HEAD)" = "$HANDOFF_REVISION"
(
  cd retained-prover/research/authorization-proof
  go build -mod=readonly -trimpath -o "$work/release-proof" ./cmd/release-proof
)
GOPROXY=off GOSUMDB=off go build -trimpath -o "$work/verify-signatures" \
  retained-audit/research/zeno-native-checkpoint/verify-signatures.go
bash retained-audit/research/zeno-release-audit/build-checker.sh "$work"
bash .github/scripts/install-bitcoind.sh "$work"
