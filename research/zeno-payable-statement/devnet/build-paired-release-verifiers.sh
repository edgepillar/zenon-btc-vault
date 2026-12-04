#!/usr/bin/env bash
set -euo pipefail
umask 077

test "${GITHUB_ACTIONS:-}" = true
work="$PAYABLE_RELEASE_WORK"
export GOCACHE="$work/go-cache" GOMODCACHE="$work/go-modules"
test "$(git -C release-auditor rev-parse HEAD)" = 1bcf3a77d0c7a82a1729bc6a5cf42ebef4b72a26
(
  cd retained-prover/research/authorization-proof
  test "$(git rev-parse HEAD)" = d3a64fdbdf9a8acd9195a31c417dd2bd1761e8ab
  timeout 5m go build -mod=readonly -trimpath -o "$work/release-proof" ./cmd/release-proof
)
GOPROXY=off GOSUMDB=off timeout 3m go build -trimpath -o "$work/verify-signatures" \
  research/zeno-native-checkpoint/verify-signatures.go
timeout --kill-after=10s 6m bash research/zeno-release-audit/build-checker.sh "$work"
(
  cd release-auditor
  set -o noclobber
  timeout --kill-after=5s 3m python3 -B -m vault_evidence.payable_release_witness \
    "$work" "$PAYABLE_SUBMISSION_SHA256" "$work/verify-signatures" \
    "$work/checker/verify-groth16" "$work/checker/groth16_vk.bin" > "$work/witness.json"
)
