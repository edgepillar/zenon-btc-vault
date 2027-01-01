#!/usr/bin/env bash
# Builds and tests the Zenon wallet of the Lane A parties. It uses internal
# packages of go-zenon-v1, so it is built inside the pinned checkout, which is
# the current directory. Later steps find it as LANE_A_WALLET and share its Go
# caches. With `--daemon` they also find the Zenon node of the same checkout,
# as LANE_A_ZNND.
set -euo pipefail
umask 077

daemon="${1:-}"
[[ "$daemon" =~ ^(--daemon)?$ ]]

test "$(git rev-parse HEAD)" = "$ZENON_SOURCE"
test ! -e cmd/lane-a-wallet
cp -R "$GITHUB_WORKSPACE/research/lane-a-ptlc/wallet" cmd/lane-a-wallet
test -z "$(gofmt -l cmd/lane-a-wallet)"

work="$(mktemp -d "$RUNNER_TEMP/lane-a-wallet.XXXXXX")"
export GOCACHE="$work/go-cache" GOMODCACHE="$work/go-modules" GOTMPDIR="$work"
go vet -mod=readonly ./cmd/lane-a-wallet
go test -mod=readonly -count=1 -timeout=2m ./cmd/lane-a-wallet
go build -mod=readonly -o "$work/lane-a-wallet" ./cmd/lane-a-wallet
{
  printf 'LANE_A_WALLET=%s\n' "$work/lane-a-wallet"
  printf 'GOCACHE=%s\n' "$GOCACHE"
  printf 'GOMODCACHE=%s\n' "$GOMODCACHE"
} >> "$GITHUB_ENV"
if [[ -n "$daemon" ]]; then
  go build -mod=readonly -o "$work/znnd" ./cmd/znnd
  printf 'LANE_A_ZNND=%s\n' "$work/znnd" >> "$GITHUB_ENV"
fi
