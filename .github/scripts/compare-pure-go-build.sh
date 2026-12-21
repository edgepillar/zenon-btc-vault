#!/usr/bin/env bash
# Record the host linker and compare the pure Go build.
# The `registered-program-audit` job of zeno-checks.yml runs this with the job's environment.
set -eo pipefail

umask 077
work="$AUDIT_WORK"
evidence="$work/evidence"
(
  cd held-source/research/authorization-proof
  CGO_ENABLED=0 go build -mod=readonly -trimpath -o "$work/held-no-cgo" ./cmd/release-proof
)
CGO_ENABLED=0 python3 -B -m vault_evidence.go_build_inventory \
  "$GITHUB_WORKSPACE/held-source/research/authorization-proof" "$work/held-no-cgo" \
  "$HELD_SOURCE" > "$evidence/held-no-cgo.json"
binutils="$(dpkg-query -W -f='${Version}' binutils)"
readelf -d "$work/held-release-proof" | awk '/\(NEEDED\)/ {print $NF}' | \
  jq -Rs --arg image "${ImageVersion:-unknown}" --arg binutils "$binutils" '
    {image: $image, binutils: $binutils, sharedLibraries: (split("\n") | map(select(length > 0)))}
  ' > "$evidence/build-host.json"
