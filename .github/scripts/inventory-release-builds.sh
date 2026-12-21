#!/usr/bin/env bash
# Rebuild both release binaries and inventory their inputs.
# The `registered-program-audit` job of zeno-checks.yml runs this with the job's environment.
set -eo pipefail

umask 077
test "$(git -C held-source rev-parse HEAD)" = "$HELD_SOURCE"
test "$(git -C combined-source rev-parse HEAD)" = "$COMBINED_SOURCE"
test "$(go env GOOS)/$(go env GOARCH)" = linux/amd64
for role in held combined
do
  checkout="$GITHUB_WORKSPACE/$role-source"
  module="$checkout/research/authorization-proof"
  executable="$AUDIT_WORK/$role-release-proof"
  test -z "$(git -C "$checkout" status --porcelain)"
  (
    cd "$module"
    timeout --kill-after=5s 3m go build -mod=readonly -trimpath -o "$executable" ./cmd/release-proof
  )
  python3 -B -m vault_evidence.go_build_inventory "$module" "$executable" \
    "$(git -C "$checkout" rev-parse HEAD)" > "$AUDIT_WORK/evidence/$role.json"
done
