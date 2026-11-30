#!/usr/bin/env bash
set -euo pipefail

cd "$1"
sha256sum --check --strict capture.sha256 >&2
sha256sum --check --strict fixture.sha256 >&2
journal="$(jq -er '.journal | select(test("^[0-9a-f]{64}$"))' statement.json)"
timeout 30s ./checker/verify-groth16 checker/groth16_vk.bin "$journal" < fixture.json >&2
fixture_sha="$(sha256sum < fixture.json | cut -d ' ' -f 1)"
printf 'PRAXIS_PROOF_A_PRECHECK journal=%s fixture_sha256=%s\n' "$journal" "$fixture_sha" >&2
printf '%s\n' "$fixture_sha"
