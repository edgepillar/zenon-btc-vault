#!/usr/bin/env bash
set -euo pipefail
umask 077

recorded="$1"
verifier="$2"
work="$(dirname "$verifier")"
research="$GITHUB_WORKSPACE/research"

timeout 2m python3 -B -m vault_evidence.native_checkpoint "$recorded" --replay-payable "$verifier"
timeout 6m bash "$research/zeno-release-audit/build-checker.sh" "$work"
journal="$(jq -er '.journal | select(test("^[a-f0-9]{64}$"))' "$recorded/statement.json")"
timeout 30s "$work/checker/verify-groth16" --payable "$work/checker/groth16_vk.bin" "$journal" < "$recorded/fixture.json"
printf 'PAYABLE_SIGNED_SETTLEMENT_VERIFIED %s\n' "$journal"
