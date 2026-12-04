#!/usr/bin/env bash
set -euo pipefail
umask 077

test "${GITHUB_ACTIONS:-}" = true
work="$1"
auditor="$2"
regtest_source="$3"
bundle="$4"
receipt="$5"
submission="$6"
row="$(jq -er '
  select(.schema == 1) |
  [.submissionSha256,.bundleSha256,.verifyingKeySha256,.instance] |
  select(all(.[]; type == "string" and test("^[0-9a-f]{64}$"))) | @tsv
' "$receipt")"
IFS=$'\t' read -r selected_submission bundle_sha key_sha instance <<< "$row"
test "$selected_submission" = "$submission"

cd "$auditor"
timeout --kill-after=10s 6m python3 -B -m vault_evidence.payable_regtest_release \
  "$work" "$submission" \
  --signature-verifier "$work/verify-signatures" \
  --proof-a-verifier "$work/checker/verify-groth16" --proof-a-key "$work/checker/groth16_vk.bin" \
  --proof-b-verifier "$work/release-proof" --proof-b "$bundle" \
  --proof-b-sha256 "$bundle_sha" --proof-b-key-sha256 "$key_sha" --registered-instance "$instance" \
  --regtest-source "$regtest_source" --bitcoind "$work/bitcoind"
