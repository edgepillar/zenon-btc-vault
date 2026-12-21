#!/usr/bin/env bash
# Replay the registered withdrawal and the signed checkpoint.
# The `evidence` job of zeno-checks.yml runs this with the job's environment.
set -eo pipefail

umask 077
work="$(mktemp -d "$RUNNER_TEMP/zeno-evidence.XXXXXX")"
audit=research/zeno-release-audit
native=research/zeno-native-checkpoint
for fixture in "$audit/fixture" "$native/fixture"; do
  (cd "$fixture" && sha256sum --check --strict checksums.sha256)
done
GOMODCACHE="$work/modules" GOCACHE="$work/go-cache" \
  timeout --kill-after=5s 9m bash "$audit/build-checker.sh" "$work"
timeout 60s python3 -B -m vault_evidence.release_audit "$audit/fixture" \
  "$work/checker/verify-groth16" "$work/checker/groth16_vk.bin" > "$work/audit.json"
jq -e '.settlementProofs == 16 and .contractProofs == 4 and .recordedPayoutSats == 999000' "$work/audit.json"
printf '## Archived regtest release\n\n' >> "$GITHUB_STEP_SUMMARY"
jq -r '"- Verified \(.settlementProofs) Settlement and \(.contractProofs) contract state paths, Groth16, and the \(.recordedPayoutSats)-satoshi receipt"' \
  "$work/audit.json" >> "$GITHUB_STEP_SUMMARY"
mkdir "$work/native"
for name in pending proposal statement fixture acceptance native-checkpoint; do
  cp "$native/fixture/$name.json" "$work/native/"
done
GOPROXY=off GOSUMDB=off go build -trimpath -o "$work/verify-signatures" "$native/verify-signatures.go"
python3 -B -m vault_evidence.native_checkpoint "$work/native" --replay "$work/verify-signatures"
cmp "$native/fixture/native-replay.json" "$work/native/native-replay.json"
printf '\n## Signed checkpoint replay\n\n' >> "$GITHUB_STEP_SUMMARY"
jq -r '"- Verified \(.headerSignatures) signatures against the recorded producer keys and \(.cutStatePaths) state paths from Momentum \(.selected.height) through \(.cut.height)"' \
  "$work/native/native-replay.json" >> "$GITHUB_STEP_SUMMARY"
jq -r '"PROPOSAL_JOURNAL \(.journal)", "PROPOSAL_CHAIN_END \(.chainEnd)"' \
  "$native/fixture/statement.json" > "$work/statement.log"
python3 -B -m vault_evidence.check_statement "$native/fixture/proposal.json" "$work/statement.log"
