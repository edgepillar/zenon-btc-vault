#!/usr/bin/env bash
set -euo pipefail
umask 077

test "${GITHUB_ACTIONS:-}" = true
test "$(uname -s):$(uname -m)" = Linux:x86_64
source "${BASH_SOURCE[0]%/*}/qualified-capture.sh"
test "$PAIRED_CAPTURE_JSON" != null
[[ "$ACCEPTANCE_ARTIFACT" =~ ^[1-9][0-9]*$ && "$GROTH16_ARTIFACT" =~ ^[1-9][0-9]*$ ]]
digest="${ACCEPTANCE_ARCHIVE_SHA256#sha256:}"
[[ "$digest" =~ ^[a-f0-9]{64}$ ]]
test "$(df -PB1 "$RUNNER_TEMP" | awk 'NR == 2 { print $4 }')" -ge "$((18 * 1024**3))"
work="$(mktemp -d "$RUNNER_TEMP/payable-proof-b.XXXXXX")"
mkdir "$work/recorded" "$work/original" "$work/bitcoin"

artifact="repos/$GITHUB_REPOSITORY/actions/artifacts/$ACCEPTANCE_ARTIFACT"
bytes="$(timeout 20s gh api "$artifact" | jq -er --arg digest "$digest" '
  select(.id == (env.ACCEPTANCE_ARTIFACT | tonumber) and
    .name == ("payable-devnet-acceptance-" + env.GITHUB_RUN_ATTEMPT) and
    .expired == false and .digest == ("sha256:" + $digest) and
    .workflow_run.id == (env.GITHUB_RUN_ID | tonumber) and .workflow_run.head_sha == env.GITHUB_SHA and
    .workflow_run.repository_id == (env.GITHUB_REPOSITORY_ID | tonumber) and
    .workflow_run.head_repository_id == .workflow_run.repository_id) |
  .size_in_bytes | select(. > 0 and . <= 65536)
')"
timeout 60s gh api --allow-escape-sequences "$artifact/zip" | python3 -B \
  "$capture_directory/read-capture.py" paired-acceptance "$bytes" "$digest" "$work/recorded"
verify_capture_producer
verify_paired_registration "$work/registration"
hydrate_capture_archive proposal "$CAPTURE_ARTIFACT" "$CAPTURE_BYTES" "$CAPTURE_SHA256" "$work/original"
row="$(jq -er '.bitcoinHandoff | [.id,.bytes,.sha256] | @tsv' <<< "$PAIRED_CAPTURE_JSON")"
IFS=$'\t' read -r handoff_id handoff_bytes handoff_sha <<< "$row"
hydrate_capture_archive bitcoin-handoff "$handoff_id" "$handoff_bytes" "$handoff_sha" "$work/bitcoin"

cd "$work/recorded"
sha256sum acceptance.json pending.json proposal.json statement.json native.json native-preflight.json \
  native-checkpoint.json native-replay.json groth16.json fixture.json submission.json | cmp - acceptance.sha256
for member in pending.json proposal.json statement.json; do
  cmp "$member" "$work/original/$member"
done
cp "$work/original/capture.sha256" "$work/original/targets.json" ./
cp "$work/registration/payable-authorizations.json" "$work/registration/bitcoin-registration.json" ./
jq -e --arg manifest "$(sha256sum < groth16.json | cut -d ' ' -f 1)" '
  (env.PAIRED_CAPTURE_JSON | fromjson) as $paired |
  .schema == 1 and .source == env.GITHUB_SHA and .repository == env.GITHUB_REPOSITORY and
  .run == (env.GITHUB_RUN_ID | tonumber) and .attempt == (env.GITHUB_RUN_ATTEMPT | tonumber) and
  .groth16Artifact == (env.GROTH16_ARTIFACT | tonumber) and .groth16Attempt == .attempt and .groth16ManifestSha256 == $manifest and
  .captureRun == $paired.run and .captureArtifact == $paired.proposal.id and .releaseCaptureSha256 == $paired.releaseCaptureSha256 and
  .journal == $paired.journal and .guestKey == env.CAPTURE_GUEST_KEY and
  .bitcoinRegistrationRun == (env.PAIRED_CORE_RUN | tonumber) and
  .bitcoinRegistrationArtifact == $paired.registration.artifact and
  .bitcoinRegistrationSha256 == $paired.registration.bitcoinRegistrationSha256 and
  .authorizationsSha256 == $paired.registration.authorizationsSha256 and .authorizationInstance == $paired.registration.instance
' submission.json >/dev/null
jq -e '.pairedCapture == (env.PAIRED_CAPTURE_JSON | fromjson)' groth16.json >/dev/null
{
  printf 'PAYABLE_RELEASE_WORK=%s\n' "$work"
  printf 'PAYABLE_SUBMISSION_SHA256=%s\n' "$(sha256sum < submission.json | cut -d ' ' -f 1)"
} >> "$GITHUB_ENV"
