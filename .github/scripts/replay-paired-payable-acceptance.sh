#!/usr/bin/env bash
set -euo pipefail
umask 077

work="$PAYABLE_RESTORE"
recorded="$work/recorded"
extractor=research/zeno-payable-statement/devnet/read-capture.py
api="repos/$GITHUB_REPOSITORY/actions/artifacts"
timeout 60s gh api --allow-escape-sequences "$api/$GROTH16_ID/zip" |
  python3 -B "$extractor" groth16 "$GROTH16_SIZE" "$GROTH16_SHA" "$recorded"
timeout 60s gh api --allow-escape-sequences "$api/$ACCEPTANCE_ID/zip" |
  python3 -B "$extractor" acceptance "$ACCEPTANCE_SIZE" "$ACCEPTANCE_SHA" "$recorded"
(
  cd "$recorded"
  sha256sum acceptance.json native.json native-checkpoint.json native-replay.json \
    payable-authorizations.json bitcoin-registration.json | cmp -s - acceptance.sha256
)
jq -e --slurpfile groth16 "$recorded/groth16.json" '
  .repository == env.GITHUB_REPOSITORY and .run == (env.PAIRED_RUN | tonumber) and .attempt == 1 and
  .source == env.PAIRED_REVISION and .groth16Artifact == (env.GROTH16_ID | tonumber) and .groth16Attempt == 1 and
  .captureRun == (env.RELEASE_CAPTURE_RUN | tonumber) and .captureArtifact == (env.RELEASE_CAPTURE_ARTIFACT | tonumber) and
  .bitcoinRegistrationRun == (env.REGISTRATION_RUN | tonumber) and
  .bitcoinRegistrationArtifact == (env.REGISTRATION_ARTIFACT | tonumber) and
  .bitcoinRegistrationSha256 == env.BITCOIN_REGISTRATION_SHA256 and
  (if env.PAIRED_SOURCE_KIND == "verified-log-recovery" then
    .fixtureSha256 == env.PAIRED_FIXTURE_SHA256 and .proofOrigin == $groth16[0].proofOrigin and
    .proofOrigin == {mode:"verified-log-recovery",run:(env.PAIRED_ORIGIN_RUN|tonumber),job:(env.PAIRED_ORIGIN_JOB|tonumber),
      revision:env.PAIRED_ORIGIN_REVISION,fixtureSha256:env.PAIRED_FIXTURE_SHA256}
   else
    .proofOrigin == null and $groth16[0].proofOrigin == null
   end)
' "$recorded/submission.json" >/dev/null
printf '%s  %s\n' "$BITCOIN_REGISTRATION_SHA256" "$recorded/bitcoin-registration.json" | sha256sum --check --status
submission_sha="$(sha256sum < "$recorded/submission.json" | cut -d ' ' -f 1)"
( set -o noclobber
  timeout --kill-after=5s 3m python3 -B -m vault_evidence.payable_release_witness "$work" "$submission_sha" \
    "$work/verify-signatures" "$work/checker/verify-groth16" "$work/checker/groth16_vk.bin" > "$work/witness.json"
)
witness_sha="$(sha256sum < "$work/witness.json" | cut -d ' ' -f 1)"
printf 'submission_sha=%s\nwitness_sha=%s\n' "$submission_sha" "$witness_sha" >> "$GITHUB_OUTPUT"
printf 'PAIRED_WITNESS_REPLAYED submission_sha256=%s witness_sha256=%s\n' "$submission_sha" "$witness_sha"
