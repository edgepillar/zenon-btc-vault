#!/usr/bin/env bash
set -euo pipefail
umask 077

test "${GITHUB_ACTIONS:-}" = true
directory="$GITHUB_WORKSPACE/research/zeno-payable-statement"
work="$PAYABLE_RELEASE_WORK"
digest="${PROOF_B_ARCHIVE_SHA256#sha256:}"
bytes="$(INPUT_ARTIFACT="$PROOF_B_ARTIFACT" INPUT_ATTEMPT="$PROOF_B_ATTEMPT" INPUT_ARCHIVE_SHA256="$digest" \
  bash "$directory/ziren/verify-stage-upload.sh" proof-b)"
archive="repos/$GITHUB_REPOSITORY/actions/artifacts/$PROOF_B_ARTIFACT"
timeout 60s gh api --allow-escape-sequences "$archive/zip" | python3 -B "$directory/devnet/read-capture.py" \
  paired-proof-b "$bytes" "$digest" "$work"

cd "$work"
jq -e --arg witness "$(sha256sum < witness.json | cut -d ' ' -f 1)" \
  --arg bundle "$(sha256sum < payable-proof-b.json | cut -d ' ' -f 1)" \
  --slurpfile submission recorded/submission.json '
  .schema == 1 and .source == env.GITHUB_SHA and .run == (env.GITHUB_RUN_ID | tonumber) and
  .attempt == (env.PROOF_B_ATTEMPT | tonumber) and
  .proverRevision == "d3a64fdbdf9a8acd9195a31c417dd2bd1761e8ab" and
  .acceptanceArtifact == (env.ACCEPTANCE_ARTIFACT | tonumber) and
  .acceptanceAttempt == (env.ACCEPTANCE_ATTEMPT | tonumber) and .acceptanceAttempt <= .attempt and
  .acceptanceArchiveSha256 == (env.ACCEPTANCE_ARCHIVE_SHA256 | ltrimstr("sha256:")) and
  .submissionSha256 == env.PAYABLE_SUBMISSION_SHA256 and .instance == $submission[0].authorizationInstance and
  .bundleSha256 == $bundle and .witnessSha256 == $witness and (.verifyingKeySha256 | test("^[0-9a-f]{64}$"))
' proof-b-receipt.json >/dev/null
printf 'PAYABLE_PROOF_B_HANDOFF %s %s %s\n' "$PROOF_B_ARTIFACT" "$PROOF_B_ATTEMPT" "$digest"
