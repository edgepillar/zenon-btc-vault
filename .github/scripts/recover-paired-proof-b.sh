#!/usr/bin/env bash
set -euo pipefail
umask 077

api="repos/$GITHUB_REPOSITORY/actions"
timeout 20s gh api "$api/runs/$RECOVERY_PROOF_B_RUN" | jq -e '
  .id == (env.RECOVERY_PROOF_B_RUN | tonumber) and .head_sha == env.RECOVERY_PROOF_B_REVISION and
  .run_attempt == 1 and .head_branch == "payable-proof-b-live" and .event == "push" and
  .path == ".github/workflows/zeno-payable-proof-b-live.yml" and .status == "completed" and
  .conclusion == "failure" and .repository.id == (env.GITHUB_REPOSITORY_ID | tonumber)
' >/dev/null
timeout 20s gh api "$api/jobs/$RECOVERY_PROOF_B_JOB" | jq -e '
  .name == "proof-b" and .run_id == (env.RECOVERY_PROOF_B_RUN | tonumber) and .run_attempt == 1 and
  .head_sha == env.RECOVERY_PROOF_B_REVISION and .status == "completed" and .conclusion == "success" and
  any(.steps[]; .name == "Prove all 13 authenticated paths for the original packages" and .conclusion == "success") and
  any(.steps[]; (.name | startswith("Run actions/upload-artifact@")) and .conclusion == "success") and
  any(.steps[]; .name == "Check the verified paired proof against the pinned SP1 input format" and .conclusion == "success")
' >/dev/null
archive="$api/artifacts/$RECOVERY_PROOF_B_ARTIFACT"
timeout 20s gh api "$archive" | jq -e '
  .id == (env.RECOVERY_PROOF_B_ARTIFACT | tonumber) and .name == "paired-devnet-proof-b" and
  .expired == false and .size_in_bytes == 2035 and .digest == ("sha256:" + env.RECOVERY_PROOF_B_ARCHIVE_SHA256) and
  .workflow_run.id == (env.RECOVERY_PROOF_B_RUN | tonumber) and .workflow_run.head_sha == env.RECOVERY_PROOF_B_REVISION and
  .workflow_run.repository_id == (env.GITHUB_REPOSITORY_ID | tonumber)
' >/dev/null

work="$PAYABLE_RESTORE"
result="$work/recovered-proof-b"
mkdir -m 700 "$result"
timeout 60s gh api --allow-escape-sequences "$archive/zip" |
  python3 -B research/zeno-payable-statement/devnet/read-capture.py proof-b 2035 "$RECOVERY_PROOF_B_ARCHIVE_SHA256" "$result"
jq -e --slurpfile submission "$work/recorded/submission.json" '
  .schema == "zenon-btc-vault/paired-proof-b-receipt-v1" and .instance == env.REGISTERED_INSTANCE and
  .proofB == {sha256:env.RECOVERY_PROOF_B_BUNDLE_SHA256,keySha256:env.RECOVERY_PROOF_B_KEY_SHA256,
    proverRevision:env.PROVER_REVISION} and
  .bitcoinRegistrationSha256 == env.BITCOIN_REGISTRATION_SHA256 and
  .authorizationsSha256 == $submission[0].authorizationsSha256 and
  .source.run == (env.PAIRED_RUN | tonumber) and .source.attempt == 1 and .source.revision == env.PAIRED_REVISION and
  .source.proofOrigin == $submission[0].proofOrigin and
  .source.groth16.artifact == (env.GROTH16_ID | tonumber) and .source.groth16.sha256 == env.PAIRED_GROTH16_ARCHIVE_SHA256 and
  .source.acceptance.artifact == (env.ACCEPTANCE_ID | tonumber) and .source.acceptance.sha256 == env.PAIRED_ACCEPTANCE_ARCHIVE_SHA256 and
  .submissionSha256 == env.SUBMISSION_SHA and .witnessSha256 == env.WITNESS_SHA and
  .workflow == {run:(env.RECOVERY_PROOF_B_RUN | tonumber),attempt:1,revision:env.RECOVERY_PROOF_B_REVISION}
' "$result/receipt.json" >/dev/null
bundle="$result/payable-proof-b.json"
timeout 30s "$work/release-proof" verify-payable-devnet "$bundle" "$RECOVERY_PROOF_B_BUNDLE_SHA256" \
  "$RECOVERY_PROOF_B_KEY_SHA256" "$REGISTERED_INSTANCE"
timeout 30s "$work/release-proof" stage-payable-sp1 "$bundle" "$RECOVERY_PROOF_B_BUNDLE_SHA256" \
  "$RECOVERY_PROOF_B_KEY_SHA256" "$REGISTERED_INSTANCE" "$work/sp1-input.bin"
receipt_sha="$(sha256sum < "$result/receipt.json" | cut -d ' ' -f 1)"
{
  printf 'artifact_id=%s\nartifact_sha=%s\nbundle_sha=%s\nkey_sha=%s\nreceipt_sha=%s\n' \
    "$RECOVERY_PROOF_B_ARTIFACT" "$RECOVERY_PROOF_B_ARCHIVE_SHA256" "$RECOVERY_PROOF_B_BUNDLE_SHA256" \
    "$RECOVERY_PROOF_B_KEY_SHA256" "$receipt_sha"
  printf 'producer_run=%s\nproducer_revision=%s\nproducer_attempt=1\n' "$RECOVERY_PROOF_B_RUN" "$RECOVERY_PROOF_B_REVISION"
} >> "$GITHUB_OUTPUT"
printf 'PAIRED_PROOF_B_REUSED run=%s job=%s artifact=%s archive_sha256=%s receipt_sha256=%s\n' \
  "$RECOVERY_PROOF_B_RUN" "$RECOVERY_PROOF_B_JOB" "$RECOVERY_PROOF_B_ARTIFACT" "$RECOVERY_PROOF_B_ARCHIVE_SHA256" "$receipt_sha"
