#!/usr/bin/env bash
# Verify the archived release and BABE pairing equation.
# The `archived-profile` job of research-replays.yml runs this with the job's environment.
set -eo pipefail

api="repos/$GITHUB_REPOSITORY/actions"
timeout 20s gh api "$api/runs/$PROFILE_RUN/attempts/1" | jq -e '
  .id == (env.PROFILE_RUN | tonumber) and .run_attempt == 1 and
  .head_sha == env.PROFILE_SOURCE and .status == "completed" and .conclusion == "success" and
  .repository.id == (env.GITHUB_REPOSITORY_ID | tonumber) and .head_repository.id == .repository.id
' >/dev/null
timeout 20s gh api "$api/runs/$PROFILE_RUN/attempts/1/jobs" | jq -e '
  any(.jobs[]; .id == (env.PROFILE_JOB | tonumber) and .head_sha == env.PROFILE_SOURCE and
    .name == "proof-profile" and .conclusion == "success" and
    any(.steps[]; .name == "Bind the serialized profile to its producing runs" and .conclusion == "success"))
' >/dev/null
timeout 20s python3 -B -m vault_evidence.evidence_archive meta "$PROFILE_ARTIFACT" | jq -e '
  .artifact_id == (env.PROFILE_ARTIFACT | tonumber) and .artifact_name == "vault-sp1-projected-profile" and
  .sha256 == env.PROFILE_SHA256 and .bytes == (env.PROFILE_BYTES | tonumber) and
  .workflow_run_id == (env.PROFILE_RUN | tonumber) and .workflow_run_head_sha == env.PROFILE_SOURCE
' >/dev/null
timeout --kill-after=5s 120s python3 -B -m vault_evidence.evidence_archive zip "$PROFILE_ARTIFACT" |
  python3 -B -m vault_evidence.babe_profile \
    --bytes "$PROFILE_BYTES" --archive-sha256 "$PROFILE_SHA256" \
    --instance "$REGISTERED_INSTANCE" --proof-b-key-sha256 "$PROOF_B_KEY_SHA256" \
    --projected-key-sha256 "$PROJECTED_VK_SHA256" \
    --arkworks-checker "$GITHUB_WORKSPACE/g16-source/target/release/examples/verify_projected_proof"
