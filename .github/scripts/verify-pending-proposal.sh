#!/usr/bin/env bash
# Verify the pending proposal and registered Proof B inputs.
# The `proposal` job of research-replays.yml runs this with the job's environment.
set -eo pipefail

umask 077
api="repos/$GITHUB_REPOSITORY/actions"
timeout 20s gh api "$api/runs/$CAPTURE_RUN/attempts/1" | jq -e '
  .id == (env.CAPTURE_RUN | tonumber) and .head_sha == env.CAPTURE_SOURCE and
  .run_attempt == 1 and .event == "workflow_dispatch" and .path == ".github/workflows/zeno-release-e2e.yml" and
  .repository.id == (env.GITHUB_REPOSITORY_ID | tonumber) and .head_repository.id == .repository.id
' >/dev/null
job="$(timeout 20s gh api "$api/jobs/$CAPTURE_JOB" | jq -ce '
  select(.id == (env.CAPTURE_JOB | tonumber) and .run_id == (env.CAPTURE_RUN | tonumber) and
         .run_attempt == 1 and .head_sha == env.CAPTURE_SOURCE and .name == "Isolated devnet and regtest")
')"
verified_archive() {
  local role="$1" id="$2" bytes="$3" digest="$4" stage="$5" window
  window="$(jq -ce --arg stage "$stage" '
    .steps as $steps |
    [$steps[] | select(.name == $stage and .conclusion == "success")] |
    select(length == 1) | .[0] as $producer |
    $steps[] | select(.number == $producer.number + 1 and .conclusion == "success" and
                     (.name | startswith("Run actions/upload-artifact@")) and
                     ($producer.completed_at | type) == "string" and
                     (.started_at | type) == "string" and (.completed_at | type) == "string" and
                     $producer.completed_at <= .started_at) |
    {start: .started_at, end: .completed_at}
  ' <<< "$job")" || return
  # The pinned evidence manifest records the original artifact and its upload time.
  timeout 20s python3 -B -m vault_evidence.evidence_archive meta "$id" | jq -e --arg role "$role" \
    --argjson id "$id" --argjson bytes "$bytes" --arg digest "$digest" --argjson window "$window" '
    .artifact_id == $id and .artifact_name == ("zeno-validity-release-" + $role) and
    .bytes == $bytes and .sha256 == $digest and
    .workflow_run_id == (env.CAPTURE_RUN | tonumber) and .workflow_run_head_sha == env.CAPTURE_SOURCE and
    (.created_at | type) == "string" and $window.start <= .created_at and .created_at <= $window.end
  ' >/dev/null || return
  timeout --kill-after=5s 120s python3 -B -m vault_evidence.evidence_archive zip "$id"
}

replay="$(verified_archive proposal "$CAPTURE_ARTIFACT" "$CAPTURE_BYTES" "$CAPTURE_SHA256" \
  'Capture the three pending calls and verify the selected target' |
  python3 -B -m vault_evidence.capture_audit "$CAPTURE_BYTES" "$CAPTURE_SHA256")"
jq -ce --argjson artifact "$CAPTURE_ARTIFACT" '
  select(.batch == 4 and .payoutSats == 1000000 and .pendingMomentum > 0) |
  del(.contract) + {phase: "pending-proposal", runId: (env.CAPTURE_RUN | tonumber), runAttempt: 1,
       jobId: (env.CAPTURE_JOB | tonumber), artifactId: $artifact,
       source: env.CAPTURE_SOURCE}
' <<< "$replay" | tee -a "$GITHUB_STEP_SUMMARY"
read -r contract target_sha < <(jq -er '[.contract, .targetFileSha256] | @tsv' <<< "$replay")
verified_archive registered-instance "$REGISTRATION_ARTIFACT" "$REGISTRATION_BYTES" "$REGISTRATION_SHA256" \
  'Register the proof instance and verifying key before Settlement submission' |
  python3 -B -m vault_evidence.registration_audit "$REGISTRATION_BYTES" "$REGISTRATION_SHA256" \
    "$contract" "$target_sha" "$REPLAY_WORK/release-proof" |
  jq -ce '. + {phase: "registered-instance", runId: (env.CAPTURE_RUN | tonumber), runAttempt: 1,
               jobId: (env.CAPTURE_JOB | tonumber), artifactId: (env.REGISTRATION_ARTIFACT | tonumber),
               proposalArtifactId: (env.CAPTURE_ARTIFACT | tonumber), source: env.CAPTURE_SOURCE}' |
  tee -a "$GITHUB_STEP_SUMMARY"
