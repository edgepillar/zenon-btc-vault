#!/usr/bin/env bash
# Reconstruct the captured journal and verify its Proof A.
# The `proof-a` job of research-replays.yml runs this with the job's environment.
set -eo pipefail

api="repos/$GITHUB_REPOSITORY/actions"
source="$(timeout 20s gh api "$api/runs/$SOURCE_RUN/attempts/1" | jq -ce '
  select(.id == (env.SOURCE_RUN | tonumber) and .head_sha == env.SOURCE_SHA and
         .run_attempt == 1 and .event == "workflow_dispatch" and
         .path == ".github/workflows/zeno-release-e2e.yml" and
         .repository.id == (env.GITHUB_REPOSITORY_ID | tonumber) and .head_repository.id == .repository.id) |
  {sourceRunStatus: .status, sourceRunConclusion: .conclusion}
')"

verified_archive() {
  local role="$1" job="$2" job_name="$3" stage="$4" id="$5" bytes="$6" digest="$7"
  local window
  window="$(timeout 20s gh api "$api/jobs/$job" | jq -ce --argjson job "$job" \
      --arg job_name "$job_name" --arg stage "$stage" '
    select(.id == $job and .run_id == (env.SOURCE_RUN | tonumber) and
           .run_attempt == 1 and .head_sha == env.SOURCE_SHA and .name == $job_name and
           ($job_name != "groth16" or (.status == "completed" and .conclusion == "success"))) |
    .steps as $steps |
    [$steps[] | select(.name == $stage and .conclusion == "success")] |
    select(length == 1) | .[0] as $producer |
    [$steps[] | select(.number == $producer.number + 1 and .conclusion == "success" and
                       (.name | startswith("Run actions/upload-artifact@")) and
                       ($producer.completed_at | type) == "string" and
                       (.started_at | type) == "string" and (.completed_at | type) == "string" and
                       $producer.completed_at <= .started_at)] |
    select(length == 1) | .[0] | {start: .started_at, end: .completed_at}
  ')" || return
  # The pinned evidence manifest records the original artifact and its upload time.
  timeout 20s python3 -B -m vault_evidence.evidence_archive meta "$id" | jq -e --arg role "$role" \
      --argjson id "$id" --argjson bytes "$bytes" --arg digest "$digest" --argjson window "$window" '
    .artifact_id == $id and .artifact_name == ("zeno-validity-release-" + $role) and
    .bytes == $bytes and .bytes <= 12288 and .sha256 == $digest and
    .workflow_run_id == (env.SOURCE_RUN | tonumber) and .workflow_run_head_sha == env.SOURCE_SHA and
    (.created_at | type) == "string" and $window.start <= .created_at and .created_at <= $window.end
  ' >/dev/null || return
  timeout --kill-after=5s 120s python3 -B -m vault_evidence.evidence_archive zip "$id"
}

journal="$(verified_archive proposal "$PROPOSAL_JOB" 'Isolated devnet and regtest' \
    'Capture the three pending calls and verify the selected target' \
    "$PROPOSAL_ID" "$PROPOSAL_BYTES" "$PROPOSAL_SHA256" |
  python3 -B -m vault_evidence.capture_audit "$PROPOSAL_BYTES" "$PROPOSAL_SHA256" |
  jq -er '.journal | select(. == env.EXPECTED_JOURNAL)')"
verified_archive groth16 "$FIXTURE_JOB" groth16 'Generate and verify the Groth16 proof for the same journal' \
    "$FIXTURE_ID" "$FIXTURE_BYTES" "$FIXTURE_SHA256" |
  python3 -B -m vault_evidence.proof_a_audit "$FIXTURE_BYTES" "$FIXTURE_SHA256" "$journal" \
    "$REPLAY_WORK/checker/verify-groth16" "$REPLAY_WORK/checker/groth16_vk.bin" |
  jq -ce --argjson source "$source" '
    . + $source + {source: env.SOURCE_SHA, runId: (env.SOURCE_RUN | tonumber), runAttempt: 1,
                   jobId: (env.FIXTURE_JOB | tonumber), artifactId: (env.FIXTURE_ID | tonumber),
                   proposalJobId: (env.PROPOSAL_JOB | tonumber), proposalArtifactId: (env.PROPOSAL_ID | tonumber),
                   proposalArchiveSha256: env.PROPOSAL_SHA256}
  ' | tee -a "$GITHUB_STEP_SUMMARY"
