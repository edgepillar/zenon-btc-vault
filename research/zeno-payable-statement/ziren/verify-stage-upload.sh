#!/usr/bin/env bash
set -euo pipefail

case "$1" in
  compress)
    job=payable-compress
    step='Compress and verify the qualified payable Core proof'
    artifact_name=payable-devnet-compressed-proof
    limit=17301504
    ;;
  outer)
    job=payable-outer
    step='Construct and verify the payable BN254 outer proof'
    artifact_name=payable-devnet-outer-proof
    limit=269484032
    ;;
  groth16)
    job=payable-groth16
    step='Generate and verify the payable Groth16 proof'
    artifact_name=payable-devnet-groth16-proof
    limit=16384
    ;;
  acceptance)
    job=payable-settlement
    step='Replay the signed payable checkpoint without the nodes'
    artifact_name=payable-devnet-acceptance
    limit=65536
    ;;
  proof-b)
    job=payable-paired-proof-b
    step='Generate and verify Proof B for the two registered payouts'
    artifact_name=payable-paired-proof-b
    limit=16384
    ;;
  *) exit 2 ;;
esac
[[ "$INPUT_ARTIFACT" =~ ^[1-9][0-9]*$ && "$INPUT_ATTEMPT" =~ ^[1-9][0-9]{0,1}$ ]]
(( INPUT_ATTEMPT <= GITHUB_RUN_ATTEMPT ))
digest="${INPUT_ARCHIVE_SHA256#sha256:}"
[[ "$digest" =~ ^[0-9a-f]{64}$ ]]
api="repos/$GITHUB_REPOSITORY/actions"
upload="$(timeout 20s gh api "$api/runs/$GITHUB_RUN_ID/attempts/$INPUT_ATTEMPT/jobs?per_page=50" | jq -ce \
  --arg job "$job" --arg step "$step" '
  select(.total_count == (.jobs | length)) |
  [.jobs[] | select(.name == $job and .status == "completed" and .conclusion == "success" and
    .run_id == (env.GITHUB_RUN_ID | tonumber) and .run_attempt == (env.INPUT_ATTEMPT | tonumber) and
    .head_sha == env.GITHUB_SHA)] |
  select(length == 1) | .[0].steps as $steps |
  [$steps[] | select(.name == $step and .status == "completed" and .conclusion == "success")] |
  select(length == 1) | .[0] as $producer |
  [$steps[] | select(.number == $producer.number + 1 and .status == "completed" and .conclusion == "success" and
    .name == "Run actions/upload-artifact@b7c566a772e6b6bfb58ed0dc250532a479d7789f" and
    ($producer.completed_at | type) == "string" and (.started_at | type) == "string" and
    (.completed_at | type) == "string" and .started_at >= $producer.completed_at)] |
  select(length == 1) | .[0] | {started_at,completed_at}
')"
timeout 20s gh api "$api/artifacts/$INPUT_ARTIFACT" | jq -er --arg name "$artifact_name-$INPUT_ATTEMPT" \
  --arg digest "$digest" --argjson upload "$upload" --argjson limit "$limit" '
  select(.id == (env.INPUT_ARTIFACT | tonumber) and .name == $name and
    .expired == false and .digest == ("sha256:" + $digest) and .size_in_bytes > 0 and .size_in_bytes <= $limit and
    .workflow_run.id == (env.GITHUB_RUN_ID | tonumber) and .workflow_run.head_sha == env.GITHUB_SHA and
    .workflow_run.repository_id == (env.GITHUB_REPOSITORY_ID | tonumber) and
    .workflow_run.head_repository_id == .workflow_run.repository_id and
    (.created_at | type) == "string" and $upload.started_at <= .created_at and .created_at <= $upload.completed_at) |
  .size_in_bytes
'
