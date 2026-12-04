#!/usr/bin/env bash
set -euo pipefail

run="$1"
source="$2"
stage="${3:-release}"
[[ "$run" =~ ^[1-9][0-9]{0,13}$ && "$source" =~ ^[0-9a-f]{40}$ ]]
[[ "$stage" == checkpoint || "$stage" == release ]]
api=repos/edgepillar/zenon-btc-vault/actions
repository_id=1469913968

attempt="$(timeout 20s gh api "$api/runs/$run" | jq -ce --argjson run "$run" --arg source "$source" \
  --argjson repo "$repository_id" --arg stage "$stage" '
  select(.id == $run and .head_sha == $source and .run_attempt == 1 and .event == "workflow_dispatch" and
         .path == ".github/workflows/zeno-release-e2e.yml" and
         .repository.id == $repo and .head_repository.id == $repo and
         (if $stage == "release" then .status == "completed" and .conclusion == "success"
          else .status == "in_progress" or .status == "completed" end)) |
  {status, conclusion}
')"
jobs="$(timeout 20s gh api "$api/runs/$run/attempts/1/jobs?per_page=20")"
archives="$(timeout 20s gh api "$api/runs/$run/artifacts?per_page=50")"

jq -en --argjson run "$run" --arg source "$source" --argjson repo "$repository_id" \
  --arg stage "$stage" --argjson attempt "$attempt" --argjson jobs "$jobs" --argjson archives "$archives" '
  def one($label):
    if length == 1 then .[0] else error("Expected one " + $label) end;
  def producer($name; $complete):
    [$jobs.jobs[] | select(.name == $name)] | one($name) |
    if .run_id == $run and .head_sha == $source and .run_attempt == 1 and
       (($complete | not) or (.status == "completed" and .conclusion == "success"))
    then . else error("Unqualified producer job: " + $name) end;
  def step($job; $name):
    [$job.steps[] | select(.name == $name and .conclusion == "success")] | one($name);
  def artifact($role; $job; $anchor; $offset):
    step($job; $anchor) as $producer |
    ([$job.steps[] | select(.number == $producer.number + $offset and .conclusion == "success" and
      (.name | startswith("Run actions/upload-artifact@")))] | one($role + " upload")) as $upload |
    ("zeno-validity-release-" + $role) as $name |
    [$archives.artifacts[] | select(.name == $name)] | one($name) |
    if .expired == false and .size_in_bytes > 0 and .size_in_bytes <= 102400 and
       (.digest | test("^sha256:[0-9a-f]{64}$")) and .workflow_run.id == $run and
       .workflow_run.head_sha == $source and .workflow_run.repository_id == $repo and
       .workflow_run.head_repository_id == $repo and
       (.created_at | type) == "string" and ($producer.completed_at | type) == "string" and
       ($upload.started_at | type) == "string" and
       ($upload.completed_at | type) == "string" and
       $producer.completed_at <= $upload.started_at and
       $upload.started_at <= .created_at and .created_at <= $upload.completed_at
    then {id, name, bytes: .size_in_bytes, sha256: (.digest | ltrimstr("sha256:")), createdAt: .created_at,
          jobId: $job.id, uploadStep: $upload.number}
    else error("Archive does not match its producer upload: " + $name) end;
  select($jobs.total_count == ($jobs.jobs | length) and
         $archives.total_count == ($archives.artifacts | length)) |
  producer("Isolated devnet and regtest"; $stage == "release") as $release |
  producer("groth16"; true) as $groth16 |
  ["tools", "core", "compress", "outer"] | map(producer(.; true)) |
  step($release; "Apply the native checkpoint gate before the registered regtest release") as $gate |
  step($release; "Find the retained Settlement and checkpoint records") as $retained |
  select(($gate.completed_at | type) == "string" and ($retained.started_at | type) == "string" and
         $gate.completed_at <= $retained.started_at) |
  {runId: $run, runAttempt: 1, source: $source, stage: $stage, sourceObservation: $attempt, artifacts: ([
    artifact("proposal"; $release; "Capture the three pending calls and verify the selected target"; 1),
    artifact("groth16"; $groth16; "Generate and verify the Groth16 proof for the same journal"; 1),
    artifact("acceptance"; $release; "Find the retained Settlement and checkpoint records"; 1),
    artifact("checkpoint"; $release; "Find the retained Settlement and checkpoint records"; 2)
  ] + (if $stage == "release" then [
    artifact("registered-instance"; $release; "Register the proof instance and verifying key before Settlement submission"; 1),
    artifact("proof-b"; $release; "Verify Proof B and confirm the registered Taproot payout"; 1),
    artifact("result"; $release; "Bind the published release receipt to the native checkpoint"; 1)
  ] else [] end))}
'
