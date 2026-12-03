#!/usr/bin/env bash
set -euo pipefail

run="$1"
source="$2"
[[ "$run" =~ ^[1-9][0-9]{0,13}$ && "$source" =~ ^[0-9a-f]{40}$ ]]
api=repos/edgepillar/zenon-btc-vault/actions
repository_id=1469913968

timeout 20s gh api "$api/runs/$run" | jq -e --argjson run "$run" --arg source "$source" \
  --argjson repo "$repository_id" '
  .id == $run and .head_sha == $source and .run_attempt == 1 and .event == "workflow_dispatch" and
  .path == ".github/workflows/zeno-release-e2e.yml" and .status == "completed" and .conclusion == "success" and
  .repository.id == $repo and .head_repository.id == $repo
' >/dev/null
jobs="$(timeout 20s gh api "$api/runs/$run/attempts/1/jobs?per_page=20")"
archives="$(timeout 20s gh api "$api/runs/$run/artifacts?per_page=50")"

jq -en --argjson run "$run" --arg source "$source" --argjson repo "$repository_id" \
  --argjson jobs "$jobs" --argjson archives "$archives" '
  def one($label):
    if length == 1 then .[0] else error("Expected one " + $label) end;
  def producer($name):
    [$jobs.jobs[] | select(.name == $name)] | one($name) |
    if .run_id == $run and .head_sha == $source and .run_attempt == 1 and
       .status == "completed" and .conclusion == "success"
    then . else error("Unqualified producer job: " + $name) end;
  def artifact($role; $job; $anchor; $offset):
    ([$job.steps[] | select(.name == $anchor and .conclusion == "success")] |
      one($anchor)) as $stage |
    ([$job.steps[] | select(.number == $stage.number + $offset and .conclusion == "success" and
      (.name | startswith("Run actions/upload-artifact@")))] | one($role + " upload")) as $upload |
    ("zeno-validity-release-" + $role) as $name |
    [$archives.artifacts[] | select(.name == $name)] | one($name) |
    if .expired == false and .size_in_bytes > 0 and .size_in_bytes <= 102400 and
       (.digest | test("^sha256:[0-9a-f]{64}$")) and .workflow_run.id == $run and
       .workflow_run.head_sha == $source and .workflow_run.repository_id == $repo and
       .workflow_run.head_repository_id == $repo and
       (.created_at | type) == "string" and ($stage.completed_at | type) == "string" and
       ($upload.started_at | type) == "string" and
       ($upload.completed_at | type) == "string" and
       $stage.completed_at <= $upload.started_at and
       $upload.started_at <= .created_at and .created_at <= $upload.completed_at
    then {id, name, bytes: .size_in_bytes, sha256: (.digest | ltrimstr("sha256:")), createdAt: .created_at,
          jobId: $job.id, uploadStep: $upload.number}
    else error("Archive does not match its producer upload: " + $name) end;
  select($jobs.total_count == ($jobs.jobs | length) and
         $archives.total_count == ($archives.artifacts | length)) |
  producer("Isolated devnet and regtest") as $release |
  producer("groth16") as $groth16 |
  ["tools", "core", "compress", "outer"] | map(producer(.)) |
  {runId: $run, runAttempt: 1, source: $source, artifacts: [
    artifact("proposal"; $release; "Capture the three pending calls and verify the selected target"; 1),
    artifact("registered-instance"; $release; "Register the proof instance and verifying key before Settlement submission"; 1),
    artifact("groth16"; $groth16; "Generate and verify the Groth16 proof for the same journal"; 1),
    artifact("acceptance"; $release; "Find the retained Settlement and checkpoint records"; 1),
    artifact("checkpoint"; $release; "Find the retained Settlement and checkpoint records"; 2),
    artifact("proof-b"; $release; "Verify Proof B and confirm the registered Taproot payout"; 1),
    artifact("result"; $release; "Bind the published release receipt to the native checkpoint"; 1)
  ]}
'
