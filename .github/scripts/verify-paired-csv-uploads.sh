#!/usr/bin/env bash
set -euo pipefail

# Bind each archive that the paired-csv replay reads through retained scripts
# to the successful upload step that produced it. The archive front-end in
# .github/archive-gh serves only the archives this lineage lists.
api=repos/edgepillar/zenon-btc-vault/actions
repository_id=1469913968

bind() {
  local run="$1" source="$2" workflow="$3" event="$4" conclusion="$5" uploads="$6" jobs archives
  [[ "$run" =~ ^[1-9][0-9]{0,13}$ && "$source" =~ ^[0-9a-f]{40}$ ]]
  timeout 20s gh api "$api/runs/$run/attempts/1" | jq -e --argjson run "$run" --arg source "$source" \
    --arg workflow "$workflow" --arg event "$event" --arg conclusion "$conclusion" --argjson repo "$repository_id" '
    .id == $run and .run_attempt == 1 and .head_sha == $source and .path == $workflow and .event == $event and
    .status == "completed" and .conclusion == $conclusion and
    .repository.id == $repo and .head_repository.id == $repo
  ' >/dev/null
  jobs="$(timeout 20s gh api "$api/runs/$run/attempts/1/jobs?per_page=100")"
  # GitHub deletes run artifacts after the retention period. The pinned evidence
  # manifest records the original artifact identity, size, digest and upload time.
  archives="$(timeout 20s python3 -B -m vault_evidence.evidence_archive run "$run")"
  jq -ce --argjson run "$run" --arg source "$source" --argjson jobs "$jobs" --argjson archives "$archives" '
    def one($label):
      if length == 1 then .[0] else error("Expected one " + $label) end;
    select($jobs.total_count == ($jobs.jobs | length)) |
    .[] as [$job_id, $job_name, $anchor, $offset, $artifact, $name] |
    ([$jobs.jobs[] | select(.id == $job_id)] | one($job_name)) as $job |
    if $job.name == $job_name and $job.run_id == $run and $job.run_attempt == 1 and $job.head_sha == $source and
       $job.status == "completed" and $job.conclusion == "success"
    then . else error("Unqualified producer job: " + $job_name) end |
    ([$job.steps[] | select(.name == $anchor and .conclusion == "success")] | one($anchor)) as $producer |
    ([$job.steps[] | select(.number == $producer.number + $offset and .conclusion == "success" and
      (.name | startswith("Run actions/upload-artifact@")))] | one($name + " upload")) as $upload |
    [$archives.artifacts[] | select(.artifact_id == $artifact)] | one($name) |
    if .artifact_name == $name and .bytes > 0 and (.sha256 | test("^[0-9a-f]{64}$")) and
       .workflow_run_id == $run and .workflow_run_head_sha == $source and
       (.created_at | type) == "string" and ($producer.completed_at | type) == "string" and
       ($upload.started_at | type) == "string" and ($upload.completed_at | type) == "string" and
       $producer.completed_at <= $upload.started_at and
       $upload.started_at <= .created_at and .created_at <= $upload.completed_at
    then {runId: $run, jobId: $job.id, uploadStep: $upload.number, id: .artifact_id, name: .artifact_name,
          bytes, sha256, createdAt: .created_at}
    else error("Archive does not match its producer upload: " + $name) end
  ' <<< "$uploads"
}

{
  # The release capture that the retained hydrate-capture.sh restores.
  bind 46930351236 963ecadddb77053b52d4d23f041df1d908fe8030 .github/workflows/zeno-payable-devnet.yml push success '[
    [143636947117, "capture", "Bind the pending proposal to admitted devnet inputs", 1, 15635210732, "payable-devnet-proposal"],
    [143636947117, "capture", "Bind the pending proposal to admitted devnet inputs", 2, 15636610222, "payable-devnet-checkpoint"],
    [143636947117, "capture", "Bind the pending proposal to admitted devnet inputs", 3, 15635355658, "payable-devnet-bitcoin-handoff"]
  ]'
  # The paired Proof A and acceptance that the retained select and replay scripts read.
  bind 47012441839 eb6b4bd2d15517119ab80fb33145adcb13b1b38c .github/workflows/zeno-payable-recursion.yml push success '[
    [143933442015, "recover-groth16", "Bind the recovered proof to its original outer input", 1, 15675442013, "payable-devnet-groth16-proof"],
    [143933776915, "submit", "Bind the acceptance evidence to the verified proof", 1, 15675978647, "payable-devnet-acceptance"]
  ]'
  # The Proof B that the retained recover script reads. A later SP1 job failed, so the run concluded with failure.
  bind 47014554731 1bcf3a77d0c7a82a1729bc6a5cf42ebef4b72a26 .github/workflows/zeno-payable-proof-b-live.yml push failure '[
    [143940649394, "proof-b", "Prove all 13 authenticated paths for the original packages", 1, 15683853146, "paired-devnet-proof-b"]
  ]'
} | jq -cse '{artifacts: .} | select((.artifacts | length) == 6 and (.artifacts | map(.id) | unique | length) == 6)'
