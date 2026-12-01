#!/usr/bin/env bash
set -euo pipefail
umask 077

work="$1"
[[ "$SOURCE_RUN" =~ ^[1-9][0-9]{0,13}$ && "$SOURCE_SHA" =~ ^[0-9a-f]{40}$ ]]
[[ "$GITHUB_REPOSITORY" == edgepillar/zenon-btc-vault && "$GITHUB_REPOSITORY_ID" == 1469913968 ]]
repo="repos/$GITHUB_REPOSITORY/actions"
run="$repo/runs/$SOURCE_RUN"
if [[ "$SOURCE_RUN" == 46115346873 && "$SOURCE_SHA" == e897ff850c35bddc57e8e094db10f45b7ab9dbdf ]]; then
  profile=observed
  workflow=.github/workflows/zeno-validity-regtest-release.yml
  event=push
else
  profile=signed
  workflow=.github/workflows/zeno-release-e2e.yml
  event=workflow_dispatch
fi

source_conclusion() {
  timeout 20s gh api "$1" | jq -er --arg workflow "$workflow" --arg event "$event" --arg profile "$profile" '
    select(.id == (env.SOURCE_RUN | tonumber) and .run_attempt == 1 and
    .repository.id == (env.GITHUB_REPOSITORY_ID | tonumber) and
    .head_repository.id == .repository.id and .head_sha == env.SOURCE_SHA and
    .path == $workflow and .event == $event and .status == "completed" and
    (.conclusion == "success" or ($profile == "signed" and .conclusion == "failure"))) | .conclusion
  '
}
conclusion="$(source_conclusion "$run")"
[[ "$(source_conclusion "$run/attempts/1")" == "$conclusion" ]]

jobs="$(timeout 20s gh api "$run/attempts/1/jobs?per_page=20" | jq -ce --arg profile "$profile" --arg conclusion "$conclusion" '
  def source_job($name; $result):
    [.jobs[] | select(.name == $name)] |
    if length == 1 then .[0] else error("Expected a unique source job") end |
    select(.head_sha == env.SOURCE_SHA and .status == "completed" and .conclusion == $result);
  def passed($name):
    any(.steps[]; .name == $name and .conclusion == "success");
  def ordered_before($first; $second):
    [.steps[] | select(.name == $first and .conclusion == "success") | .completed_at] as $end |
    [.steps[] | select(.name == $second and .conclusion == "success") | .started_at] as $start |
    ($end | length) == 1 and ($start | length) == 1 and
    ($end[0] | type) == "string" and ($start[0] | type) == "string" and $end[0] <= $start[0];
  def ordered($names):
    . as $job |
    all(range(0; ($names | length) - 1); . as $i | $job | ordered_before($names[$i]; $names[$i + 1]));
  def upload_window($name):
    [.steps[] | select(.name == $name and .conclusion == "success") |
      {startedAt: .started_at, completedAt: .completed_at}] |
    if length == 1 and (.[0].startedAt | type) == "string" and
      (.[0].completedAt | type) == "string" and .[0].startedAt <= .[0].completedAt
    then .[0] else error("Expected a unique successful upload step with valid timestamps") end;
  (if any(.jobs[]; .name == "Hosted SP1 devnet and regtest" and .conclusion != "skipped")
    then "Hosted SP1 devnet and regtest" else "Isolated devnet and regtest" end) as $release_name |
  source_job($release_name; "success") as $release |
  "Register the proof instance and verifying key before Settlement submission" as $register |
  "Apply the native checkpoint gate before the registered regtest release" as $settle |
  "Seal the complete Praxis ciphertext before Settlement submission" as $seal |
  "Prove the native release statement before the Bitcoin spend" as $proof_b |
  "Verify Proof B and confirm the registered Taproot payout" as $confirm |
  "Bind the published release receipt to the native checkpoint" as $receipt |
  select($release | passed($settle) and passed($receipt) and
    ($profile == "observed" or passed("Replay the signed checkpoint after stopping the devnet"))) |
  ($release | passed($register)) as $registered |
  ($release | passed($seal)) as $praxis |
  ($release | passed("Wrap the registered Proof B with SP1")) as $sp1 |
  (if $sp1 then "Upload the public Praxis seal and SP1 verifier"
    else "Upload the public Praxis seal and wrapper verifier" end) as $seal_upload |
  "Upload the verified SP1 proof" as $sp1_upload |
  select(($registered | not) or ($profile == "signed" and ($release |
    ordered([$register, $settle, "Select the native release instance and check refusal without Proof B",
             $proof_b, $confirm, $receipt])))) |
  select(($praxis | not) or ($registered and ($release |
    ordered([$register, $seal, $seal_upload, $settle])))) |
  select(($sp1 | not) or ($praxis and ($release |
    ordered([$register, "Verify the same-run Proof A before sealing", $seal]) and
    ordered([$proof_b, "Wrap the registered Proof B with SP1", $sp1_upload, $confirm])))) |
  (if $conclusion == "success" then
    source_job("groth16"; "success") as $proof |
    select($profile == "signed" or ($proof.id == 140935052772 and $release.id == 140887845505)) |
    {groth16: $proof.id, release: $release.id}
  else
    source_job("groth16"; "failure") as $primary |
    source_job("groth16-retry"; "success") as $proof |
    select($profile == "signed" and ($release | passed("Wait for the same-run Groth16 artifact")) and
      ($proof | passed("Confirm the runner communication failure on this attempt") and
        passed("Generate and verify the Groth16 proof for the same journal"))) |
    select(.total_count == (.jobs | length) and all(.jobs[];
      .head_sha == env.SOURCE_SHA and .status == "completed" and
      (.id == $primary.id or .conclusion == "success" or .conclusion == "skipped"))) |
    select(. as $attempt | all(["tools", "core", "compress", "outer"][]; . as $name |
      any($attempt.jobs[]; .name == $name and .conclusion == "success"))) |
    {groth16: $proof.id, primaryGroth16: $primary.id, release: $release.id}
  end) + {registeredProofB: $registered, praxisCiphertext: $praxis} +
    (if $sp1 then {sp1ProofB: true, archiveUploadWindows: {
      "praxis-sp1-seal": ($release | upload_window($seal_upload)),
      "sp1-proof-b": ($release | upload_window($sp1_upload))}}
    elif $praxis then {archiveUploadWindows: {"praxis-seal": ($release | upload_window($seal_upload))}}
    else {} end)
')"

proof_archive=groth16
if [[ "$conclusion" == failure ]]; then
  primary="$(jq -er '.primaryGroth16 | tostring | select(test("^[1-9][0-9]{0,13}$"))' <<<"$jobs")"
  timeout 20s gh api "repos/$GITHUB_REPOSITORY/check-runs/$primary/annotations?per_page=20" | jq -e '
    any(.[]; .annotation_level == "failure" and (.message | startswith("The hosted runner lost communication with the server.")))
  ' >/dev/null
  proof_archive=groth16-retry
fi

archives="$(timeout 20s gh api "$run/artifacts?per_page=20" | jq -ce --arg profile "$profile" --arg proofArchive "$proof_archive" \
  --argjson jobs "$jobs" '
  def required($name):
    (if $name == "groth16" then $proofArchive else $name end) as $variant |
    (($jobs.archiveUploadWindows // {})[$name]) as $window |
    [.artifacts[] | select(.name == ("zeno-validity-release-" + $variant))] |
    if length == 1 then .[0] else error("Expected a unique source artifact") end |
    select(.expired == false and .size_in_bytes > 0 and .size_in_bytes <= 102400 and
      (.digest | test("^sha256:[0-9a-f]{64}$")) and
      .workflow_run.id == (env.SOURCE_RUN | tonumber) and
      .workflow_run.repository_id == (env.GITHUB_REPOSITORY_ID | tonumber) and
      .workflow_run.head_repository_id == .workflow_run.repository_id and .workflow_run.head_sha == env.SOURCE_SHA and
      ($window == null or ((.created_at | type) == "string" and
        .created_at >= $window.startedAt and .created_at <= $window.completedAt))) |
    {name: $name, artifactName: .name, id, bytes: .size_in_bytes, sha256: (.digest | ltrimstr("sha256:"))} +
      (if $window == null then {} else {createdAt: .created_at} end);
  ([required("proposal"), required("groth16"), required("acceptance"), required("result")] +
    (if $jobs.registeredProofB then [required("registered-instance"), required("proof-b")] else [] end) +
    (if $jobs.sp1ProofB then [required("praxis-sp1-seal"), required("sp1-proof-b")]
     elif $jobs.praxisCiphertext then [required("praxis-seal")] else [] end)) |
  select(length == (if $jobs.sp1ProofB then 8 elif $jobs.praxisCiphertext then 7 elif $jobs.registeredProofB then 6 else 4 end)) |
  select($profile == "signed" or map(.id) == [15251742907, 15258302605, 15258627316, 15258602477])
')"

while IFS=$'\t' read -r name artifact bytes digest; do
  [[ "$artifact" =~ ^[1-9][0-9]{0,13}$ ]]
  timeout --kill-after=5s 30s gh api --allow-escape-sequences "$repo/artifacts/$artifact/zip" |
    python3 -B -m vault_evidence.native_release unpack "$work" "$name" "$profile" "$bytes" "$digest"
done < <(jq -r '.[] | [.name, .id, .bytes, .sha256] | @tsv' <<<"$archives")

[[ "$(source_conclusion "$run")" == "$conclusion" ]]
jq -cn --arg profile "$profile" --arg workflow "$workflow" --arg conclusion "$conclusion" --argjson jobs "$jobs" --argjson archives "$archives" '
  {runId: (env.SOURCE_RUN | tonumber), runAttempt: 1, headSha: env.SOURCE_SHA, profile: $profile,
   repositoryId: (env.GITHUB_REPOSITORY_ID | tonumber), workflow: $workflow, runConclusion: $conclusion,
   jobs: $jobs, archives: $archives}
' > "$work/source.json"
