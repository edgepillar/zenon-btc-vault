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

check_run() {
  timeout 20s gh api "$1" | jq -e --arg workflow "$workflow" --arg event "$event" '
    .id == (env.SOURCE_RUN | tonumber) and .run_attempt == 1 and
    .repository.id == (env.GITHUB_REPOSITORY_ID | tonumber) and
    .head_repository.id == .repository.id and .head_sha == env.SOURCE_SHA and
    .path == $workflow and .event == $event and .status == "completed" and .conclusion == "success"
  ' >/dev/null
}
check_run "$run"
check_run "$run/attempts/1"

jobs="$(timeout 20s gh api "$run/attempts/1/jobs?per_page=20" | jq -ce --arg profile "$profile" '
  def successful($name):
    [.jobs[] | select(.name == $name and .head_sha == env.SOURCE_SHA and .conclusion == "success")] |
    if length == 1 then .[0] else error("Expected a unique successful source job") end;
  def passed($name):
    any(.steps[]; .name == $name and .conclusion == "success");
  successful("groth16") as $proof |
  successful("Isolated devnet and regtest") as $release |
  select($release | passed("Apply the native checkpoint gate before the registered regtest release") and
    passed("Bind the published release receipt to the native checkpoint") and
    ($profile == "observed" or passed("Replay the signed checkpoint after stopping the devnet"))) |
  select($profile == "signed" or ($proof.id == 140935052772 and $release.id == 140887845505)) |
  {groth16: $proof.id, release: $release.id}
')"

archives="$(timeout 20s gh api "$run/artifacts?per_page=20" | jq -ce --arg profile "$profile" '
  def required($name):
    [.artifacts[] | select(.name == ("zeno-validity-release-" + $name))] |
    if length == 1 then .[0] else error("Expected a unique source artifact") end |
    select(.expired == false and .size_in_bytes > 0 and .size_in_bytes <= 102400 and
      (.digest | test("^sha256:[0-9a-f]{64}$")) and
      .workflow_run.id == (env.SOURCE_RUN | tonumber) and
      .workflow_run.repository_id == (env.GITHUB_REPOSITORY_ID | tonumber) and
      .workflow_run.head_repository_id == .workflow_run.repository_id and .workflow_run.head_sha == env.SOURCE_SHA) |
    {name: $name, id, bytes: .size_in_bytes, sha256: (.digest | ltrimstr("sha256:"))};
  [required("proposal"), required("groth16"), required("acceptance"), required("result")] |
  select(length == 4) |
  select($profile == "signed" or map(.id) == [15251742907, 15258302605, 15258627316, 15258602477])
')"

while IFS=$'\t' read -r name artifact bytes digest; do
  [[ "$artifact" =~ ^[1-9][0-9]{0,13}$ ]]
  timeout --kill-after=5s 30s gh api --allow-escape-sequences "$repo/artifacts/$artifact/zip" |
    python3 -B -m vault_evidence.native_release unpack "$work" "$name" "$profile" "$bytes" "$digest"
done < <(jq -r '.[] | [.name, .id, .bytes, .sha256] | @tsv' <<<"$archives")

check_run "$run"
jq -cn --arg profile "$profile" --arg workflow "$workflow" --argjson jobs "$jobs" --argjson archives "$archives" '
  {runId: (env.SOURCE_RUN | tonumber), runAttempt: 1, headSha: env.SOURCE_SHA, profile: $profile,
   repositoryId: (env.GITHUB_REPOSITORY_ID | tonumber), workflow: $workflow, jobs: $jobs, archives: $archives}
' > "$work/source.json"
