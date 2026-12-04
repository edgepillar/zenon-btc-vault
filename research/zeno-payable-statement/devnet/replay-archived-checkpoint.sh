#!/usr/bin/env bash
set -euo pipefail
umask 077

test "${GITHUB_ACTIONS:-}" = true
test "$(uname -s)" = Linux
work="$(mktemp -d "$RUNNER_TEMP/payable-signed-replay.XXXXXX")"
test "$(df -PB1 "$work" | awk 'NR == 2 { print $4 }')" -ge "$((11 * 1024**3))"
recorded="$work/recorded"
mkdir "$recorded"
research="$GITHUB_WORKSPACE/research"
source_dir="$research/zeno-payable-statement/devnet"
api="repos/$GITHUB_REPOSITORY/actions"
proposal_run=46930351236
proposal_source=963ecadddb77053b52d4d23f041df1d908fe8030
acceptance_run=47012441839
acceptance_source=eb6b4bd2d15517119ab80fb33145adcb13b1b38c

check_run() {
  local run="$1" source="$2" workflow="$3"
  timeout 20s gh api "$api/runs/$run/attempts/1" | jq -e \
    --argjson run "$run" --arg source "$source" --arg workflow "$workflow" '
    .id == $run and .run_attempt == 1 and .head_sha == $source and .event == "push" and
    .path == $workflow and .status == "completed" and .conclusion == "success"
  ' >/dev/null
}
check_job() {
  local job="$1" run="$2" source="$3" name="$4" step="$5"
  timeout 20s gh api "$api/jobs/$job" | jq -e --argjson job "$job" --argjson run "$run" \
    --arg source "$source" --arg name "$name" --arg step "$step" '
    .id == $job and .run_id == $run and .head_sha == $source and .run_attempt == 1 and
    .name == $name and .status == "completed" and .conclusion == "success" and
    any(.steps[]; .name == $step and .conclusion == "success")
  ' >/dev/null
}

check_run "$proposal_run" "$proposal_source" .github/workflows/zeno-payable-devnet.yml
check_run "$acceptance_run" "$acceptance_source" .github/workflows/zeno-payable-recursion.yml
check_job 143636947117 "$proposal_run" "$proposal_source" capture "Bind the pending proposal to admitted devnet inputs"
check_job 143933776915 "$acceptance_run" "$acceptance_source" submit "Replay the signed checkpoint and cut state without the nodes"
check_job 143933442015 "$acceptance_run" "$acceptance_source" recover-groth16 "Bind the recovered proof to its original outer input"

hydrate() {
  local kind="$1" name="$2" id="$3" size="$4" digest="$5" run="$6" source="$7"
  local artifact="$api/artifacts/$id"
  timeout 20s gh api "$artifact" | jq -e --arg name "$name" --argjson id "$id" \
    --argjson size "$size" --arg digest "$digest" --argjson run "$run" --arg source "$source" '
    .id == $id and .name == $name and .expired == false and
    .size_in_bytes == $size and .digest == ("sha256:" + $digest) and
    .workflow_run.id == $run and .workflow_run.head_sha == $source and
    .workflow_run.repository_id == (env.GITHUB_REPOSITORY_ID | tonumber)
  ' >/dev/null
  timeout 60s gh api --allow-escape-sequences "$artifact/zip" | python3 -B \
    "$source_dir/read-capture.py" "$kind" "$size" "$digest" "$recorded"
}
hydrate proposal payable-devnet-proposal 15635210732 14923 30ee34f19ebf031558a65b02ea85a9d89cc97ca8d1bd49e625611d8213af9839 \
  "$proposal_run" "$proposal_source"
hydrate archived-acceptance payable-devnet-acceptance 15675978647 24325 f09f38bfe0fb4579912aaedbb31aee1c06ad1b989cbe92719c10f78189fb927c \
  "$acceptance_run" "$acceptance_source"
hydrate groth16 payable-devnet-groth16-proof 15675442013 2705 fab9c5ad4eeb722e577b72077341de5d517602cd4b39fbb9048ac24a0cf5ded7 \
  "$acceptance_run" "$acceptance_source"

(
  cd "$recorded"
  awk '
    BEGIN { split("acceptance.json native.json native-checkpoint.json native-replay.json payable-authorizations.json bitcoin-registration.json", files) }
    NF != 2 || length($1) != 64 || $1 ~ /[^0-9a-f]/ || $2 != files[NR] { invalid = 1 }
    END { exit(invalid || NR != 6) }
  ' acceptance.sha256
  sha256sum --check --strict acceptance.sha256
  cmp fixture.sha256 <(sha256sum fixture.json)
  jq -e --arg source "$acceptance_source" --argjson run "$acceptance_run" \
    --argjson captureRun "$proposal_run" --arg fixtureSha256 "$(sha256sum < fixture.json | cut -d ' ' -f 1)" \
    --arg acceptanceSha256 "$(sha256sum < acceptance.json | cut -d ' ' -f 1)" \
    --arg checkpointSha256 "$(sha256sum < native-checkpoint.json | cut -d ' ' -f 1)" '
    .schema == 1 and .repository == env.GITHUB_REPOSITORY and .source == $source and .run == $run and .attempt == 1 and
    .captureRun == $captureRun and .captureArtifact == 15635210732 and
    .groth16Artifact == 15675442013 and .groth16Attempt == 1 and .fixtureSha256 == $fixtureSha256 and
    .acceptanceSha256 == $acceptanceSha256 and .checkpointSha256 == $checkpointSha256
  ' submission.json >/dev/null
)
mv "$recorded/native-replay.json" "$work/archived-native-replay.json"
GOPROXY=off GOSUMDB=off timeout 3m go build -trimpath -o "$work/verify-signatures" \
  "$research/zeno-native-checkpoint/verify-signatures.go"
bash "$source_dir/replay-signed.sh" "$recorded" "$work/verify-signatures"
jq -e --slurpfile archived "$work/archived-native-replay.json" '. == $archived[0]' \
  "$recorded/native-replay.json" >/dev/null
printf 'ARCHIVED_PAYABLE_CHECKPOINT_MATCH %s %s\n' "$acceptance_source" "$acceptance_run"
