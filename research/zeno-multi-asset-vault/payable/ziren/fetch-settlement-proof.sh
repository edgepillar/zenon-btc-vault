#!/usr/bin/env bash
set -euo pipefail
umask 077

work="$1"
source_dir=research/zeno-multi-asset-vault/payable/ziren
repo=edgepillar/zenon-btc-vault
test "${GITHUB_ACTIONS:-}" = true
test "${GITHUB_REPOSITORY:-}" = "$repo"
test -n "${GH_TOKEN:-}"
[[ "$2" =~ ^([1-9][0-9]{0,15}):([1-9][0-9]{0,2}):([a-f0-9]{40})$ ]]
run="${BASH_REMATCH[1]}"
attempt="${BASH_REMATCH[2]}"
head="${BASH_REMATCH[3]}"
api="repos/$repo/actions"

timeout 30s gh api "$api/runs/$run/attempts/$attempt" |
  jq -e --argjson run "$run" --argjson attempt "$attempt" --arg head "$head" '
    .id == $run and .run_attempt == $attempt and .head_sha == $head and
    .workflow_id == 433689798 and .path == ".github/workflows/zeno-checks.yml" and .event == "workflow_dispatch" and
    .status == "completed" and .conclusion == "success"
  ' >/dev/null
job="$(timeout 30s gh api "$api/runs/$run/attempts/$attempt/jobs" |
  jq -er --arg head "$head" '
    [.jobs[] | select(.name == "payable-groth16" and .head_sha == $head and
      .status == "completed" and .conclusion == "success" and
      any(.steps[]; .name == "Generate and verify the payable Groth16 proof" and .conclusion == "success") and
      any(.steps[]; (.name | startswith("Run actions/upload-artifact@")) and .conclusion == "success"))] |
    select(length == 1) | .[0].id
  ')"

for file in "$source_dir/qualified-guest.json" "$source_dir/qualified-recursion.json" \
    "$source_dir/run-recursion-stage.sh" "$source_dir/select-recursion-inputs.sh" research/zeno-validity-devnet/prove.sh; do
  actual="$(timeout 30s gh api "repos/$repo/contents/$file?ref=$head" --jq .sha)"
  test "$actual" = "$(git hash-object "$file")"
done
selection="$(timeout 30s gh api "$api/runs/$run/artifacts?per_page=100" |
  jq -ce --argjson run "$run" --argjson attempt "$attempt" --argjson job "$job" --arg head "$head" '
    [.artifacts[] | select(.name == ("current-payable-groth16-" + ($attempt|tostring)) and
      .expired == false and .workflow_run.id == $run and .workflow_run.head_sha == $head and
      .size_in_bytes > 0 and .size_in_bytes <= 32768 and (.digest | test("^sha256:[a-f0-9]{64}$")))] |
    select(length == 1) | .[0] |
    {artifact:.id, bytes:.size_in_bytes, archiveSha256:(.digest|ltrimstr("sha256:")), source:$head, $run, $attempt, $job}
  ')"
artifact="$(jq -er .artifact <<< "$selection")"
fixture_sha="$(timeout 90s gh api "$api/artifacts/$artifact/zip" |
  env -u GH_TOKEN python3 -B -m vault_evidence.payable_groth16 select "$work" "$selection" "$source_dir")"
[[ "$fixture_sha" =~ ^[a-f0-9]{64}$ ]]
printf 'VAULT_FIXTURE_SHA256=%s\n' "$fixture_sha" >> "$GITHUB_ENV"
printf 'PAYABLE_GROTH16_SELECTED %s %s %s %s\n' "$run" "$attempt" "$artifact" "$fixture_sha"
