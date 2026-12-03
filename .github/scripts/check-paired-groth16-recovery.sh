#!/usr/bin/env bash
set -euo pipefail

test "$GITHUB_REPOSITORY" = edgepillar/zenon-btc-vault
api="repos/$GITHUB_REPOSITORY/actions"
timeout 20s gh api "$api/runs/$RECOVERY_ORIGIN_RUN" | jq -e '
  .id == (env.RECOVERY_ORIGIN_RUN | tonumber) and .run_attempt == 1 and
  .head_sha == env.RECOVERY_ORIGIN_REVISION and .repository.id == (env.GITHUB_REPOSITORY_ID | tonumber) and
  .event == "push" and .path == ".github/workflows/zeno-payable-recursion.yml"
' >/dev/null
jobs="$(timeout 20s gh api "$api/runs/$RECOVERY_ORIGIN_RUN/attempts/1/jobs?per_page=100")"
jq -e '
  any(.jobs[]; .id == (env.RECOVERY_ORIGIN_JOB | tonumber) and .name == "groth16" and
      .head_sha == env.RECOVERY_ORIGIN_REVISION and .run_attempt == 1)
' <<< "$jobs" >/dev/null
artifacts="$(timeout 20s gh api "$api/runs/$RECOVERY_ORIGIN_RUN/artifacts?per_page=100")"
if jq -e 'any(.jobs[]; .name == "submit" and
     (.status != "completed" or .conclusion == "success"))' <<< "$jobs" >/dev/null ||
   jq -e 'any(.artifacts[]; .expired == false and
     (.name == "payable-devnet-groth16-proof" or .name == "payable-devnet-acceptance"))' <<< "$artifacts" >/dev/null; then
  printf 'ready=false\n' >> "$GITHUB_OUTPUT"
  echo 'PAYABLE_GROTH16_RECOVERY_DEFERRED original publication or submission observed'
else
  printf 'ready=true\n' >> "$GITHUB_OUTPUT"
  echo 'PAYABLE_GROTH16_RECOVERY_AVAILABLE original publication and submission pending'
fi
