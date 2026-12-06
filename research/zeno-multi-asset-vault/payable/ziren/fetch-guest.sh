#!/usr/bin/env bash
set -euo pipefail
umask 077

work="$1"
pin="$(dirname "${BASH_SOURCE[0]}")/qualified-guest.json"
repo=edgepillar/zenon-btc-vault
test "${GITHUB_ACTIONS:-}" = true
test "${GITHUB_REPOSITORY:-}" = "$repo"
test -n "${GH_TOKEN:-}"
read -r run attempt artifact < <(jq -er '[.run, .attempt, .artifact] | @tsv' "$pin")

timeout 30s gh api "repos/$repo/actions/runs/$run/attempts/$attempt" |
  jq -e --slurpfile pin "$pin" '
    $pin[0] as $p | .id == $p.run and .run_attempt == $p.attempt and .head_sha == $p.source
    and .event == "workflow_dispatch" and .path == ".github/workflows/zeno-release-e2e.yml"
    and .conclusion == "success"
  ' >/dev/null
timeout 30s gh api "repos/$repo/actions/runs/$run/attempts/$attempt/jobs" |
  jq -e --slurpfile pin "$pin" '
    $pin[0] as $p | any(.jobs[]; .id == $p.job and .head_sha == $p.source and .name == "payable-guest"
        and .conclusion == "success"
        and any(.steps[]; .name == "Run the original witness with the current payable guest"
                and .conclusion == "success")
        and any(.steps[]; (.name | startswith("Run actions/upload-artifact@")) and .conclusion == "success"))
  ' >/dev/null
timeout 30s gh api "repos/$repo/actions/artifacts/$artifact" |
  jq -e --slurpfile pin "$pin" '
    $pin[0] as $p | .id == $p.artifact and .expired == false and .name == "current-payable-guest"
    and .workflow_run.id == $p.run and .workflow_run.head_sha == $p.source
    and .size_in_bytes == $p.bytes and .digest == ("sha256:" + $p.archiveSha256)
  ' >/dev/null
timeout 120s gh api "repos/$repo/actions/artifacts/$artifact/zip" |
  env -u GH_TOKEN python3 -B -m vault_evidence.payable_capture "$work/guest" "$pin"
