#!/usr/bin/env bash
set -euo pipefail
umask 077

test "${GITHUB_ACTIONS:-}" = true
test "$(uname -s)" = Linux
case "$1" in
  payable-paired-replay|payable-paired-core)
    run=47438495555 job=145409753458 source=f85ea151daadd6e44c00b6d5c1a1c4a28c46ce3d
    workflow=research-replays event=workflow_dispatch producer=payable-capture suffix=-1
    ;;
  payable-paired-replay-historical)
    run=46930351236 job=143636947117 source=963ecadddb77053b52d4d23f041df1d908fe8030
    workflow=zeno-payable-devnet event=push producer=capture suffix=
    ;;
  *) exit 2 ;;
esac
api="repos/$GITHUB_REPOSITORY/actions"
repo="$GITHUB_REPOSITORY_ID"
timeout 20s gh api "$api/runs/$run/attempts/1" | jq -e --argjson run "$run" \
  --argjson repo "$repo" --arg source "$source" --arg workflow ".github/workflows/$workflow.yml" --arg event "$event" '
  .id == $run and .run_attempt == 1 and .head_sha == $source and .event == $event and .path == $workflow and
  .repository.id == $repo and .head_repository.id == $repo and .status == "completed" and .conclusion == "success"
' >/dev/null
uploads="$(timeout 20s gh api "$api/jobs/$job" | jq -ce --argjson run "$run" --argjson job "$job" \
  --arg source "$source" --arg producer "$producer" '
  select(.id == $job and .run_id == $run and .run_attempt == 1 and .head_sha == $source and
         .name == $producer and .status == "completed" and .conclusion == "success") |
  .steps as $steps |
  [$steps[] | select(.name == "Bind the pending proposal to admitted devnet inputs" and .conclusion == "success")] |
  select(length == 1) | .[0] as $capture |
  [range(1; 4) as $offset | $steps[] | select(.number == $capture.number + $offset and
    .name == "Run actions/upload-artifact@b7c566a772e6b6bfb58ed0dc250532a479d7789f" and .conclusion == "success" and
    (.started_at | type) == "string" and (.completed_at | type) == "string" and
    ($capture.completed_at | type) == "string" and .started_at >= $capture.completed_at)] |
  select(length == 3)
')"
artifacts="$(timeout 20s gh api "$api/runs/$run/artifacts?per_page=10" | jq -ce '
  select(.total_count == 3 and (.artifacts | length) == 3) | .artifacts
')"

test "$(df -PB1 "$RUNNER_TEMP" | awk 'NR == 2 {print $4}')" -ge "$((11 * 1024**3))"
work="$(mktemp -d "$RUNNER_TEMP/payable-paired-replay.XXXXXX")"
recorded="$work/recorded"
bitcoin="$work/bitcoin"
mkdir "$recorded" "$bitcoin"
reader="$GITHUB_WORKSPACE/research/zeno-payable-statement/devnet/read-capture.py"

hydrate() {
  local role="$1" destination="$2" offset="$3" row id size digest
  row="$(jq -er --arg name "payable-devnet-$role$suffix" --argjson upload "$offset" \
    --argjson steps "$uploads" --argjson run "$run" --argjson repo "$repo" --arg source "$source" '
    $steps[$upload] as $step |
    [.[] | select(.name == $name)] | select(length == 1) | .[0] |
    select(.expired == false and (.digest | test("^sha256:[0-9a-f]{64}$")) and
           .workflow_run.id == $run and .workflow_run.head_sha == $source and
           .workflow_run.repository_id == $repo and .workflow_run.head_repository_id == $repo and
           (.created_at | type) == "string" and $step.started_at <= .created_at and .created_at <= $step.completed_at) |
    [.id, .size_in_bytes, (.digest | ltrimstr("sha256:"))] | @tsv
  ' <<<"$artifacts")"
  IFS=$'\t' read -r id size digest <<<"$row"
  timeout 60s gh api --allow-escape-sequences "$api/artifacts/$id/zip" |
    python3 -B "$reader" "$role" "$size" "$digest" "$destination"
  jq -cn --argjson id "$id" --argjson bytes "$size" --arg sha256 "$digest" \
    '{$id,$bytes,$sha256}' > "$work/$role.json"
  printf 'PAIRED_CAPTURE_ARTIFACT %s %s %s\n' "$role" "$id" "$digest"
}

hydrate proposal "$recorded" 0
hydrate checkpoint "$recorded" 1
hydrate bitcoin-handoff "$bitcoin" 2
unset GH_TOKEN
(
  cd "$recorded"
  sha256sum pending.json assigned-inputs.json proposal.json statement.json targets.json checkpoint.tar |
    cmp - capture.sha256
)
{
  digest="$(sha256sum <"$recorded/capture.sha256")"
  printf '%s  capture.sha256\n' "${digest%% *}"
  digest="$(sha256sum <"$bitcoin/bitcoin-handoff.json")"
  printf '%s  bitcoin-handoff.json\n' "${digest%% *}"
} | cmp - "$bitcoin/release-capture.sha256"
cmp "$recorded/targets.json" "$bitcoin/targets.json"

(
  cd "$GITHUB_WORKSPACE/regtest-source"
  test "$(git rev-parse HEAD)" = b2c12f9d3abf05a2dc1da7bf975a51ce6100e88c
  bash .github/scripts/install-bitcoind.sh "$work"
  timeout 2m python3 -B -m vault_evidence.multi_asset_regtest check-handoff "$bitcoin" "$work/bitcoind"
)
journal="$(jq -er '.journal | select(test("^[0-9a-f]{64}$"))' "$recorded/statement.json")"
release_digest="$(sha256sum <"$bitcoin/release-capture.sha256" | cut -d ' ' -f 1)"
capture="$(jq -cn --arg repository "$GITHUB_REPOSITORY" --argjson run "$run" --argjson job "$job" \
  --arg source "$source" --arg journal "$journal" --arg releaseCaptureSha256 "$release_digest" \
  --slurpfile proposal "$work/proposal.json" --slurpfile checkpoint "$work/checkpoint.json" \
  --slurpfile bitcoin "$work/bitcoin-handoff.json" \
  '{schema:1,$repository,$run,$job,attempt:1,$source,$journal,$releaseCaptureSha256,
    proposal:$proposal[0],checkpoint:$checkpoint[0],bitcoinHandoff:$bitcoin[0]}')"
printf 'capture=%s\n' "$capture" >> "$GITHUB_OUTPUT"
printf 'directory=%s\n' "$work" >> "$GITHUB_OUTPUT"
printf 'PAYABLE_PAIRED_CAPTURE_VERIFIED %s %s 1 %s\n' "$source" "$run" "$release_digest"
