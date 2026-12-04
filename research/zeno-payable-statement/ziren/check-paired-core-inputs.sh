#!/usr/bin/env bash
set -euo pipefail
umask 077

test "${GITHUB_ACTIONS:-}" = true
source "$GITHUB_WORKSPACE/research/zeno-payable-statement/devnet/qualified-capture.sh"
test "$PAIRED_CAPTURE_JSON" != null
input_fields="$(jq -er '[.guestJob,.inputArchive.id,.inputArchive.bytes,.inputArchive.sha256] | @tsv' <<< "$paired_proving")"
IFS=$'\t' read -r CORE_INPUTS_JOB CORE_INPUTS_ARTIFACT CORE_INPUTS_ARCHIVE_BYTES CORE_INPUTS_ARCHIVE_SHA256 <<< "$input_fields"
export CORE_INPUTS_JOB CORE_INPUTS_ARTIFACT CORE_INPUTS_ARCHIVE_BYTES CORE_INPUTS_ARCHIVE_SHA256
[[ "$CORE_INPUTS_ARTIFACT" =~ ^[1-9][0-9]*$ && "$CORE_INPUTS_ARCHIVE_SHA256" =~ ^[a-f0-9]{64}$ ]]
api="repos/$GITHUB_REPOSITORY/actions"
test "$(df -PB1 "$RUNNER_TEMP" | awk 'NR == 2 { print $4 }')" -ge "$((11 * 1024**3))"
work="$(mktemp -d "$RUNNER_TEMP/payable-core-input-audit.XXXXXX")"
mkdir "$work/proposal"

verify_capture_producer
verify_paired_registration "$work/registration"
hydrate_capture_archive proposal "$CAPTURE_ARTIFACT" "$CAPTURE_BYTES" "$CAPTURE_SHA256" "$work/proposal"

window="$(timeout 20s gh api "$api/jobs/$CORE_INPUTS_JOB" | jq -ce '
  select(.id == (env.CORE_INPUTS_JOB | tonumber) and .run_id == (env.PAIRED_CORE_RUN | tonumber) and
         .run_attempt == (env.PAIRED_CORE_ATTEMPT | tonumber) and .head_sha == env.PAIRED_CORE_SOURCE and
         .name == "payable-guest" and .status == "completed" and .conclusion == "success") |
  .steps as $steps |
  select(any($steps[]; .name == "Check the journal, guest key and refusal controls" and .conclusion == "success")) |
  [$steps[] | select(.name == "Record the qualified Core inputs" and .conclusion == "success")] |
  select(length == 1) | .[0] as $manifest |
  [$steps[] | select(.number == $manifest.number + 1 and .conclusion == "success" and
    .name == "Run actions/upload-artifact@b7c566a772e6b6bfb58ed0dc250532a479d7789f" and
    ($manifest.completed_at | type) == "string" and (.started_at | type) == "string" and
    (.completed_at | type) == "string" and .started_at >= $manifest.completed_at)] |
  select(length == 1) | .[0] | {started_at,completed_at}
')"
artifact="$api/artifacts/$CORE_INPUTS_ARTIFACT"
timeout 20s gh api "$artifact" | jq -e --argjson window "$window" '
  .id == (env.CORE_INPUTS_ARTIFACT | tonumber) and .name == ("payable-core-inputs-" + env.PAIRED_CORE_ATTEMPT) and
  .expired == false and .size_in_bytes == (env.CORE_INPUTS_ARCHIVE_BYTES | tonumber) and
  .digest == ("sha256:" + env.CORE_INPUTS_ARCHIVE_SHA256) and
  .workflow_run.id == (env.PAIRED_CORE_RUN | tonumber) and .workflow_run.head_sha == env.PAIRED_CORE_SOURCE and
  .workflow_run.repository_id == (env.GITHUB_REPOSITORY_ID | tonumber) and
  .workflow_run.head_repository_id == .workflow_run.repository_id and
  (.created_at | type) == "string" and $window.started_at <= .created_at and .created_at <= $window.completed_at
' >/dev/null
timeout --kill-after=5s 90s gh api --allow-escape-sequences "$artifact/zip" |
  python3 -B -m vault_evidence.payable_core_inputs "$capture_directory/paired-capture.json" "$work/proposal" \
    "$CORE_INPUTS_ARTIFACT" "$CORE_INPUTS_ARCHIVE_BYTES" "$CORE_INPUTS_ARCHIVE_SHA256" \
    "$CAPTURE_GUEST_KEY" "$CAPTURE_GUEST_ELF" > "$work/core-input-audit.json"
printf 'PAYABLE_CORE_INPUTS_AUDITED %s\n' "$(cat "$work/core-input-audit.json")"
printf 'PAYABLE_CORE_INPUTS_AUDIT=%s\n' "$work/core-input-audit.json" >> "$GITHUB_ENV"
