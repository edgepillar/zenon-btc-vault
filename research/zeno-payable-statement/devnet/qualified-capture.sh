#!/usr/bin/env bash

# The same attempt captured the pending batch and replayed it in the pinned guest.
export CAPTURE_RUN=47421673840 CAPTURE_ATTEMPT=1
export CAPTURE_SOURCE=4809e6ab884304940debee9951054d33b65b2c3d
export CAPTURE_ARTIFACT=15890746524 CAPTURE_NAME=payable-devnet-proposal-1 CAPTURE_BYTES=14935
export CAPTURE_SHA256=1b73cf13ab4d358406076050eb1ec50ee0184d9e80e1e44cb45de105dc9c3cfc
export CAPTURE_CHECKPOINT_ARTIFACT=15891466153 CAPTURE_CHECKPOINT_BYTES=8955002
export CAPTURE_CHECKPOINT_SHA256=fefe56c65aeef36ec51f52fdf1798df6dea87083964c99bfaa82497fe462988a
export CAPTURE_GUEST_KEY=0x00c06ba6d395193064d37dc4532633650cea85727adc972bf767575b88ee87da
export CAPTURE_GUEST_ELF=bede918cd3d285cd5cca9b6806f2767797a66df0a924e5a822b5eb47bc0616dd
export PAIRED_CAPTURE_JSON=null
capture_directory="${BASH_SOURCE[0]%/*}"

case "${PAYABLE_CAPTURE_VARIANT:-qualified}" in
  qualified) ;;
  paired)
    PAIRED_CAPTURE_JSON="$(jq -ce .pairedCapture "$capture_directory/paired-capture.json")"
    paired_proving="$(jq -ce .proving "$capture_directory/paired-capture.json")"
    capture_fields="$(jq -er '
      [.run,.attempt,.source,.job,.proposal.id,.proposal.bytes,.proposal.sha256,
       .checkpoint.id,.checkpoint.bytes,.checkpoint.sha256] | @tsv
    ' <<< "$PAIRED_CAPTURE_JSON")"
    IFS=$'\t' read -r CAPTURE_RUN CAPTURE_ATTEMPT CAPTURE_SOURCE CAPTURE_JOB CAPTURE_ARTIFACT CAPTURE_BYTES \
      CAPTURE_SHA256 CAPTURE_CHECKPOINT_ARTIFACT CAPTURE_CHECKPOINT_BYTES CAPTURE_CHECKPOINT_SHA256 <<< "$capture_fields"
    proving_fields="$(jq -er '[.run,.attempt,.source,.registrationJob,.registrationBytes] | @tsv' <<< "$paired_proving")"
    IFS=$'\t' read -r PAIRED_CORE_RUN PAIRED_CORE_ATTEMPT PAIRED_CORE_SOURCE PAIRED_REGISTRATION_JOB \
      PAIRED_REGISTRATION_BYTES <<< "$proving_fields"
    export CAPTURE_JOB PAIRED_CORE_RUN PAIRED_CORE_ATTEMPT PAIRED_CORE_SOURCE PAIRED_REGISTRATION_JOB PAIRED_REGISTRATION_BYTES
    ;;
  *) return 2 ;;
esac

verify_capture_producer() {
  local run="repos/$GITHUB_REPOSITORY/actions/runs/$CAPTURE_RUN/attempts/$CAPTURE_ATTEMPT"
  timeout 20s gh api "$run" | jq -e '
    .id == (env.CAPTURE_RUN | tonumber) and .run_attempt == (env.CAPTURE_ATTEMPT | tonumber) and
    .head_sha == env.CAPTURE_SOURCE and .event == "workflow_dispatch" and
    .path == ".github/workflows/research-replays.yml" and .status == "completed" and .conclusion == "success"
  ' >/dev/null
  if [[ "$PAIRED_CAPTURE_JSON" != null ]]; then
    timeout 20s gh api "repos/$GITHUB_REPOSITORY/actions/jobs/$CAPTURE_JOB" | jq -e '
      .id == (env.CAPTURE_JOB | tonumber) and .run_id == (env.CAPTURE_RUN | tonumber) and
      .run_attempt == (env.CAPTURE_ATTEMPT | tonumber) and .head_sha == env.CAPTURE_SOURCE and
      .name == "payable-capture" and .status == "completed" and .conclusion == "success" and
      any(.steps[]; .name == "Bind the pending proposal to admitted devnet inputs" and .conclusion == "success")
    ' >/dev/null
    return
  fi
  timeout 20s gh api "$run/jobs?per_page=25" | jq -e '
    [.jobs[] | select(.head_sha == env.CAPTURE_SOURCE and .run_id == (env.CAPTURE_RUN | tonumber) and
      .run_attempt == (env.CAPTURE_ATTEMPT | tonumber) and .conclusion == "success")] as $jobs |
    any($jobs[]; .id == 145351540466 and .name == "payable-capture" and
      any(.steps[]; .name == "Bind the pending proposal to admitted devnet inputs" and .conclusion == "success")) and
    any($jobs[]; .id == 145373658988 and .name == "payable-guest" and
      any(.steps[]; .name == "Check the journal, guest key and refusal controls" and .conclusion == "success"))
  ' >/dev/null
}

paired_core_recovery_origin() {
  jq -ce '.proving |
    {source,run,attempt,coreJob,conclusion:"failure",inputArchive,
     inputManifestSha256:.inputsAudit.inputManifestSha256}
  ' "$capture_directory/paired-capture.json"
}

hydrate_capture_archive() {
  local kind="$1" id="$2" size="$3" digest="$4" destination="$5"
  local artifact="repos/$GITHUB_REPOSITORY/actions/artifacts/$id"
  timeout 20s gh api "$artifact" | jq -e --arg kind "$kind" --argjson id "$id" --argjson size "$size" --arg digest "$digest" '
    .id == $id and .name == ("payable-devnet-" + $kind + "-" + env.CAPTURE_ATTEMPT) and
    .expired == false and .size_in_bytes == $size and .digest == ("sha256:" + $digest) and
    .workflow_run.head_sha == env.CAPTURE_SOURCE and .workflow_run.id == (env.CAPTURE_RUN | tonumber) and
    .workflow_run.repository_id == (env.GITHUB_REPOSITORY_ID | tonumber) and
    .workflow_run.head_repository_id == .workflow_run.repository_id
  ' >/dev/null
  timeout 60s gh api --allow-escape-sequences "$artifact/zip" | python3 -B \
    "$capture_directory/read-capture.py" "$kind" "$size" "$digest" "$destination"
}

verify_paired_registration() (
  local directory="$1" api="repos/$GITHUB_REPOSITORY/actions" window fields artifact archive_sha
  timeout 20s gh api "$api/runs/$PAIRED_CORE_RUN/attempts/$PAIRED_CORE_ATTEMPT" | jq -e '
    .id == (env.PAIRED_CORE_RUN | tonumber) and .run_attempt == (env.PAIRED_CORE_ATTEMPT | tonumber) and
    .head_sha == env.PAIRED_CORE_SOURCE and .event == "workflow_dispatch" and
    .path == ".github/workflows/research-replays.yml" and .repository.id == (env.GITHUB_REPOSITORY_ID | tonumber) and
    .head_repository.id == .repository.id
  ' >/dev/null
  window="$(timeout 20s gh api "$api/jobs/$PAIRED_REGISTRATION_JOB" | jq -ce '
    select(.id == (env.PAIRED_REGISTRATION_JOB | tonumber) and .run_id == (env.PAIRED_CORE_RUN | tonumber) and
           .run_attempt == (env.PAIRED_CORE_ATTEMPT | tonumber) and .head_sha == env.PAIRED_CORE_SOURCE and
           .name == "payable-paired-replay" and .status == "completed" and .conclusion == "success") |
    .steps as $steps |
    [$steps[] | select(.name == "Bind the two payable authorizations to the Proof B registration" and .conclusion == "success")] |
    select(length == 1) | .[0] as $registration |
    [$steps[] | select(.number == $registration.number + 1 and .conclusion == "success" and
      .name == "Run actions/upload-artifact@b7c566a772e6b6bfb58ed0dc250532a479d7789f" and
      (.started_at | type) == "string" and (.completed_at | type) == "string" and .started_at >= $registration.completed_at)] |
    select(length == 1) | .[0] | {started_at,completed_at}
  ')"
  fields="$(jq -er '.registration | [.artifact,.archiveSha256] | @tsv' <<< "$PAIRED_CAPTURE_JSON")"
  IFS=$'\t' read -r artifact archive_sha <<< "$fields"
  timeout 20s gh api "$api/artifacts/$artifact" | jq -e --argjson artifact "$artifact" \
    --arg digest "$archive_sha" --argjson window "$window" '
    .id == $artifact and .name == ("payable-proof-b-registration-" + env.PAIRED_CORE_ATTEMPT) and
    .expired == false and .size_in_bytes == (env.PAIRED_REGISTRATION_BYTES | tonumber) and .digest == ("sha256:" + $digest) and
    .workflow_run.id == (env.PAIRED_CORE_RUN | tonumber) and .workflow_run.head_sha == env.PAIRED_CORE_SOURCE and
    .workflow_run.repository_id == (env.GITHUB_REPOSITORY_ID | tonumber) and
    .workflow_run.head_repository_id == .workflow_run.repository_id and
    (.created_at | type) == "string" and $window.started_at <= .created_at and .created_at <= $window.completed_at
  ' >/dev/null
  mkdir "$directory"
  timeout 60s gh api --allow-escape-sequences "$api/artifacts/$artifact/zip" | python3 -B \
    "$capture_directory/read-capture.py" proof-b-registration "$PAIRED_REGISTRATION_BYTES" "$archive_sha" "$directory"
  cd "$directory"
  jq -e --arg auth "$(sha256sum < payable-authorizations.json | cut -d ' ' -f 1)" \
    --arg bitcoin "$(sha256sum < bitcoin-registration.json | cut -d ' ' -f 1)" '
    . == (env.PAIRED_CAPTURE_JSON | fromjson | .registration | del(.artifact, .archiveSha256)) and
    .authorizationsSha256 == $auth and .bitcoinRegistrationSha256 == $bitcoin
  ' proof-b-registration.json >/dev/null
)
