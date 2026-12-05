#!/usr/bin/env bash
set -euo pipefail
umask 077

test "${GITHUB_ACTIONS:-}" = true
test "$(uname -s):$(uname -m)" = Linux:x86_64
stage="$1"
work="$2"
research="$GITHUB_WORKSPACE/research"
payable="$research/zeno-payable-statement"
source "$payable/devnet/qualified-capture.sh"

export CORE_RUN=47431756688 CORE_JOB=145391897557 CORE_ATTEMPT=1
export CORE_SOURCE=6cb30f3e059e9fa912e44dc0c0c9450df1e8319f
export AUDITED_CORE_INPUTS_SHA256=
export CORE_RECOVERY_ORIGIN=null
export CORE_ARCHIVE_PIN=null
if [[ "$PAIRED_CAPTURE_JSON" != null ]]; then
  CORE_RUN="$PAIRED_CORE_RUN"
  CORE_ATTEMPT="$PAIRED_CORE_ATTEMPT"
  CORE_SOURCE="$PAIRED_CORE_SOURCE"
  CORE_JOB="$(jq -er .coreJob <<< "$paired_proving")"
  AUDITED_CORE_INPUTS_SHA256="$(jq -er '
    .proving.inputsAudit.inputManifestSha256 | select(test("^[0-9a-f]{64}$"))
  ' "$payable/devnet/paired-capture.json")"
  if jq -e '.recoveryProof != null' <<< "$paired_proving" >/dev/null; then
    recovered="$(jq -er '
      def positive_integer: type == "number" and . > 0 and floor == .;
      def hex($length): type == "string" and length == $length and test("^[a-f0-9]+$");
      .recoveryProof |
      select((.run | positive_integer) and (.job | positive_integer) and
             (.attempt | positive_integer) and (.source | hex(40)) and
             (.artifact.id | positive_integer) and
             (.artifact.bytes | positive_integer and . <= 2148532224) and
             (.artifact.sha256 | hex(64))) |
      [.run,.job,.attempt,.source,(.artifact | {id,bytes,sha256} | tojson)] | @tsv
    ' <<< "$paired_proving")"
    IFS=$'\t' read -r CORE_RUN CORE_JOB CORE_ATTEMPT CORE_SOURCE CORE_ARCHIVE_PIN <<< "$recovered"
    CORE_RECOVERY_ORIGIN="$(paired_core_recovery_origin)"
  fi
fi
export CIRCUIT_VK_SHA256=b3e14fe98042c3ff6f219172965bddd8dda586c556adac9b4acbd285e13d3cdb
api="repos/$GITHUB_REPOSITORY/actions"
cd "$work"

if [[ "$stage" = select-core ]]; then
  timeout 20s gh api "$api/runs/$CORE_RUN/attempts/$CORE_ATTEMPT" | jq -e '
    .id == (env.CORE_RUN | tonumber) and .run_attempt == (env.CORE_ATTEMPT | tonumber) and
    .head_sha == env.CORE_SOURCE and .event == "workflow_dispatch" and
    .path == ".github/workflows/research-replays.yml" and .status == "completed" and .conclusion == "success" and
    .repository.id == (env.GITHUB_REPOSITORY_ID | tonumber) and .head_repository.id == .repository.id
  ' >/dev/null
  upload="$(timeout 20s gh api "$api/runs/$CORE_RUN/attempts/$CORE_ATTEMPT/jobs?per_page=30" | jq -ce '
    select(.total_count == (.jobs | length)) |
    [.jobs[] | select((env.CORE_JOB == "" or (.id | tostring) == env.CORE_JOB) and
      .run_id == (env.CORE_RUN | tonumber) and .run_attempt == (env.CORE_ATTEMPT | tonumber) and
      .head_sha == env.CORE_SOURCE and .name == "payable-core" and .status == "completed" and .conclusion == "success")] |
    select(length == 1) | .[0].steps as $steps |
    [$steps[] | select(.name == "Generate and verify the payable Core proof" and .conclusion == "success")] |
    select(length == 1) | .[0] as $prove |
    [$steps[] | select(.number == $prove.number + 1 and .conclusion == "success" and
      .name == "Run actions/upload-artifact@b7c566a772e6b6bfb58ed0dc250532a479d7789f" and
      (.started_at | type) == "string" and (.completed_at | type) == "string" and .started_at >= $prove.completed_at)] |
    select(length == 1) | .[0] | {started_at,completed_at}
  ')"
  selected="$(timeout 20s gh api "$api/runs/$CORE_RUN/artifacts?name=payable-devnet-core-proof-$CORE_ATTEMPT" | jq -er \
    --argjson upload "$upload" '
    (env.CORE_ARCHIVE_PIN | fromjson) as $pin |
    select(.total_count == 1 and (.artifacts | length) == 1) | .artifacts[0] |
    select(.name == ("payable-devnet-core-proof-" + env.CORE_ATTEMPT) and
      .expired == false and .size_in_bytes > 0 and .size_in_bytes <= 2148532224 and
      (.digest | test("^sha256:[0-9a-f]{64}$")) and
      .workflow_run.id == (env.CORE_RUN | tonumber) and .workflow_run.head_sha == env.CORE_SOURCE and
      .workflow_run.repository_id == (env.GITHUB_REPOSITORY_ID | tonumber) and
      .workflow_run.head_repository_id == .workflow_run.repository_id and
      (.created_at | type) == "string" and $upload.started_at <= .created_at and .created_at <= $upload.completed_at and
      ($pin == null or {id, bytes:.size_in_bytes, sha256:(.digest | ltrimstr("sha256:"))} == $pin)) |
    [.id, .size_in_bytes, .digest] | @tsv
  ')"
  IFS=$'\t' read -r artifact archive_bytes archive_digest <<< "$selected"
  [[ "$RECURSION_TOOLS_ARCHIVE_BYTES" =~ ^[1-9][0-9]{0,8}$ ]]
  test "$RECURSION_TOOLS_ARCHIVE_BYTES" -le 537919488
  memory_kib="$(awk '/^(MemTotal|SwapTotal):/ {sum += $2} END {print sum}' /proc/meminfo)"
  swap_gib="$((32 - memory_kib / 1024**2))"
  if [[ "$swap_gib" -lt 0 ]]; then swap_gib=0; fi
  free_bytes="$(df -PB1 . | awk 'NR == 2 { print $4 }')"
  test "$free_bytes" -ge "$(((13 + swap_gib) * 1024**3 + 2 * (archive_bytes + RECURSION_TOOLS_ARCHIVE_BYTES)))"
  printf 'run=%s\nartifact=%s\narchive_sha256=%s\n' "$CORE_RUN" "$artifact" "${archive_digest#sha256:}" >> "$GITHUB_OUTPUT"
  exit 0
fi

check_file() {
  local file="$1" maximum="$2" size
  [[ -f "$file" && ! -L "$file" ]]
  size="$(stat -c%s "$file")"
  test "$size" -gt 0 && test "$size" -le "$maximum"
}

case "$stage" in
  verify-fixture)
    [[ "$INPUT_MANIFEST_SHA256" =~ ^[0-9a-f]{64}$ ]]
    [[ "$INPUT_ATTEMPT" =~ ^[1-9][0-9]{0,1}$ ]]
    (( INPUT_ATTEMPT <= GITHUB_RUN_ATTEMPT ))
    check_file groth16.json 4096
    check_file fixture.json 8192
    check_file fixture.sha256 128
    printf '%s  groth16.json\n' "$INPUT_MANIFEST_SHA256" | sha256sum --check --strict
    jq -e --argjson bytes "$(stat -c%s fixture.json)" '
      .schema == 1 and .repository == env.GITHUB_REPOSITORY and .source == env.GITHUB_SHA and
      .run == (env.GITHUB_RUN_ID | tonumber) and .attempt == (env.INPUT_ATTEMPT | tonumber) and
      .stage == "groth16" and .proof == "fixture.json" and .bytes == $bytes and
      .core.source == env.CORE_SOURCE and .core.run == (env.CORE_RUN | tonumber) and
      .core.attempt == (env.CORE_ATTEMPT | tonumber) and
      (.core.recoveryOrigin // null) == (env.CORE_RECOVERY_ORIGIN | fromjson) and
      .capture.source == env.CAPTURE_SOURCE and .capture.run == (env.CAPTURE_RUN | tonumber) and
      .capture.attempt == (env.CAPTURE_ATTEMPT | tonumber) and
      .capture.artifact == (env.CAPTURE_ARTIFACT | tonumber) and .capture.archiveSha256 == env.CAPTURE_SHA256 and
      (.pairedCapture // null) == (env.PAIRED_CAPTURE_JSON | fromjson) and
      (.pairedCapture == null or .journal == .pairedCapture.journal) and
      (.pairedCapture == null or .core.inputManifestSha256 == env.AUDITED_CORE_INPUTS_SHA256) and
      .guestKey == env.CAPTURE_GUEST_KEY and .guestElfSha256 == env.CAPTURE_GUEST_ELF and
      (.journal | test("^[0-9a-f]{64}$")) and (.sha256 | test("^[0-9a-f]{64}$"))
    ' groth16.json >/dev/null
    digest="$(jq -er .sha256 groth16.json)"
    cmp fixture.sha256 <(printf '%s  fixture.json\n' "$digest")
    sha256sum --check --strict fixture.sha256
    jq -e --arg journal "$(jq -er .journal groth16.json)" '
      .schema == "zeno-settlement-r4-groth16-v1" and .version == "v2.0.0" and
      .verificationKeySha256 == env.CIRCUIT_VK_SHA256 and .guestKey == env.CAPTURE_GUEST_KEY and
      .journal == $journal and (.proof | test("^[a-f0-9]{512}$"))
    ' fixture.json >/dev/null
    exit 0
    ;;
  compress)
    output=compressed.bin
    manifest=compressed.json
    maximum=16777216
    input_manifest=proof.json
    input_file=proof.bin
    input_run="$CORE_RUN"
    input_attempt="$CORE_ATTEMPT"
    input_artifact="$CORE_ARTIFACT"
    input_archive_sha="$CORE_ARCHIVE_SHA256"
    [[ "$input_artifact" =~ ^[1-9][0-9]*$ && "$CORE_ARCHIVE_SHA256" =~ ^[0-9a-f]{64}$ ]]
    check_file "$input_manifest" 4096
    check_file "$input_file" 2147483648
    if [[ "$PAIRED_CAPTURE_JSON" != null ]]; then
      input_lineage_sha="$(jq -S -c '
        del(.bytes,.sha256) |
        if .recoveryOrigin == null then . else
          . + (.recoveryOrigin | {source,run,attempt}) | del(.recoveryOrigin)
        end
      ' "$input_manifest" | sha256sum | cut -d ' ' -f 1)"
      test "$input_lineage_sha" = "$AUDITED_CORE_INPUTS_SHA256"
      verify_capture_producer
      verify_paired_registration "$work/registration"
    fi

    # Recheck the journal and witness in the admitted proposal, independently of the proof manifest.
    timeout 20s gh api "$api/artifacts/$CAPTURE_ARTIFACT" | jq -e '
      .id == (env.CAPTURE_ARTIFACT | tonumber) and .name == env.CAPTURE_NAME and
      .expired == false and .size_in_bytes == (env.CAPTURE_BYTES | tonumber) and
      .digest == ("sha256:" + env.CAPTURE_SHA256) and
      .workflow_run.id == (env.CAPTURE_RUN | tonumber) and .workflow_run.head_sha == env.CAPTURE_SOURCE and
      .workflow_run.repository_id == (env.GITHUB_REPOSITORY_ID | tonumber)
    ' >/dev/null
    timeout 30s gh api --allow-escape-sequences "$api/artifacts/$CAPTURE_ARTIFACT/zip" | python3 -B \
      "$payable/ziren/read-witness.py" "$CAPTURE_BYTES" "$CAPTURE_SHA256" witness.json --journal-file journal.txt
    read -r journal < journal.txt
    witness_sha="$(sha256sum < witness.json | cut -d ' ' -f 1)"
    jq -e --arg journal "$journal" --arg witness "$witness_sha" --argjson bytes "$(stat -c%s "$input_file")" '
      .schema == 1 and .platform == "linux-x86_64" and .repository == env.GITHUB_REPOSITORY and
      .source == env.CORE_SOURCE and .run == (env.CORE_RUN | tonumber) and .attempt == (env.CORE_ATTEMPT | tonumber) and
      (.recoveryOrigin // null) == (env.CORE_RECOVERY_ORIGIN | fromjson) and
      .captureRun == (env.CAPTURE_RUN | tonumber) and .captureAttempt == (env.CAPTURE_ATTEMPT | tonumber) and
      .captureArtifact == (env.CAPTURE_ARTIFACT | tonumber) and .captureSource == env.CAPTURE_SOURCE and
      .captureArchiveSha256 == env.CAPTURE_SHA256 and
      (.pairedCapture // null) == (env.PAIRED_CAPTURE_JSON | fromjson) and
      (.pairedCapture == null or .journal == .pairedCapture.journal) and
      .guestElfSha256 == env.GUEST_ELF and .guestKey == env.GUEST_KEY and .witnessSha256 == $witness and
      .journal == $journal and .bytes == $bytes and (.sha256 | test("^[0-9a-f]{64}$")) and
      (.coreToolSha256 | test("^[0-9a-f]{64}$"))
    ' "$input_manifest" >/dev/null
    jq --argjson artifact "$input_artifact" --arg archive "$CORE_ARCHIVE_SHA256" '
      {journal,guestKey,guestElfSha256,witnessSha256,
        capture:{source:.captureSource,run:.captureRun,attempt:.captureAttempt,
          artifact:.captureArtifact,archiveSha256:.captureArchiveSha256},
        core:{source:.source,run:.run,attempt:.attempt,artifact:$artifact,archiveSha256:$archive,
          sha256:.sha256,toolSha256:.coreToolSha256,bytes}} +
      (if .pairedCapture == null then {} else {pairedCapture} end) |
      (if .pairedCapture == null then . else .core.inputManifestSha256 = env.AUDITED_CORE_INPUTS_SHA256 end) |
      if env.CORE_RECOVERY_ORIGIN == "null" then . else .core.recoveryOrigin = (env.CORE_RECOVERY_ORIGIN | fromjson) end
    ' "$input_manifest" > provenance.json
    tool_sha="$COMPRESSOR_SHA256"
    ;;
  outer|groth16)
    if [[ "$stage" = outer ]]; then
      input_stage=compress
      input_manifest=compressed.json
      input_file=compressed.bin
      input_maximum=16777216
      output=outer.bin
      manifest=outer.json
      maximum=268435456
    else
      input_stage=outer
      input_manifest=outer.json
      input_file=outer.bin
      input_maximum=268435456
      output=fixture.json
      manifest=groth16.json
      maximum=8192
    fi
    input_run="$GITHUB_RUN_ID"
    input_attempt="$INPUT_ATTEMPT"
    input_artifact="$INPUT_ARTIFACT"
    input_archive_sha="${INPUT_ARCHIVE_SHA256#sha256:}"
    [[ "$input_artifact" =~ ^[1-9][0-9]*$ && "$INPUT_MANIFEST_SHA256" =~ ^[0-9a-f]{64}$ ]]
    [[ "$input_attempt" =~ ^[1-9][0-9]{0,1}$ && "$input_archive_sha" =~ ^[0-9a-f]{64}$ ]]
    (( input_attempt <= GITHUB_RUN_ATTEMPT ))
    check_file "$input_manifest" 4096
    printf '%s  %s\n' "$INPUT_MANIFEST_SHA256" "$input_manifest" | sha256sum --check --strict
    check_file "$input_file" "$input_maximum"
    jq -e --arg stage "$input_stage" --arg file "$input_file" --argjson bytes "$(stat -c%s "$input_file")" '
      .schema == 1 and .repository == env.GITHUB_REPOSITORY and .source == env.GITHUB_SHA and
      .run == (env.GITHUB_RUN_ID | tonumber) and .attempt == (env.INPUT_ATTEMPT | tonumber) and
      .stage == $stage and .proof == $file and .bytes == $bytes and
      .tools.run == (env.TOOLS_RUN | tonumber) and .tools.artifact == (env.TOOLS_ARTIFACT | tonumber) and
      .tools.archiveSha256 == env.TOOLS_ARCHIVE_SHA256 and
      .tools.sha256 == (if $stage == "compress" then env.COMPRESSOR_SHA256 else env.WRAPPER_SHA256 end) and
      .guestKey == env.GUEST_KEY and .guestElfSha256 == env.GUEST_ELF and
      (.core.recoveryOrigin // null) == (env.CORE_RECOVERY_ORIGIN | fromjson) and
      (.pairedCapture // null) == (env.PAIRED_CAPTURE_JSON | fromjson) and
      (.pairedCapture == null or .journal == .pairedCapture.journal) and
      (.pairedCapture == null or .core.inputManifestSha256 == env.AUDITED_CORE_INPUTS_SHA256) and
      (.sha256 | test("^[0-9a-f]{64}$")) and (.journal | test("^[0-9a-f]{64}$"))
    ' "$input_manifest" >/dev/null
    jq '{journal,guestKey,guestElfSha256,witnessSha256,capture,core} +
      (if .pairedCapture == null then {} else {pairedCapture} end)' "$input_manifest" > provenance.json
    journal="$(jq -er .journal provenance.json)"
    tool_sha="$WRAPPER_SHA256"
    ;;
  *) exit 2 ;;
esac

export JOURNAL="$journal"
export INPUT_SHA256="$(jq -er .sha256 "$input_manifest")"
bash "$research/zeno-validity-devnet/prove.sh" "$stage" "$work"
check_file "$output" "$maximum"
if [[ "$stage" = groth16 ]]; then
  jq -e '
    .schema == "zeno-settlement-r4-groth16-v1" and .version == "v2.0.0" and
    .verificationKeySha256 == env.CIRCUIT_VK_SHA256
  ' "$output" >/dev/null
fi

bytes="$(stat -c%s "$output")"
digest="$(sha256sum < "$output" | cut -d ' ' -f 1)"
if [[ "$stage" = groth16 ]]; then
  printf '%s  %s\n' "$digest" "$output" > fixture.sha256
fi
jq --arg repository "$GITHUB_REPOSITORY" --arg source "$GITHUB_SHA" \
  --argjson run "$GITHUB_RUN_ID" --argjson attempt "$GITHUB_RUN_ATTEMPT" --arg stage "$stage" \
  --argjson inputRun "$input_run" --argjson inputAttempt "$input_attempt" \
  --argjson inputArtifact "$input_artifact" --arg inputArchiveSha256 "$input_archive_sha" --arg inputSha256 "$INPUT_SHA256" \
  --argjson toolsRun "$TOOLS_RUN" --argjson toolsArtifact "$TOOLS_ARTIFACT" --arg toolsArchive "$TOOLS_ARCHIVE_SHA256" \
  --arg toolSha256 "$tool_sha" --arg proof "$output" --argjson bytes "$bytes" --arg sha256 "$digest" '
    . + {schema:1,$repository,$source,$run,$attempt,$stage,$proof,$bytes,$sha256,
      input:{run:$inputRun,attempt:$inputAttempt,artifact:$inputArtifact,archiveSha256:$inputArchiveSha256,sha256:$inputSha256},
      tools:{run:$toolsRun,artifact:$toolsArtifact,archiveSha256:$toolsArchive,sha256:$toolSha256}}
  ' provenance.json > "$manifest"
printf 'manifest_sha256=%s\n' "$(sha256sum < "$manifest" | cut -d ' ' -f 1)" >> "$GITHUB_OUTPUT"
printf 'PAYABLE_RECURSION_VERIFIED %s %s %s\n' "$stage" "$bytes" "$digest"
