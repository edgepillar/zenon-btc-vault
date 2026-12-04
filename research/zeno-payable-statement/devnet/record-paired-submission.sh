#!/usr/bin/env bash
set -euo pipefail
umask 077

recorded="$1"
source "${BASH_SOURCE[0]%/*}/qualified-capture.sh"
test "$PAIRED_CAPTURE_JSON" != null
[[ "$GROTH16_ARTIFACT" =~ ^[1-9][0-9]*$ ]]
[[ "$GROTH16_ATTEMPT" =~ ^[1-9][0-9]{0,1}$ ]]
(( GROTH16_ATTEMPT <= GITHUB_RUN_ATTEMPT ))
[[ "$INPUT_MANIFEST_SHA256" =~ ^[0-9a-f]{64}$ ]]
cd "$recorded"
printf '%s  groth16.json\n' "$INPUT_MANIFEST_SHA256" | sha256sum --check --strict

fixture_sha="$(sha256sum < fixture.json | cut -d ' ' -f 1)"
acceptance_sha="$(sha256sum < acceptance.json | cut -d ' ' -f 1)"
checkpoint_sha="$(sha256sum < native-checkpoint.json | cut -d ' ' -f 1)"
proof_sha="$(jq -er '.proof | select(test("^[0-9a-f]{512}$"))' fixture.json | xxd -r -p | sha256sum | cut -d ' ' -f 1)"
submission="$(jq -ce --arg fixtureSha256 "$fixture_sha" --arg acceptanceSha256 "$acceptance_sha" \
  --arg checkpointSha256 "$checkpoint_sha" --arg proofSha256 "$proof_sha" \
  --slurpfile checkpoint native-checkpoint.json --slurpfile replay native-replay.json \
  --slurpfile preflight native-preflight.json --slurpfile groth16 groth16.json '
  (env.PAIRED_CAPTURE_JSON | fromjson) as $paired |
  $groth16[0] as $proof | $preflight[0] as $native | $replay[0] as $signed | $checkpoint[0] as $record |
  select($proof.stage == "groth16" and $proof.proof == "fixture.json" and
         $proof.source == env.GITHUB_SHA and $proof.repository == env.GITHUB_REPOSITORY and
         $proof.run == (env.GITHUB_RUN_ID | tonumber) and $proof.attempt == (env.GROTH16_ATTEMPT | tonumber) and
         $proof.pairedCapture == $paired and $native.pairedCapture == $paired and
         $proof.sha256 == $fixtureSha256 and .proofSha256 == $proofSha256 and
         .journal == $proof.journal and .journal == $native.native.journal and .journal == $paired.journal and
         .guestKey == $proof.guestKey and .guestKey == env.CAPTURE_GUEST_KEY and
         .schema == 2 and .chainId == 69 and .domain == 1 and .batch == 4 and .accepted.receiveCode == 1 and
         ([.accepted.send,.accepted.receive] | all(test("^[0-9a-f]{64}$"))) and
         .eligible.height == $signed.selected.height and .eligible.hash == $signed.selected.hash and
         $record.profile == "payable" and $record.selected == $signed.selected and $record.cut == $signed.cut and
         $signed.headerSignatures == 31 and $signed.cutStatePaths == 6) |
  {schema:1,repository:env.GITHUB_REPOSITORY,source:env.GITHUB_SHA,
    run:(env.GITHUB_RUN_ID|tonumber),attempt:(env.GITHUB_RUN_ATTEMPT|tonumber),
    groth16Artifact:(env.GROTH16_ARTIFACT|tonumber),groth16Attempt:$proof.attempt,
    groth16ManifestSha256:env.INPUT_MANIFEST_SHA256,
    captureRun:$paired.run,captureArtifact:$paired.proposal.id,releaseCaptureSha256:$paired.releaseCaptureSha256,
    bitcoinRegistrationRun:(env.PAIRED_CORE_RUN|tonumber),bitcoinRegistrationArtifact:$paired.registration.artifact,
    bitcoinRegistrationSha256:$paired.registration.bitcoinRegistrationSha256,
    authorizationInstance:$paired.registration.instance,authorizationsSha256:$paired.registration.authorizationsSha256,
    $fixtureSha256,$acceptanceSha256,$checkpointSha256,journal,guestKey,proofSha256,
    send:.accepted.send,receive:.accepted.receive,acceptedHeight:.accepted.height,eligibleHeight:.eligible.height,
    cut:$signed.cut,headerSignatures:$signed.headerSignatures,cutStatePaths:$signed.cutStatePaths}
' acceptance.json)"
(set -o noclobber; printf '%s\n' "$submission" > submission.json)
printf 'PAYABLE_PAIRED_SUBMISSION %s\n' "$(sha256sum < submission.json | cut -d ' ' -f 1)"
