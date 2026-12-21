#!/usr/bin/env bash
# Verify the original Proof B and compare the reconstructed Settlement input.
# The `replay` job of research-replays.yml runs this with the job's environment.
set -eo pipefail

umask 077
work="$REPLAY_WORK"
args=("$work" "$work/checker/verify-groth16" "$work/checker/groth16_vk.bin" "$work/verify-signatures")
(
  cd retained-audit
  python3 -B -m vault_evidence.native_release audit "${args[@]}"
) > "$work/audit.json"
mv "$work/accepted-release-input.json" "$work/archived-replayed-input.json"
python3 -B -m vault_evidence.native_release audit "${args[@]}" > "$work/combined-audit.json"
cmp "$work/archived-replayed-input.json" "$work/accepted-release-input.json"
jq -e --slurpfile combined "$work/combined-audit.json" --slurpfile lineage "$work/archive-lineage.json" \
  --slurpfile checkpoint "$work/checked-checkpoint.json" '
  . as $replay | $combined[0] as $current | $lineage[0] as $producer | $checkpoint[0] as $checked |
  def matches_fresh_release:
    ($producer.artifacts | map(.id) | sort) == (env.FRESH_ARCHIVES | fromjson) and
    .journal == env.FRESH_JOURNAL and .proofASha256 == env.FRESH_PROOF_A and
    .inputSha256 == env.FRESH_INPUT and $checked.checkpointSha256 == env.FRESH_CHECKPOINT and
    .registeredProofB.instance == env.FRESH_INSTANCE and
    .registeredProofB.registrationSha256 == env.FRESH_REGISTRATION and
    .registeredProofB.verifyingKeySha256 == env.FRESH_VERIFYING_KEY and
    .registeredProofB.bundleSha256 == env.FRESH_PROOF_B and
    .recordedRegtestTxid == env.FRESH_REGTEST_TXID;
  select(.source.runId == (env.SOURCE_RUN | tonumber) and .source.headSha == env.SOURCE_SHA and
         .source.runAttempt == 1 and .source.runConclusion == "success" and
         .source.jobs.registeredProofB == true and
         (env.SOURCE_RUN != "47181613501" or matches_fresh_release) and
         .registeredProofB.inputSha256 == .inputSha256 and .registeredProofB.proofASha256 == .proofASha256 and
         .registeredProofB.checkpointSha256 == $checked.checkpointSha256 and
         .recordedPayoutSats == 1000000 and .headerSignaturesReplayed == 31 and .cutStatePathsReplayed > 0 and
         (.source.archives | map(.name) | sort) ==
           ["acceptance", "groth16", "proof-b", "proposal", "registered-instance", "result"] and
         all(.source.archives[]; . as $loaded |
           any($producer.artifacts[]; .id == $loaded.id and .name == $loaded.artifactName and
                                      .bytes == $loaded.bytes and .sha256 == $loaded.sha256)) and
         all(["source", "inputSha256", "proofASha256", "journal", "checkpoint", "cut",
              "recordedRegtestTxid", "recordedPayoutSats"][]; $replay[.] == $current[.])) |
  {source: .source, inputSha256, journal, checkpoint, cut, headerSignaturesReplayed, cutStatePathsReplayed,
   registeredProofB, recordedRegtestTxid, recordedPayoutSats, uploadLineage: $producer.artifacts,
   standaloneCheckpoint: $checked} +
  (if $current.recordedRegtestWitness then {recordedRegtestWitness: $current.recordedRegtestWitness}
   else {} end)
' "$work/audit.json" | tee -a "$GITHUB_STEP_SUMMARY"
