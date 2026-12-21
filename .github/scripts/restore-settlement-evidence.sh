#!/usr/bin/env bash
# Restore only the original Settlement evidence.
# The `settlement` job of research-replays.yml runs this with the job's environment.
set -eo pipefail

work="$REPLAY_WORK"
bash .github/scripts/verify-registered-release-uploads.sh "$SOURCE_RUN" "$SOURCE_SHA" checkpoint \
  > "$work/lineage.json"
rows="$(jq -er '
  select(.stage == "checkpoint" and (.artifacts | map(.id) | sort) == (env.EXPECTED_ARTIFACTS | fromjson | sort)
         and (.artifacts | map(.name) | sort) ==
         ["zeno-validity-release-acceptance", "zeno-validity-release-checkpoint",
          "zeno-validity-release-groth16", "zeno-validity-release-proposal"]) |
  .artifacts[] | [(.name | ltrimstr("zeno-validity-release-")), .id, .bytes, .sha256] | @tsv
' "$work/lineage.json")"
while IFS=$'\t' read -r role id bytes digest; do
  timeout --kill-after=5s 120s python3 -B -m vault_evidence.evidence_archive zip "$id" |
    python3 -B -m vault_evidence.native_release unpack "$work" "$role" signed "$bytes" "$digest"
done <<< "$rows"
