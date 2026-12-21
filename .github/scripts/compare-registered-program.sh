#!/usr/bin/env bash
# Compare with the program pinned before the original Settlement submission.
# The `registered-program-audit` job of zeno-checks.yml runs this with the job's environment.
set -eo pipefail

umask 077
evidence="$AUDIT_WORK/evidence"
bash .github/scripts/verify-registered-release-uploads.sh "$HELD_RUN" "$HELD_SOURCE" \
  > "$AUDIT_WORK/archives.json"
read -r artifact bytes digest < <(jq -er '
  .artifacts[] | select(.name == "zeno-validity-release-registered-instance") |
  select(.id == (env.HELD_ARCHIVE | tonumber) and .sha256 == env.HELD_ARCHIVE_SHA) |
  [.id, .bytes, .sha256] | @tsv
' "$AUDIT_WORK/archives.json")
timeout --kill-after=5s 120s python3 -B -m vault_evidence.evidence_archive zip "$artifact" |
  python3 -B -c '
import json
import sys
from vault_evidence.archives import checked_archive, read_member

limits = {"native-proof-registration.json": 4096, "setup/setup.json": 8192,
          "setup/release-bn254.vk": 64 * 1024}
with checked_archive(sys.stdin.buffer, int(sys.argv[1]), sys.argv[2], limits) as archive:
    setup = json.loads(read_member(archive, "setup/setup.json", limits["setup/setup.json"]))
    if setup["Schema"] != "zenon-btc-vault/registered-proof-setup-v1":
        raise ValueError("Unexpected setup schema")
    pin = setup["Program"]
    print(json.dumps({"bytes": pin["Bytes"], "sha256": pin["SHA256"]}))
' "$bytes" "$digest" > "$evidence/registered-program.json"
jq -e --slurpfile original "$evidence/registered-program.json" --slurpfile combined "$evidence/combined.json" \
  --slurpfile no_cgo "$evidence/held-no-cgo.json" --slurpfile host "$evidence/build-host.json" '
  def third_party: .sourcePackages | with_entries(select(.value.module |
    startswith("github.com/edgepillar/zenon-btc-vault/") | not));
  def vault: .sourcePackages | with_entries(select(.value.module |
    startswith("github.com/edgepillar/zenon-btc-vault/")));
  . as $held | $combined[0] as $fresh |
  {producerRun: (env.HELD_RUN | tonumber), producerAttempt: 1,
   originalArtifact: (env.HELD_ARCHIVE | tonumber), originalArchiveSha256: env.HELD_ARCHIVE_SHA,
   heldSource: .sourceRevision, combinedSource: $fresh.sourceRevision,
   heldProgram: .binary, registeredProgram: $original[0], combinedProgram: $fresh.binary,
   byteIdenticalHeldBuild: (.binary == $original[0]), sameEmbeddedModules: (.modules == $fresh.modules),
   sameThirdPartySources: (($held | third_party) == ($fresh | third_party)),
   sameVaultSources: (($held | vault) == ($fresh | vault)),
   cgoPackages: .cgoPackages, heldNoCgoProgram: $no_cgo[0].binary,
   byteIdenticalHeldNoCgoBuild: ($no_cgo[0].binary == $original[0]), buildHost: $host[0],
   thirdPartyPackages: (third_party | length), standardPackages: (.standardPackages | length),
   compiledModules: .modules}
' "$evidence/held.json" | tee "$evidence/comparison.json" "$GITHUB_STEP_SUMMARY"
jq -e '.byteIdenticalHeldBuild or .byteIdenticalHeldNoCgoBuild' "$evidence/comparison.json" >/dev/null
