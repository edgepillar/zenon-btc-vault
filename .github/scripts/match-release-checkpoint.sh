#!/usr/bin/env bash
# Match the standalone checkpoint to the release receipt archive.
# The `replay` job of research-replays.yml runs this with the job's environment.
set -eo pipefail

umask 077
work="$REPLAY_WORK"
row="$(jq -er '
  [.artifacts[] | select(.name == "zeno-validity-release-checkpoint")] |
  select(length == 1) | .[0] | [.id, .bytes, .sha256] | @tsv
' "$work/archive-lineage.json")"
IFS=$'\t' read -r artifact bytes digest <<< "$row"
timeout --kill-after=5s 120s python3 -B -m vault_evidence.evidence_archive zip "$artifact" |
  python3 -B -c '
from hashlib import sha256
import json
from pathlib import Path
import sys

from vault_evidence.archives import checked_archive, read_member
from vault_evidence.native_release import ARCHIVES

artifact, size, archive_digest, work = sys.argv[1:]
member = "native-checkpoint.json"
limit = ARCHIVES["result"][member]
with checked_archive(sys.stdin.buffer, int(size), archive_digest, {member: limit}) as archive:
    standalone = read_member(archive, member, limit)
if standalone != read_member(Path(work), member, limit):
    raise SystemExit("The standalone checkpoint differs from the result archive")
print(json.dumps({"artifactId": int(artifact), "archiveSha256": archive_digest,
                  "checkpointBytes": len(standalone), "checkpointSha256": sha256(standalone).hexdigest()}))
' "$artifact" "$bytes" "$digest" "$work" > "$work/checked-checkpoint.json"
