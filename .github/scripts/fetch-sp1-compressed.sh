#!/usr/bin/env bash
set -euo pipefail
umask 077

work="$1"
[[ "$SP1_COMPRESSED_SOURCE" =~ ^([1-9][0-9]{0,13}):([1-9][0-9]{0,3}):([0-9a-f]{40}):([0-9a-f]{64})$ ]]
export SP1_SOURCE_RUN="${BASH_REMATCH[1]}" SP1_SOURCE_ATTEMPT="${BASH_REMATCH[2]}" SP1_SOURCE_SHA="${BASH_REMATCH[3]}"
proof_sha="${BASH_REMATCH[4]}"
[[ "$GITHUB_REPOSITORY" == edgepillar/zenon-btc-vault && "$GITHUB_REPOSITORY_ID" == 1469913968 ]]
repo="repos/$GITHUB_REPOSITORY/actions"
run="$repo/runs/$SP1_SOURCE_RUN"
zip_limit=$((17 * 1024 * 1024))

check_source_run() {
  timeout 20s gh api "$1" | jq -e '
    .id == (env.SP1_SOURCE_RUN | tonumber) and .run_attempt == (env.SP1_SOURCE_ATTEMPT | tonumber) and
    .repository.id == (env.GITHUB_REPOSITORY_ID | tonumber) and .head_repository.id == .repository.id and
    .head_sha == env.SP1_SOURCE_SHA and .path == ".github/workflows/zeno-checks.yml" and
    .event == "workflow_dispatch" and .status == "completed" and .conclusion == "success"
  ' >/dev/null
}
check_source_run "$run"
check_source_run "$run/attempts/$SP1_SOURCE_ATTEMPT"
job="$(timeout 20s gh api "$run/attempts/$SP1_SOURCE_ATTEMPT/jobs?per_page=30" | jq -ce '
  [.jobs[] | select(.name == "accepted-release" and .head_sha == env.SP1_SOURCE_SHA and
    .conclusion == "success" and any(.steps[]; .name == "Run the SP1 wrapper on the registered Proof B" and
      .conclusion == "success"))] |
  if length == 1 then .[0] else error("Expected one successful SP1 job in the pinned attempt") end |
  select((.started_at | type) == "string" and (.completed_at | type) == "string") |
  {start: .started_at, end: .completed_at}
')"

artifact="$(timeout 20s gh api "$run/artifacts?per_page=30" | jq -er --argjson limit "$zip_limit" --argjson job "$job" '
  [.artifacts[] | select(.name == "sp1-release-compressed-proof")] |
  if length == 1 then .[0] else error("Expected one compressed SP1 proof archive") end |
  select(.expired == false and .size_in_bytes > 0 and .size_in_bytes <= $limit and
    (.digest | test("^sha256:[0-9a-f]{64}$")) and
    .created_at >= $job.start and .created_at <= $job.end and
    .workflow_run.id == (env.SP1_SOURCE_RUN | tonumber) and
    .workflow_run.repository_id == (env.GITHUB_REPOSITORY_ID | tonumber) and
    .workflow_run.head_repository_id == .workflow_run.repository_id and .workflow_run.head_sha == env.SP1_SOURCE_SHA) |
  [.id, .size_in_bytes, (.digest | ltrimstr("sha256:"))] | @tsv
')"
IFS=$'\t' read -r id bytes archive_sha <<<"$artifact"
[[ "$id" =~ ^[1-9][0-9]{0,13}$ ]]
timeout --kill-after=5s 50s gh api --allow-escape-sequences "$repo/artifacts/$id/zip" |
  python3 -B -c '
import hashlib
from pathlib import Path
import sys
from vault_evidence.archives import checked_archive, read_member
from vault_evidence.proofs import write_private

target, size, archive_digest, proof_digest, zip_limit = sys.argv[1:]
name = "sp1-compressed-proof.bin"
proof_limit = 16 * 1024**2
with checked_archive(sys.stdin.buffer, int(size), archive_digest, {name: proof_limit},
                     max_archive_bytes=int(zip_limit)) as archive:
    body = read_member(archive, name, proof_limit)
if hashlib.sha256(body).hexdigest() != proof_digest:
    raise ValueError("Compressed SP1 proof differs from its recorded SHA-256")
write_private(Path(target) / name, body)
' "$work" "$bytes" "$archive_sha" "$proof_sha" "$zip_limit"
check_source_run "$run"
printf 'RELEASE_SP1_COMPRESSED_SOURCE run=%s attempt=%s head=%s artifact=%s proof_sha256=%s\n' \
  "$SP1_SOURCE_RUN" "$SP1_SOURCE_ATTEMPT" "$SP1_SOURCE_SHA" "$id" "$proof_sha"
