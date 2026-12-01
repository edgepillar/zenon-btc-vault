#!/usr/bin/env bash
set -euo pipefail
umask 077

work="$1"
kind="$2"
case "$kind" in
  compressed|shrink)
    proof_limit=$((16 * 1024 * 1024))
    zip_limit=$((17 * 1024 * 1024))
    exact_bytes=0
    ;;
  groth16)
    proof_limit=356
    zip_limit=4096
    exact_bytes=356
    ;;
  *)
    echo 'Expected a compressed, shrink-wrap or Groth16 SP1 proof' >&2
    exit 1
    ;;
esac
[[ "$SP1_PROOF_SOURCE" =~ ^([1-9][0-9]{0,13}):([1-9][0-9]{0,3}):([0-9a-f]{40}):([0-9a-f]{64})$ ]]
export SP1_SOURCE_RUN="${BASH_REMATCH[1]}" SP1_SOURCE_ATTEMPT="${BASH_REMATCH[2]}" SP1_SOURCE_SHA="${BASH_REMATCH[3]}"
proof_sha="${BASH_REMATCH[4]}"
[[ "$GITHUB_REPOSITORY" == edgepillar/zenon-btc-vault && "$GITHUB_REPOSITORY_ID" == 1469913968 ]]
repo="repos/$GITHUB_REPOSITORY/actions"
run="$repo/runs/$SP1_SOURCE_RUN"
archive_name="sp1-release-$kind-proof"
member="sp1-$kind-proof.bin"

check_source_run() {
  timeout 20s gh api "$1" | jq -e --arg kind "$kind" '
    .id == (env.SP1_SOURCE_RUN | tonumber) and .run_attempt == (env.SP1_SOURCE_ATTEMPT | tonumber) and
    .repository.id == (env.GITHUB_REPOSITORY_ID | tonumber) and .head_repository.id == .repository.id and
    .head_sha == env.SP1_SOURCE_SHA and .path == ".github/workflows/zeno-checks.yml" and
    .event == "workflow_dispatch" and .status == "completed" and
    (.conclusion == "success" or ($kind == "groth16" and .conclusion == "failure"))
  ' >/dev/null
}
check_source_run "$run"
check_source_run "$run/attempts/$SP1_SOURCE_ATTEMPT"
job="$(timeout 20s gh api "$run/attempts/$SP1_SOURCE_ATTEMPT/jobs?per_page=30" | jq -ce --arg kind "$kind" '
  [.jobs[] | select(.name == "accepted-release" and .head_sha == env.SP1_SOURCE_SHA and
    .status == "completed" and (.conclusion == "success" or ($kind == "groth16" and .conclusion == "failure")) and
    any(.steps[]; .name == "Run the SP1 wrapper on the registered Proof B" and
      .conclusion == "success"))] |
  if length == 1 then .[0] else error("Expected one successful SP1 job in the pinned attempt") end |
  select((.started_at | type) == "string" and (.completed_at | type) == "string") |
  {start: .started_at, end: .completed_at}
')"

artifact="$(timeout 20s gh api "$run/artifacts?per_page=30" | jq -er --argjson limit "$zip_limit" --argjson job "$job" --arg name "$archive_name" '
  [.artifacts[] | select(.name == $name)] |
  if length == 1 then .[0] else error("Expected one SP1 proof archive") end |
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

target, size, archive_digest, proof_digest, zip_limit, name, proof_limit, exact_bytes = sys.argv[1:]
limit = int(proof_limit)
with checked_archive(sys.stdin.buffer, int(size), archive_digest, {name: limit},
                     max_archive_bytes=int(zip_limit)) as archive:
    body = read_member(archive, name, limit)
if not body or (int(exact_bytes) and len(body) != int(exact_bytes)):
    raise ValueError("SP1 proof has an unexpected byte length")
if hashlib.sha256(body).hexdigest() != proof_digest:
    raise ValueError("SP1 proof differs from its recorded SHA-256")
write_private(Path(target) / name, body)
' "$work" "$bytes" "$archive_sha" "$proof_sha" "$zip_limit" "$member" "$proof_limit" "$exact_bytes"
check_source_run "$run"
printf 'RELEASE_SP1_PROOF_SOURCE kind=%s run=%s attempt=%s head=%s artifact=%s proof_sha256=%s\n' \
  "$kind" "$SP1_SOURCE_RUN" "$SP1_SOURCE_ATTEMPT" "$SP1_SOURCE_SHA" "$id" "$proof_sha"
