#!/usr/bin/env bash
set -euo pipefail
umask 077

test "${GITHUB_ACTIONS:-}" = true
test "$(uname -s)" = Linux
mode="${1:-checkpoint}"
case "$mode" in
  checkpoint|native) ;;
  submit) test "$#" -eq 2 && test -d "$2" ;;
  *) exit 2 ;;
esac
work="$(mktemp -d "$RUNNER_TEMP/payable-restore.XXXXXX")"
test "$(df -PB1 "$work" | awk 'NR == 2 { print $4 }')" -ge "$((21 * 1024**3))"
recorded="$work/recorded"
mkdir "$recorded"

research="$GITHUB_WORKSPACE/research"
source_dir="$research/zeno-payable-statement"
source "$source_dir/devnet/qualified-capture.sh"
source "$source_dir/sources.sh"
verify_capture_producer
if [[ "$PAIRED_CAPTURE_JSON" != null ]]; then
  verify_paired_registration "$work/registration"
fi
if [[ "$mode" = submit ]]; then
  bash "$source_dir/ziren/recursion.sh" verify-fixture "$2"
  cp "$2/fixture.json" "$2/fixture.sha256" "$2/groth16.json" "$recorded/"
fi

hydrate() {
  local kind="$1" id="$2" size="$3" digest="$4"
  local artifact="repos/$GITHUB_REPOSITORY/actions/artifacts/$id"
  timeout 20s gh api "$artifact" | jq -e --arg kind "$kind" --argjson id "$id" --argjson size "$size" --arg digest "$digest" '
    .id == $id and .name == ("payable-devnet-" + $kind + "-" + env.CAPTURE_ATTEMPT) and
    .expired == false and .size_in_bytes == $size and .digest == ("sha256:" + $digest) and
    .workflow_run.head_sha == env.CAPTURE_SOURCE and .workflow_run.id == (env.CAPTURE_RUN | tonumber) and
    .workflow_run.repository_id == (env.GITHUB_REPOSITORY_ID | tonumber)
  ' >/dev/null
  timeout 60s gh api --allow-escape-sequences "$artifact/zip" | python3 -B \
    "$source_dir/devnet/read-capture.py" "$kind" "$size" "$digest" "$recorded"
}
hydrate proposal "$CAPTURE_ARTIFACT" "$CAPTURE_BYTES" "$CAPTURE_SHA256"
hydrate checkpoint "$CAPTURE_CHECKPOINT_ARTIFACT" "$CAPTURE_CHECKPOINT_BYTES" "$CAPTURE_CHECKPOINT_SHA256"
if [[ "$PAIRED_CAPTURE_JSON" != null ]]; then
  jq -e '.journal == (env.PAIRED_CAPTURE_JSON | fromjson | .journal)' "$recorded/statement.json" >/dev/null
fi
(
  cd "$recorded"
  awk '
    BEGIN { split("pending.json assigned-inputs.json proposal.json statement.json targets.json checkpoint.tar", files) }
    NF != 2 || length($1) != 64 || $1 ~ /[^0-9a-f]/ || $2 != files[NR] { invalid = 1 }
    END { exit(invalid || NR != 6) }
  ' capture.sha256
  sha256sum --check --strict capture.sha256
)

export DEVNET_BIND_ADDRESS=127.0.0.1 ZENO_DEVNET_SRC="$work"
export GOMODCACHE="$work/go-modules" GOCACHE="$work/go-build"
node="$work/zenon-network/go-zenon"
checkout_capture_sources "$work"
if [[ "$mode" != checkpoint ]]; then
  fixture="$research/zeno-settlement-proof/groth16-fixture.json"
  printf '%s  %s\n' "$(cat "${fixture%.json}.sha256")" "$fixture" | sha256sum --check --strict
  python3 -B "$research/zeno-settlement-proof/prepare-node.py" "$node" \
    "$(jq -er '.guestKey' "$fixture")" "$CAPTURE_GUEST_KEY" --payable
  cp "$source_dir/devnet/native-implementation.go" "$node/vm/embedded/implementation/vault_payable_checkpoint_devnet.go"
  cp "$source_dir/devnet/native-rpc.go" "$node/rpc/api/vault_payable_checkpoint_devnet.go"
fi
if [[ "$mode" = submit ]]; then
  native_checkpoint="$research/zeno-native-checkpoint"
  cp "$native_checkpoint/native_checkpoint_devnet.go" "$node/rpc/api/"
  GOPROXY=off GOSUMDB=off timeout 3m go build -trimpath -o "$work/verify-signatures" \
    "$native_checkpoint/verify-signatures.go"
fi
build_capture_witness "$work" "$research"
if [[ "$mode" != checkpoint ]]; then
  (cd "$node" && timeout 8m go mod tidy -go=1.23.0)
  devnet="$work/devnet"
  checkout "$devnet" https://github.com/Zeno-L2/zeno-devnet.git cf1c9c0e0f0ca3b257bdbd019c5589c2c27f748f
  cp "$research/zeno-validity-devnet/submit.ts" "$devnet/flows/validity-submit.ts"
  (
    cd "$devnet"
    timeout 8m npm ci --no-audit --no-fund
    timeout 2m npm run typecheck
  )
fi

compose=(docker compose -p zeno-devnet -f "$node/docker-compose.yml")
nodes=(pillar pillar2 pillar3 observer rpc)
stop_owned_devnet() {
  local result=$?
  trap - EXIT
  timeout 90s "${compose[@]}" down --timeout 45 || result=1
  exit "$result"
}
trap stop_owned_devnet EXIT
timeout 12m "${compose[@]}" build pillar
timeout 2m "${compose[@]}" create --no-build "${nodes[@]}"
sudo timeout 3m python3 -B "$research/zeno-validity-devnet/checkpoint.py" restore "$recorded/checkpoint.tar"
timeout 4m "${compose[@]}" up -d --no-build --pull never "${nodes[@]}"
timeout 10m python3 -B "$research/zeno-withdrawal/bootstrap.py"

replay="$work/replay"
mkdir "$replay"
cp "$recorded/pending.json" "$replay/"
timeout 120s "$work/capture-witness" "$replay"
for name in proposal.json statement.json assigned-inputs.json; do
  cmp "$recorded/$name" "$replay/$name"
done
printf 'PAYABLE_RESTORED %s %s %s proposal, statement and assigned proofs match\n' \
  "$CAPTURE_SOURCE" "$CAPTURE_RUN" "$CAPTURE_ATTEMPT"
(cd "$replay" && sha256sum proposal.json statement.json assigned-inputs.json)
if [[ "$mode" != checkpoint ]]; then
  timeout 40s python3 -B "$source_dir/devnet/check-native.py" "$recorded" "$recorded/native.json"
  jq --arg repository "$GITHUB_REPOSITORY" --arg source "$GITHUB_SHA" \
    --argjson run "$GITHUB_RUN_ID" --argjson attempt "$GITHUB_RUN_ATTEMPT" \
    --arg captureSource "$CAPTURE_SOURCE" --argjson captureRun "$CAPTURE_RUN" \
    --argjson captureAttempt "$CAPTURE_ATTEMPT" --argjson proposalArtifact "$CAPTURE_ARTIFACT" \
    --argjson checkpointArtifact "$CAPTURE_CHECKPOINT_ARTIFACT" '
      {schema:1,$repository,$source,$run,$attempt,
        capture:{source:$captureSource,run:$captureRun,attempt:$captureAttempt,$proposalArtifact,$checkpointArtifact},
        native:.} +
      (env.PAIRED_CAPTURE_JSON | fromjson | if . == null then {} else {pairedCapture:.} end)
    ' "$recorded/native.json" > "$recorded/native-preflight.json"
fi
if [[ "$mode" = native ]]; then
  (
    cd "$devnet"
    timeout 5m npm exec --offline -- tsx flows/validity-submit.ts preflight-payable "$recorded"
  )
  printf 'PAYABLE_NATIVE_PREFLIGHT=%s\n' "$recorded/native-preflight.json" >> "$GITHUB_ENV"
elif [[ "$mode" = submit ]]; then
  (
    cd "$devnet"
    timeout 18m npm exec --offline -- tsx flows/validity-submit.ts submit-payable "$recorded"
  )
  (
    cd "$recorded"
    test "$(stat -c%s acceptance.json)" -le 131072
    proof_sha="$(jq -er '.proof' fixture.json | xxd -r -p | sha256sum | cut -d ' ' -f 1)"
    jq -e --arg proof "$proof_sha" --slurpfile fixture fixture.json '
      .schema == 2 and .chainId == 69 and .domain == 1 and .batch == 4 and
      .journal == $fixture[0].journal and .guestKey == $fixture[0].guestKey and .proofSha256 == $proof and
      (.inputSends | length) == 7 and (.admitted.ordinals | length) == 7 and
      .before.nextBatch == 4 and .before.consumed == 4 and .resumed.nextBatch == 4 and .resumed.consumed == 4 and
      .accepted.receiveCode == 1 and .accepted.nextBatch == 5 and .accepted.consumed == 11 and
      .eligible.height == .eligible.finalizeAtHeight and .eligible.height > .accepted.height and
      .eligible.nextBatch == 5 and .eligible.consumed == 11 and
      .eligible.batch.value == .accepted.batch.value and .eligible.anchor.value == .accepted.anchor.value
    ' acceptance.json >/dev/null
  )
  timeout 9m python3 -B -m vault_evidence.native_checkpoint "$recorded" --payable "$work/verify-signatures"
  {
    printf 'PAYABLE_ACCEPTANCE_DIRECTORY=%s\n' "$recorded"
    printf 'PAYABLE_SIGNATURE_VERIFIER=%s\n' "$work/verify-signatures"
  } >> "$GITHUB_ENV"
fi
