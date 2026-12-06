#!/usr/bin/env bash
set -euo pipefail
umask 077

stage="$1"
work="$VALIDITY_WORK"
test "${GITHUB_ACTIONS:-}" = true
test "${GITHUB_REPOSITORY:-}" = edgepillar/zenon-btc-vault
test "$(uname -s):$(uname -m)" = Linux:x86_64
repo="$GITHUB_WORKSPACE"
source_dir="$repo/research/zeno-multi-asset-vault/payable/ziren"
guest="$source_dir/qualified-guest.json"
pins="$source_dir/qualified-recursion.json"
cd "$work"

check_record() {
  local file="$1" bytes
  bytes="$(stat -c%s "$file")"
  test "$bytes" -gt 0 && test "$bytes" -le 16384
}

check_record selected.json
export GUEST_KEY JOURNAL INPUT_SHA256
GUEST_KEY="$(jq -er .guestKey "$guest")"
JOURNAL="$(jq -er .journal "$guest")"
tool_sha="$(jq -er .tool.binarySha256 selected.json)"
[[ "$tool_sha" =~ ^[0-9a-f]{64}$ ]]
stages='[]'
case "$stage" in
  compress)
    check_record proof.json
    core="$(jq -ce --slurpfile pins "$pins" --slurpfile guest "$guest" --slurpfile selected selected.json '
      $pins[0].core as $p | $guest[0] as $g |
      select(.schema == 1 and .repository == env.GITHUB_REPOSITORY and .source == $p.source
        and .run == $p.run and .attempt == $p.attempt
        and .guest.source == $g.source and .guest.run == $g.run and .guest.attempt == $g.attempt
        and .guest.guestKey == $g.guestKey and .guest.guestElfSha256 == $g.guestElfSha256
        and .guest.witnessSha256 == $g.witnessSha256 and .guest.journal == $g.journal
        and .guest.hostSha256 == $g.hostSha256 and .guest.artifact == $g.artifact
        and .guest.archiveSha256 == $g.archiveSha256
        and .guest.capture == {run:47602345901, artifact:15968294435,
          sha256:"4bdc9718d97afa2f8d534b85b50a4de37e2dc8388bc67095ff5cecadd730c25e"}
        and (.proof.bytes | type == "number" and . > 0 and . <= 2147483648 and floor == .)
        and (.proof.sha256 | test("^[0-9a-f]{64}$"))) |
      . + {archive:$selected[0].input}
    ' proof.json)"
    test "$(stat -c%s proof.bin)" = "$(jq -er .proof.bytes <<< "$core")"
    INPUT_SHA256="$(jq -er .proof.sha256 <<< "$core")"
    export COMPRESSOR_SHA256="$tool_sha"
    output=compressed.bin
    output_limit="$((16 * 1024**2))"
    ;;
  outer|groth16)
    check_record stage.json
    if [[ "$stage" == outer ]]; then
      previous=compress
      input=compressed.bin
      input_limit="$((16 * 1024**2))"
      output=outer.bin
      output_limit="$((256 * 1024**2))"
    else
      previous=outer
      input=outer.bin
      input_limit="$((256 * 1024**2))"
      output=fixture.json
      output_limit=8192
    fi
    input_bytes="$(stat -c%s "$input")"
    test "$input_bytes" -gt 0 && test "$input_bytes" -le "$input_limit"
    jq -e --slurpfile guest "$guest" --slurpfile pins "$pins" --arg previous "$previous" --arg input "$input" \
      --argjson bytes "$input_bytes" '
      $guest[0] as $g | $pins[0].core as $p |
      .schema == 1 and .repository == env.GITHUB_REPOSITORY and .source == env.GITHUB_SHA and
      .run == (env.GITHUB_RUN_ID | tonumber) and .stage == $previous
      and .core.source == $p.source and .core.run == $p.run and .core.attempt == $p.attempt
      and .core.guest.guestKey == $g.guestKey and .core.guest.journal == $g.journal
      and .core.guest.witnessSha256 == $g.witnessSha256
      and .stages[-1].stage == $previous
      and .proof == {name:$input,bytes:$bytes,sha256:env.INPUT_SHA256}
    ' stage.json >/dev/null
    core="$(jq -ce .core stage.json)"
    stages="$(jq -ce .stages stage.json)"
    export WRAPPER_SHA256="$tool_sha"
    ;;
  *) exit 2 ;;
esac

export RAYON_NUM_THREADS=4 RUST_LOG=info PROVER_CORE_CACHE_SIZE=4 FIX_RECURSION_SHAPES=true
export GOMAXPROCS=4 GOGC=60 ZKM_IMM_WRAP_VK=false PAYABLE_RECURSION=true
[[ "$INPUT_SHA256" =~ ^[0-9a-f]{64}$ ]]
bash "$repo/research/zeno-validity-devnet/prove.sh" "$stage" "$work"

bytes="$(stat -c%s "$output")"
test "$bytes" -gt 0 && test "$bytes" -le "$output_limit"
sha="$(sha256sum < "$output" | cut -d ' ' -f 1)"
jq -n --arg stage "$stage" --arg name "$output" --argjson bytes "$bytes" --arg sha "$sha" \
  --argjson core "$core" --argjson stages "$stages" --slurpfile selected selected.json '
  {name:$name,bytes:$bytes,sha256:$sha} as $proof |
  {schema:1, repository:env.GITHUB_REPOSITORY, source:env.GITHUB_SHA,
   run:(env.GITHUB_RUN_ID|tonumber), attempt:(env.GITHUB_RUN_ATTEMPT|tonumber),
   $stage, $core, $proof,
   stages:($stages + [$selected[0] + {inputSha256:env.INPUT_SHA256, $proof}])}
' > stage-result.json
check_record stage-result.json
mv stage-result.json stage.json
printf 'PAYABLE_RECURSION_PROOF %s %s %s\n' "$stage" "$bytes" "$sha"
