#!/usr/bin/env bash
set -euo pipefail
umask 077

work="$1"
test "${GITHUB_ACTIONS:-}" = true
test "$(uname -s):$(uname -m)" = Linux:x86_64
test "$(df -PB1 "$work" | awk 'NR == 2 {print $4}')" -ge "$((23 * 1024**3))"
research="$GITHUB_WORKSPACE/research"
source_dir="$research/zeno-multi-asset-vault/payable"
capture="$work/capture"
witness="$capture/proposal.json"
module=f35f74c0b87095acddebcd8fd66fc173106ea3a850c62cc44b6a80646dc9179d
journal="$(jq -er '.journal | select(test("^[0-9a-f]{64}$"))' "$capture/statement.json")"
jq -e --arg module "$module" '
  .chainId == 69 and .height == 122 and .batch == 5 and .moduleHash == $module and (.sends | length) == 9
' "$capture/pending.json" >/dev/null
jq -e '.schema == 2 and .firstOrdinal == 5 and (.inputs | length) == 9' "$witness" >/dev/null

export CARGO_HOME="$work/cargo" GOMODCACHE="$work/go-modules" GOCACHE="$work/go-build"
if ! command -v protoc >/dev/null; then
  timeout 180s sudo apt-get -q update
  timeout 180s sudo apt-get -q install -y protobuf-compiler
fi
timeout --kill-after=10s 35m bash "$research/zeno-batch-proof/ziren/build.sh" "$work" "" "" "$source_dir"
host="$work/target/release/simple-go-host"
elf="$(find "$work/target/release/build" -type f -name vault-guest)"
key="$(timeout 90s "$host" guest-key | sed -n 's/^BATCH_GUEST_KEY //p')"
[[ "$key" =~ ^0x[0-9a-f]{64}$ ]]
test "$key" != "${GUEST_KEY:?expected the prior validity guest key}"
printf 'PAYABLE_GUEST_KEY %s\n' "$key"
timeout --kill-after=20s 8m "$host" execute "$witness" "$journal"

out="$work/qualified-guest"
mkdir "$out"
test "$(stat -c%s "$host")" -le 134217728
mv "$host" "$out/payable-host"
file_digest() { sha256sum < "$1" | cut -d ' ' -f 1; }
jq -n --arg key "$key" --arg elf "$(file_digest "$elf")" --arg module "$module" \
  --arg journal "$journal" --arg witness "$(file_digest "$witness")" \
  --arg host "$(file_digest "$out/payable-host")" '
  {schema:1, repository:env.GITHUB_REPOSITORY, source:env.GITHUB_SHA,
   run:(env.GITHUB_RUN_ID|tonumber), attempt:(env.GITHUB_RUN_ATTEMPT|tonumber), platform:"linux-x86_64",
   capture:{run:47602345901, artifact:15968294435,
            sha256:"4bdc9718d97afa2f8d534b85b50a4de37e2dc8388bc67095ff5cecadd730c25e"},
   guestKey:$key, guestElfSha256:$elf, moduleHash:$module, journal:$journal,
   witnessSha256:$witness, hostSha256:$host}
' > "$out/guest.json"
(
  cd "$out"
  sha256sum payable-host guest.json > guest.sha256
  cat guest.sha256
)
