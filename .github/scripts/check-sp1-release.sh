#!/usr/bin/env bash
set -euo pipefail
umask 077

work="$1"
mode="$2"
[[ "$mode" == execute || "$mode" == prove ]]
profile="$GITHUB_WORKSPACE/research/authorization-proof/sp1-release"

# Select the original bytes and the public journal independently of the guest.
python3 -B - "$work" <<'PY'
import base64
import hashlib
import json
import pathlib
import sys

work = pathlib.Path(sys.argv[1])
audit = json.loads((work / "accepted-release-audit.json").read_bytes())
registered = audit["registeredProofB"]
assert audit["source"]["runId"] == 46318402491
assert audit["source"]["runAttempt"] == 1
assert audit["source"]["headSha"] == "cfbd74fc84a1afc5572b607832516f75d4c7bc2e"
# The accepted-checkpoint replay has a different public instance. The
# original release circuit selected the pre-Settlement registration below.
assert registered["instance"] == "9434f48af2c964cda23b0db5c0afbfe81509d4ca776b7802bbcb7ab74685e14c"

raw = (work / "registered-source/accepted-release-proof.json").read_bytes()
assert hashlib.sha256(raw).hexdigest() == registered["bundleSha256"]
bundle = json.loads(raw)
assert bundle["schema"] == "zenon-btc-vault/release-proof-bn254-v1"
assert bundle["instance"] == registered["instance"]
instance = bytes.fromhex(registered["instance"])
key_digest = bytes.fromhex(registered["verifyingKeySha256"])
key = base64.b64decode(bundle["verifyingKey"], validate=True)
proof = base64.b64decode(bundle["proof"], validate=True)
assert (len(instance), len(key), len(proof)) == (32, 560, 196)
assert hashlib.sha256(key).digest() == key_digest
with (work / "sp1-input.bin").open("xb") as packet:
    packet.write(instance + key + proof)
with (work / "sp1-public.bin").open("xb") as public:
    public.write(instance + key_digest)
print(f"RELEASE_SP1_INPUT instance={instance.hex()} key_sha256={key_digest.hex()}")
PY
export RELEASE_SP1_INPUT="$work/sp1-input.bin" RELEASE_SP1_PUBLIC="$work/sp1-public.bin"
export CARGO_HOME="$work/cargo" CARGO_TARGET_DIR="$work/rust-target" CARGO_BUILD_JOBS=2
export CARGO_NET_GIT_FETCH_WITH_CLI=true CARGO_PROFILE_DEV_DEBUG=0 RAYON_NUM_THREADS=4
export TMPDIR="$work"
mkdir -m 700 "$work/sp1-bin" "$work/succinct" "$work/sp1-elf"
export PATH="$work/sp1-bin:$PATH"

cd "$profile/guest"
timeout --kill-after=5s 4m cargo +stable generate-lockfile
timeout --kill-after=5s 6m cargo +stable test --locked --release --test retained -- --nocapture
echo 'RELEASE_SP1_NATIVE_PROFILE_VERIFIED'

fetch_pinned() {
  local url="$1" output="$2" sha="$3" limit="$4"
  curl --fail --silent --show-error --location --max-time 180 --max-filesize "$limit" "$url" -o "$output"
  printf '%s  %s\n' "$sha" "$output" | sha256sum --check --status
}

# Space for unpacking the digest-pinned compiler plus the Rust target directories.
test "$(df -PB1 "$work" | awk 'NR == 2 { print $4 }')" -ge "$((10 * 1024 * 1024 * 1024))"
fetch_pinned https://github.com/succinctlabs/sp1/releases/download/v6.1.0/cargo_prove_v6.1.0_linux_amd64.tar.gz \
  "$work/sp1-cli.tar.gz" 99f0087f581798ec510573baedcd51b97a32c6f6a1f5942612ed252e5285954b 17764976
fetch_pinned https://github.com/succinctlabs/rust/releases/download/succinct-1.93.0-64bit/rust-toolchain-x86_64-unknown-linux-gnu.tar.gz \
  "$work/sp1-toolchain.tar.gz" 99e68dd864dd7ee9688333346b428452c705d82a11098e51146389417e0c82c6 386052112
tar --no-same-owner -xzf "$work/sp1-cli.tar.gz" -C "$work/sp1-bin"
tar --no-same-owner -xzf "$work/sp1-toolchain.tar.gz" -C "$work/succinct"
rustup toolchain link succinct "$work/succinct"
cargo +succinct --version
cargo prove --version
timeout --kill-after=10s 12m cargo prove build --features guest --locked \
  --output-directory "$work/sp1-elf" --elf-name proof-b.elf
sha256sum "$work/sp1-elf/proof-b.elf" | awk '{print "RELEASE_SP1_ELF_SHA256 " $1}'

# The SDK's host build generates its protobuf bindings.
fetch_pinned https://github.com/protocolbuffers/protobuf/releases/download/v33.6/protoc-33.6-linux-x86_64.zip \
  "$work/protoc.zip" 9c49962391ff8b5754342509efc3885db91dfe11a358e1e98c9a71518f0ad199 3561157
mkdir -m 700 "$work/protoc"
unzip -q "$work/protoc.zip" -d "$work/protoc" 'bin/protoc' 'include/*'
export PROTOC="$work/protoc/bin/protoc" PROTOC_INCLUDE="$work/protoc/include"
export SP1_GROTH16_CIRCUIT_PATH="$work/sp1-groth16"
"$PROTOC" --version

cd "$profile/runner"
timeout --kill-after=5s 6m cargo +stable generate-lockfile
timeout --kill-after=10s 38m cargo +stable build --locked --release
format='RELEASE_SP1_PROCESS elapsed_seconds=%e peak_rss_kib=%M exit=%x'
timeout --kill-after=15s "$([[ "$mode" == prove ]] && echo 70m || echo 5m)" /usr/bin/time -f "$format" \
  "$CARGO_TARGET_DIR/release/vault-release-sp1-runner" "$work/sp1-elf/proof-b.elf" \
  "$RELEASE_SP1_INPUT" "$RELEASE_SP1_PUBLIC" "$mode"
