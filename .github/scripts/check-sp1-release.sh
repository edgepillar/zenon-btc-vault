#!/usr/bin/env bash
set -euo pipefail
umask 077

work="$1"
mode="$2"
[[ "$mode" == guest || "$mode" == execute || "$mode" == compress || "$mode" == prove || "$mode" == wrap ]]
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
# Work paths affect Rust crate metadata and paths embedded in the ELF.
# Every hosted run gets a fresh runner and creates this directory once.
build_root="$RUNNER_TEMP/vault-sp1"
mkdir -m 700 "$build_root"
export CARGO_HOME="$build_root/cargo" CARGO_TARGET_DIR="$build_root/rust-target" CARGO_BUILD_JOBS=2
export CARGO_NET_GIT_FETCH_WITH_CLI=true CARGO_PROFILE_DEV_DEBUG=0 RAYON_NUM_THREADS=4
export TMPDIR="$build_root"
mkdir -m 700 "$build_root/sp1-bin" "$build_root/succinct" "$build_root/sp1-elf"
export PATH="$build_root/sp1-bin:$PATH"

cd "$profile/guest"
timeout --kill-after=5s 4m cargo +stable generate-lockfile
# Restore the transitive release used to build the archived program.
timeout --kill-after=5s 4m cargo +stable update -p byteorder --precise 1.5.0
guest_lock_sha="$(sha256sum < Cargo.lock)"
printf 'RELEASE_SP1_GUEST_LOCK_SHA256 %s\n' "${guest_lock_sha%% *}"
if [[ "$mode" == compress || "$mode" == prove || "$mode" == wrap ]]; then
  test "${guest_lock_sha%% *}" = f8df9201cc6b14bd83f5f0bfb9d67a5546c6f469107fba69dffbaa5fad429be6
fi
timeout --kill-after=5s 6m cargo +stable test --locked --release --test retained -- --nocapture
echo 'RELEASE_SP1_NATIVE_PROFILE_VERIFIED'

fetch_pinned() {
  local url="$1" output="$2" sha="$3" limit="$4"
  # GitHub redirects downloads to short-lived signed URLs. A run-specific
  # request avoids an expired redirect cached by the hosted network.
  local download_url="$url?download=1&run=$GITHUB_RUN_ID&attempt=$GITHUB_RUN_ATTEMPT"
  curl --fail --silent --show-error --location --max-time 180 --max-filesize "$limit" "$download_url" -o "$output"
  printf '%s  %s\n' "$sha" "$output" | sha256sum --check --status
}

# Space for unpacking the digest-pinned compiler plus the Rust target directories.
test "$(df -PB1 "$build_root" | awk 'NR == 2 { print $4 }')" -ge "$((10 * 1024 * 1024 * 1024))"
fetch_pinned https://github.com/succinctlabs/sp1/releases/download/v6.1.0/cargo_prove_v6.1.0_linux_amd64.tar.gz \
  "$build_root/sp1-cli.tar.gz" 99f0087f581798ec510573baedcd51b97a32c6f6a1f5942612ed252e5285954b 17764976
fetch_pinned https://github.com/succinctlabs/rust/releases/download/succinct-1.93.0-64bit/rust-toolchain-x86_64-unknown-linux-gnu.tar.gz \
  "$build_root/sp1-toolchain.tar.gz" 99e68dd864dd7ee9688333346b428452c705d82a11098e51146389417e0c82c6 386052112
tar --no-same-owner -xzf "$build_root/sp1-cli.tar.gz" -C "$build_root/sp1-bin"
tar --no-same-owner -xzf "$build_root/sp1-toolchain.tar.gz" -C "$build_root/succinct"
rustup toolchain link succinct "$build_root/succinct"
cargo +succinct --version
cargo prove --version
timeout --kill-after=10s 12m cargo prove build --features guest --locked \
  --rustflags="--remap-path-prefix=$GITHUB_WORKSPACE=/workspace,--remap-path-prefix=$build_root=/sp1-build" \
  --output-directory "$build_root/sp1-elf" --elf-name proof-b.elf
sha256sum "$build_root/sp1-elf/proof-b.elf" | awk '{print "RELEASE_SP1_ELF_SHA256 " $1}'
if [[ "$mode" == guest ]]; then
  exit 0
fi
if [[ "$mode" == compress || "$mode" == prove || "$mode" == wrap ]]; then
  printf '%s  %s\n' 64c801e35e2e0d044b6875f6a58a4fe945d4c8c7ed3b15bf6c950f3c2d67b1a9 "$build_root/sp1-elf/proof-b.elf" |
    sha256sum --check --status
fi

export RELEASE_SP1_COMPRESSED="$work/sp1-compressed-proof.bin"
export RELEASE_SP1_GROTH16_PROOF="$work/sp1-groth16-proof.bin"

# The SDK's host build generates its protobuf bindings.
fetch_pinned https://github.com/protocolbuffers/protobuf/releases/download/v33.6/protoc-33.6-linux-x86_64.zip \
  "$build_root/protoc.zip" 9c49962391ff8b5754342509efc3885db91dfe11a358e1e98c9a71518f0ad199 3561157
mkdir -m 700 "$build_root/protoc"
unzip -q "$build_root/protoc.zip" -d "$build_root/protoc" 'bin/protoc' 'include/*'
export PROTOC="$build_root/protoc/bin/protoc" PROTOC_INCLUDE="$build_root/protoc/include"
export SP1_GROTH16_CIRCUIT_PATH="$build_root/sp1-groth16"
"$PROTOC" --version

cd "$profile/runner"
timeout --kill-after=5s 6m cargo +stable generate-lockfile

# The SDK's default CPU builder shares four proof permits between the
# core and recursive stages even with one worker per queue. Serialize
# those stages in the host build. The guest ELF was built and pinned
# before this isolated Cargo checkout is changed.
if [[ "$mode" == compress || "$mode" == prove || "$mode" == wrap ]]; then
  worker_source="$(python3 -B - "$CARGO_HOME" <<'PY'
import hashlib
import pathlib
import sys

checkouts = pathlib.Path(sys.argv[1]) / "git" / "checkouts"
sources = list(checkouts.glob("sp1-*/*/crates/prover/src/worker/builder.rs"))
assert len(sources) == 1, "expected one pinned SP1 worker builder"
source = sources[0]
body = source.read_bytes()
assert hashlib.sha256(body).hexdigest() == "81edc3216fd75880b2930fe7381fc13c39d1ebf85fff060ceb6fede1dc3a90c6"
original = b"let prover_permits = ProverSemaphore::new(4);"
assert body.count(original) == 1, "unexpected SP1 CPU semaphore declaration"
source.write_bytes(body.replace(original, b"let prover_permits = ProverSemaphore::new(1);"))
print(source)
PY
  )"
fi

# Keep Rust workers and their descendants inside a service so the hosted
# runner can report failures even when the prover exhausts its budget.
run_bounded_sp1() {
  local phase="$1" status=0 variable
  shift
  local gib=1073741824
  local memory_available_kib memory_max=$((11 * gib)) memory_high swap_max=0
  local -a profile_env=()
  local -a service_env=()
  for variable in PATH CARGO_HOME CARGO_TARGET_DIR CARGO_BUILD_JOBS CARGO_NET_GIT_FETCH_WITH_CLI CARGO_PROFILE_DEV_DEBUG \
      GIT_TERMINAL_PROMPT GIT_CONFIG_COUNT GIT_CONFIG_KEY_0 GIT_CONFIG_VALUE_0 GIT_CONFIG_KEY_1 GIT_CONFIG_VALUE_1 \
      GOTOOLCHAIN GOWORK PROTOC PROTOC_INCLUDE TMPDIR SP1_GROTH16_CIRCUIT_PATH RELEASE_SP1_COMPRESSED RELEASE_SP1_GROTH16_PROOF; do
    if [[ -n "${!variable:-}" ]]; then
      service_env+=("--setenv=$variable=${!variable}")
    fi
  done
  # Keep proving work queues short on the standard hosted runner. The
  # fixed recursion keys and the verifier's intermediate checks still apply.
  if [[ "$phase" == compress || "$phase" == prove || "$phase" == wrap ]]; then
    # Account for the hosted runner and build caches before assigning
    # memory to the prover. Keep a 2 GiB margin within measured headroom.
    memory_available_kib="$(awk '$1 == "MemAvailable:" {print $2; exit}' /proc/meminfo)"
    if [[ ! "$memory_available_kib" =~ ^[0-9]+$ ]]; then
      echo 'The Linux runner did not report MemAvailable' >&2
      return 1
    fi
    memory_max=$((memory_available_kib * 1024 - 2 * gib))
    if (( memory_max <= 0 )); then
      echo 'The Linux runner has no memory available above the 2 GiB margin' >&2
      return 1
    fi
    if (( memory_max > 13 * gib )); then
      memory_max=$((13 * gib))
    fi
    printf 'RELEASE_SP1_PROVING_MEMORY available_bytes=%d reserve_bytes=%d memory_max_bytes=%d\n' \
      "$((memory_available_kib * 1024))" "$((2 * gib))" "$memory_max"
    for variable in NUM_SPLICING_WORKERS SPLICING_BUFFER_SIZE NUMBER_OF_SEND_SPLICE_WORKERS_PER_SPLICE \
        SEND_SPLICE_INPUT_BUFFER_SIZE_PER_SPLICE NUM_CORE_WORKERS CORE_BUFFER_SIZE NUM_SETUP_WORKERS SETUP_BUFFER_SIZE \
        NUM_PREPARE_REDUCE_WORKERS PREPARE_REDUCE_BUFFER_SIZE NUM_RECURSION_EXECUTOR_WORKERS RECURSION_EXECUTOR_BUFFER_SIZE \
        NUM_RECURSION_PROVER_WORKERS RECURSION_PROVER_BUFFER_SIZE NUM_DEFERRED_WORKERS DEFERRED_BUFFER_SIZE \
        GLOBAL_MEMORY_BUFFER_SIZE; do
      service_env+=("--setenv=SP1_WORKER_$variable=1")
    done
    profile_env+=(--setenv=MEMORY_LIMIT=4294967296 --setenv=SHARD_SIZE=262144 \
      --setenv=ELEMENT_THRESHOLD=33554432 --setenv=HEIGHT_THRESHOLD=524288 \
      --setenv=MINIMAL_TRACE_CHUNK_THRESHOLD=1048576 --setenv=MALLOC_ARENA_MAX=2 \
      --setenv=RUST_LOG=sp1_prover::worker::controller::core=debug,sp1_prover::worker::prover::core=debug,sp1_prover::worker::prover::recursion=debug)
    printf 'RELEASE_SP1_TRACE_PROFILE executor_limit=4294967296 shard_cycles=262144 element_threshold=33554432 height_threshold=524288 trace_chunk_entries=1048576 malloc_arenas=2\n'
    set -- /usr/bin/bash "$GITHUB_WORKSPACE/.github/scripts/observe-sp1-memory.sh" "$@"
  else
    profile_env+=(--setenv=MEMORY_LIMIT=8589934592 --setenv=SHARD_SIZE=524288 \
      --setenv=ELEMENT_THRESHOLD=67108864 --setenv=HEIGHT_THRESHOLD=1048576 \
      --setenv=MINIMAL_TRACE_CHUNK_THRESHOLD=2097152)
  fi
  if [[ "$phase" == compress || "$phase" == wrap ]]; then
    swap_max="${proving_swap_limit:-0}"
  fi
  memory_high=$((memory_max > gib ? memory_max - gib : memory_max))
  if [[ "$phase" == wrap ]]; then
    # The archived run held anonymous memory above MemoryHigh while
    # remaining within the hard cap and the host's independent reserve.
    memory_high=$memory_max
  fi
  printf 'RELEASE_SP1_PHASE_LIMITS phase=%s memory_high_bytes=%d memory_max_bytes=%d swap_max_bytes=%d\n' \
    "$phase" "$memory_high" "$memory_max" "$swap_max"
  echo "RELEASE_SP1_PHASE $phase"
  sudo systemd-run --quiet --wait --pipe --unit="vault-sp1-$phase" \
    --uid="$(id -u)" --gid="$(id -g)" --working-directory="$PWD" \
    --property=MemoryAccounting=yes --property="MemoryHigh=$memory_high" --property="MemoryMax=$memory_max" \
    --property="MemorySwapMax=$swap_max" --property=CPUQuota=300% \
    --setenv=TRACE_CHUNK_SLOTS=2 --setenv=RAYON_NUM_THREADS=3 \
    "${profile_env[@]}" "${service_env[@]}" "$@" || status=$?
  systemctl show "vault-sp1-$phase" --property=Result,ExecMainCode,ExecMainStatus,MemoryPeak || true
  printf 'RELEASE_SP1_PHASE_EXIT %s %d\n' "$phase" "$status"
  return "$status"
}

run_bounded_sp1 build /usr/bin/timeout --kill-after=10s 38m "$(command -v cargo)" +stable build --locked --release
if [[ -n "${worker_source:-}" ]]; then
  worker_sha="$(sha256sum < "$worker_source")"
  test "${worker_sha%% *}" = 2d0c2f727dc632ee2637e917f25c31b20c37986fd3a50877a9fb3b0f97ab72c4
  printf 'RELEASE_SP1_SHARED_PERMITS permits=1 worker_source_sha256=%s\n' "${worker_sha%% *}"
fi
if [[ "$mode" == wrap ]]; then
  mkdir -m 700 "$SP1_GROTH16_CIRCUIT_PATH"
  timeout --kill-after=10s 22m python3 -B "$GITHUB_WORKSPACE/research/zeno-settlement-proof/install-circuit.py" \
    --sp1-install "$SP1_GROTH16_CIRCUIT_PATH/v6.1.0" | tee -a "$GITHUB_STEP_SUMMARY"
fi
if [[ ( "$mode" == compress || "$mode" == wrap ) && "${SP1_PROVING_SWAP:-false}" == true ]]; then
  source "$GITHUB_WORKSPACE/research/zeno-settlement-proof/prover-resources.sh"
  fit_swap_to_disk=false
  if [[ "$mode" == wrap ]]; then
    fit_swap_to_disk=true
  fi
  enable_prover_swap "$build_root" 24 "$fit_swap_to_disk"
  swap_available_kib="$(awk '$1 == "SwapFree:" {print $2; exit}' /proc/meminfo)"
  [[ "$swap_available_kib" =~ ^[0-9]+$ ]]
  proving_swap_limit=$((swap_available_kib * 1024 - 1073741824))
  if (( proving_swap_limit <= 0 )); then
    echo 'The Linux runner did not provide swap above the 1 GiB reserve' >&2
    exit 1
  fi
  if (( proving_swap_limit > 8 * 1073741824 )); then
    proving_swap_limit=$((8 * 1073741824))
  fi
  printf 'RELEASE_SP1_SWAP available_bytes=%d reserve_bytes=1073741824 service_max_bytes=%d\n' \
    "$((swap_available_kib * 1024))" "$proving_swap_limit"
fi
format='RELEASE_SP1_PROCESS elapsed_seconds=%e peak_rss_kib=%M exit=%x'
duration=70m
if [[ "$mode" == execute ]]; then
  duration=5m
elif [[ "$mode" == wrap ]]; then
  duration=165m
elif [[ "$mode" == compress && "${SP1_PROVING_SWAP:-false}" == true ]]; then
  duration=165m
fi
run_bounded_sp1 "$mode" /usr/bin/timeout --kill-after=15s "$duration" /usr/bin/time -f "$format" \
  "$CARGO_TARGET_DIR/release/vault-release-sp1-runner" "$build_root/sp1-elf/proof-b.elf" \
  "$RELEASE_SP1_INPUT" "$RELEASE_SP1_PUBLIC" "$mode"
if [[ "$mode" == compress ]]; then
  test "$(stat --format=%s "$RELEASE_SP1_COMPRESSED")" -le "$((16 * 1024 * 1024))"
  sha256sum "$RELEASE_SP1_COMPRESSED" | awk '{print "RELEASE_SP1_COMPRESSED_SHA256 " $1}' | tee -a "$GITHUB_STEP_SUMMARY"
elif [[ "$mode" == prove || "$mode" == wrap ]]; then
  test "$(stat --format=%s "$RELEASE_SP1_GROTH16_PROOF")" -eq 356
  sha256sum "$RELEASE_SP1_GROTH16_PROOF" | awk '{print "RELEASE_SP1_GROTH16_SHA256 " $1}' | tee -a "$GITHUB_STEP_SUMMARY"
fi
