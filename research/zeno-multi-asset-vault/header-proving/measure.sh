#!/usr/bin/env bash
# Measures what it costs to prove a stretch of mainnet's headers when the
# vault's verifier runs in the prover itself, without a contract's
# interpreter. It builds the guest with the SP1 release that Zeno's own
# measurements used, and executes it. A second guest checks the evidence of
# the gas probe's calls, which prove a transaction as well, and a third runs
# the light client on a proven state. With PROVE=<count> it also proves that
# many headers, which takes a machine with 16 GB some minutes.
# Usage: measure.sh <work-dir> <headers> <first height> <start height> <count>...
set -euo pipefail

mkdir -p "${1:?usage: measure.sh <work-dir> <headers> <first height> <start height> <count>...}"
work="$(cd "$1" && pwd)"
headers="$(cd "$(dirname "$2")" && pwd)/$(basename "$2")"
shift 2
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# fetch <url> <sha256> <file>
fetch() {
  curl --disable --fail --silent --show-error --location --proto '=https' --retry 3 --max-time 600 --output "$3" "$1"
  echo "$2  $3" | sha256sum --check --strict --quiet
}
releases=https://github.com/succinctlabs
fetch "$releases/sp1/releases/download/v6.10.0/cargo_prove_v6.10.0_linux_amd64.tar.gz" \
  10394a834a0ab325b3736a74d0b7087274f2c6a66e2b38f96ecf3e9ecdf9e7b5 "$work/cargo-prove.tar.gz"
fetch "$releases/rust/releases/download/succinct-1.96.0-64bit-v3/rust-toolchain-x86_64-unknown-linux-gnu.tar.gz" \
  23905647c8ba007bed72e9207ceada06d08023f4dca73c87a122acbe7468ce07 "$work/toolchain.tar.gz"
mkdir -p "$work/bin" "$work/toolchain"
tar -xzf "$work/cargo-prove.tar.gz" -C "$work/bin"
tar -xzf "$work/toolchain.tar.gz" -C "$work/toolchain"
chmod -R u+x "$work/toolchain/bin" "$work/toolchain/lib/rustlib/x86_64-unknown-linux-gnu/bin"
rustup toolchain link succinct "$work/toolchain"
rustup toolchain install 1.96.0 --profile minimal

for guest in header-guest evidence-guest client-guest; do
  (cd "$here/guest" && CARGO_TARGET_DIR="$work/guest-target" "$work/bin/cargo-prove" prove build --locked \
    --binaries "$guest" --output-directory "$work" --elf-name "$guest")
done
run() {
  CARGO_TARGET_DIR="$work/host-target" cargo +1.96.0 run --release --locked --manifest-path "$here/host/Cargo.toml" --bin "$@"
}
run evidence-host -- "$work/evidence-guest" "$here/../vault-spv-probe/fixture.txt"
# The difficulty changes 172 blocks above the start, and the client then waits
# for more blocks, so its days begin later.
run client-host -- "$work/client-guest" "$headers" "$1" "$(($2 + 200))" "$here/../vault-spv-probe/fixture.txt"
run header-host -- "$work/header-guest" "$headers" "$@"
