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

source "$here/sp1.sh"
for guest in header-guest evidence-guest client-guest; do
  build_guest "$guest"
done
run evidence-host -- "$work/evidence-guest" "$here/../vault-spv-probe/fixture.txt"
# The difficulty changes 172 blocks above the start, and the client then waits
# for more blocks, so its days begin later.
run client-host -- "$work/client-guest" "$headers" "$1" "$(($2 + 200))" "$here/../vault-spv-probe/fixture.txt"
run header-host -- "$work/header-guest" "$headers" "$@"
