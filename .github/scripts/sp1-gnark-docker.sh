#!/usr/bin/env bash
set -euo pipefail

# The pinned SP1 FFI invokes these two commands when proving Groth16.
if [[ "$#" == 1 && "$1" == info ]]; then
  exec "$SP1_DOCKER_BIN" info
fi
if [[ "$#" != 15 || "$1" != run || "$2" != --rm ]]; then
  echo 'Unexpected SP1 Docker command' >&2
  exit 2
fi
shift 2
[[ "$1" == -v && "$3" == -v && "$5" == -v ]] || exit 2
[[ "$2" == "$SP1_GROTH16_CIRCUIT_PATH/v6.1.0:/circuit" ]] || exit 2
[[ "$4" == "$TMPDIR/"*:/witness && "$6" == "$TMPDIR/"*:/output ]] || exit 2
circuit="$2" witness="$4" output="$6"
shift 6
[[ "$1" == "$SP1_GNARK_IMAGE" && "$2" == prove && "$3" == --system && "$4" == groth16 ]] || exit 2
[[ "$5" == /circuit && "$6" == /witness && "$7" == /output ]] || exit 2

"$SP1_DOCKER_BIN" create --pull never --network none --log-driver none \
  --cidfile "$SP1_GNARK_CID" --cpus 3 \
  --memory "$SP1_GNARK_MEMORY" --memory-swap "$SP1_GNARK_MEMORY_TOTAL" \
  --env GOMAXPROCS=3 --env "GOMEMLIMIT=$SP1_GNARK_HEAP_LIMIT" \
  -v "$circuit:ro" -v "$witness:ro" -v "$output" "$@" >/dev/null
cid="$(cat "$SP1_GNARK_CID")"
[[ "$cid" =~ ^[0-9a-f]{64}$ ]] || exit 2
exec "$SP1_DOCKER_BIN" start --attach "$cid"
