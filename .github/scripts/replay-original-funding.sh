#!/usr/bin/env bash
# Replay the original funding chain without keys.
# The `cutoff` job of research-replays.yml runs this with the job's environment.
set -eo pipefail

umask 077
mkdir "$PAYABLE_RESTORE/csv-replay"
python3 -B - <<'PY'
import os
from pathlib import Path

from regtest import start_regtest
from vault_evidence.multi_asset_regtest import read_handoff, restore_blocks

work = Path(os.environ["PAYABLE_RESTORE"])
registrations, chain, _ = read_handoff(work / "bitcoin")
with start_regtest(work / "bitcoind", work / "csv-replay", disable_wallet=True) as rpc:
    restore_blocks(rpc, chain, registrations)
print(f"Restored the original funding tip at height {chain['height']}")
PY
