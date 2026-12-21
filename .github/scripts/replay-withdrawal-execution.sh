#!/usr/bin/env bash
# Replay the recorded withdrawal and reconstruct the authorization statement.
# The `execution` job of zeno-checks.yml runs this with the job's environment.
set -eo pipefail

umask 077
work="$(mktemp -d "$RUNNER_TEMP/zeno-execution-checks.XXXXXX")"
test "$(df -PB1 "$work" | awk 'NR == 2 { print $4 }')" -ge "$((16 * 1024 * 1024 * 1024))"
devnet="$work/devnet"
git init --quiet "$devnet"
timeout 120s git -C "$devnet" fetch --quiet --depth 1 https://github.com/Zeno-L2/zeno-devnet.git "$ZENO_DEVNET_SHA"
git -C "$devnet" checkout --quiet --detach FETCH_HEAD
test "$(git -C "$devnet" rev-parse HEAD)" = "$ZENO_DEVNET_SHA"
withdrawal="$GITHUB_WORKSPACE/research/zeno-withdrawal"
printf '%s  %s\n' '81c5739a3632cea328626b5ddde0732f2324d444800c2b532f8583770538bb21' "$withdrawal/evidence.json" |
  sha256sum --check --strict
cp "$withdrawal/capture.ts" "$devnet/flows/vault-evidence.ts"
cp "$withdrawal/batch-proof.ts" "$devnet/flows/"
(
  cd "$devnet"
  timeout 8m npm ci --no-audit --no-fund
  timeout 2m npm run typecheck
  timeout 60s npm exec --offline -- tsx flows/vault-evidence.ts --verify "$withdrawal/evidence.json"
)
GOTOOLCHAIN=go1.26.0 ZENO_MODE=replay timeout 4m \
  bash research/zeno-contract-authorization/build-authorizer.sh "$devnet"
evidence=research/zeno-execution-replay
printf '%s  %s\n' "$(cat "$evidence/authorization.sha256")" "$evidence/authorization.json" | sha256sum --check --strict
timeout 60s "$work/verify-execution" statement "$evidence/authorization.json" \
  "$evidence/execution.json" "$work" "$(cat "$evidence/execution.sha256")" > "$work/replay.log"
python3 -B - "$work" <<'PYTHON'
import json
import sys
from pathlib import Path

work = Path(sys.argv[1])
with (work / "replay.log").open("rb") as source:
    raw = source.read(16_385)
if len(raw) > 16_384:
    raise SystemExit("Replay output exceeded its byte limit")
prefix = b"AUTHORIZATION_STATEMENT_JSON "
statements = [line[len(prefix):] for line in raw.splitlines() if line.startswith(prefix)]
if len(statements) != 1 or not isinstance(json.loads(statements[0]), dict):
    raise SystemExit("Replay did not select exactly one authorization statement")
(work / "statement.json").write_bytes(statements[0] + b"\n")
PYTHON
printf 'ZENO_EXECUTION_WORK=%s\n' "$work" >> "$GITHUB_ENV"
