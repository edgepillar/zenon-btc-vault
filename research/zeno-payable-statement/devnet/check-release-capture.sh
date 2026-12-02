#!/usr/bin/env bash
set -euo pipefail

work="$1"
(
  cd "$work/recorded"
  sha256sum pending.json assigned-inputs.json proposal.json statement.json targets.json checkpoint.tar |
    cmp -s - capture.sha256
)
{
  digest="$(sha256sum <"$work/recorded/capture.sha256")"
  printf '%s  capture.sha256\n' "${digest%% *}"
  digest="$(sha256sum <"$work/bitcoin/bitcoin-handoff.json")"
  printf '%s  bitcoin-handoff.json\n' "${digest%% *}"
} | cmp -s - "$work/bitcoin/release-capture.sha256"
cmp -s "$work/recorded/targets.json" "$work/bitcoin/targets.json"
printf 'PAYABLE_RELEASE_CAPTURE_LINKS proposal checkpoint bitcoin targets\n'
