#!/usr/bin/env bash
set -euo pipefail

work_dir="$1"
# https://bitcoincore.org/bin/bitcoin-core-32.1/SHA256SUMS
case "$(uname -s):$(uname -m)" in
  Linux:x86_64)
    archive_name=bitcoin-32.1-x86_64-linux-gnu.tar.gz
    archive_size=93921790
    archive_sha256=61545c17c3120fb7412f896d248b11993af04ec8817aad3649c55b2afb044963
    ;;
  Linux:aarch64)
    archive_name=bitcoin-32.1-aarch64-linux-gnu.tar.gz
    archive_size=89188396
    archive_sha256=7ed37c7373eb6aa3e3f72842596a1afeba1b223717033cade9842b25773e1922
    ;;
  *)
    printf '%s\n' 'Bitcoin regtest requires Linux x86-64 or arm64.' >&2
    exit 1
    ;;
esac
archive="${work_dir}/${archive_name}"

curl --disable --fail --silent --show-error --proto '=https' \
  --connect-timeout 10 --max-time 120 --max-filesize "$archive_size" \
  --output "$archive" "https://bitcoincore.org/bin/bitcoin-core-32.1/${archive_name}"
test "$(stat --format=%s "$archive")" = "$archive_size"
printf '%s  %s\n' "$archive_sha256" "$archive" | sha256sum --check --strict

python3 -B - "$archive" "${work_dir}/bitcoind" <<'PY'
from pathlib import Path
import shutil
import sys
import tarfile

archive, binary = map(Path, sys.argv[1:])
with tarfile.open(archive, "r:gz") as release:
    member = release.getmember("bitcoin-32.1/bin/bitcoind")
    if member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE) or not 0 < member.size <= 100 * 1024 * 1024:
        raise SystemExit("Expected a bounded regular bitcoind archive member")
    with release.extractfile(member) as source, binary.open("xb") as target:
        shutil.copyfileobj(source, target, length=1024 * 1024)
binary.chmod(0o700)
archive.unlink()
PY
