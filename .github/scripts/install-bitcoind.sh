#!/usr/bin/env bash
set -euo pipefail

work_dir="$1" version="${2:-32.1}"
archive_name="bitcoin-${version}-x86_64-linux-gnu.tar.gz"
archive="${work_dir}/${archive_name}"
# From https://bitcoincore.org/bin/bitcoin-core-32.1/SHA256SUMS and the same file of the others. Those are for the
# question which versions a user may have.
case "$version" in
  32.1) archive_size=93921790 archive_sha256=61545c17c3120fb7412f896d248b11993af04ec8817aad3649c55b2afb044963;;
  32.2) archive_size=93888923 archive_sha256=e0e6c28d2e692fc1ba9f8c2878bf34af58fbbef675c6b5f5eec144ff6b3a1294;;
  30.6) archive_size=76161729 archive_sha256=4627db405a1fccb76ce335c16d0207b83eec08401a6f4fee995eadc8b54ac696;;
  28.4) archive_size=49617940 archive_sha256=661c02443433c006a52bd3e688c1bc14a37fb95b964f40dfe7b1dc4ffcac2926;;
  26.2) archive_size=48184619 archive_sha256=77c63bec845b318c07f3a7660c579f63da18b58d25699ab8b8df6034e8ed55c0;;
  *) echo "no checksum for Bitcoin Core $version" >&2; exit 1;;
esac

# The 94 MB archive needs about 1 MB/s to arrive within the time limit. A
# connection that stays slower for 20 seconds is dropped and the download is
# retried, up to three times.
curl --disable --fail --silent --show-error --proto '=https' \
  --connect-timeout 10 --max-time 120 --max-filesize "$archive_size" \
  --speed-limit 1048576 --speed-time 20 --retry 3 --retry-all-errors --retry-delay 5 \
  --output "$archive" "https://bitcoincore.org/bin/bitcoin-core-${version}/${archive_name}"
test "$(stat --format=%s "$archive")" = "$archive_size"
printf '%s  %s\n' "$archive_sha256" "$archive" | sha256sum --check --strict

python3 -B - "$archive" "${work_dir}/bitcoind" "$version" <<'PY'
from pathlib import Path
import shutil
import sys
import tarfile

archive, binary = map(Path, sys.argv[1:3])
with tarfile.open(archive, "r:gz") as release:
    member = release.getmember(f"bitcoin-{sys.argv[3]}/bin/bitcoind")
    if member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE) or not 0 < member.size <= 100 * 1024 * 1024:
        raise SystemExit("Expected a bounded regular bitcoind archive member")
    with release.extractfile(member) as source, binary.open("xb") as target:
        shutil.copyfileobj(source, target, length=1024 * 1024)
binary.chmod(0o700)
archive.unlink()
PY
