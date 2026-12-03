#!/usr/bin/env bash
set -euo pipefail
umask 077

export GOENV=off GOOS=linux GOARCH=amd64 GOAMD64=v1 GOFLAGS=''
work="$REPLAY_WORK"
tool_dir="$(go env GOTOOLDIR)"
for tool in compile asm link; do
    digest="$(sha256sum < "$tool_dir/$tool" | cut -d' ' -f1)"
    printf 'Go tool: name=%s sha256=%s\n' "$tool" "$digest"
done

for replica in a b; do
    checkout="$GITHUB_WORKSPACE/rebuild-$replica"
    test "$(git -C "$checkout" rev-parse HEAD)" = "$REBUILD_SHA"
    test -z "$(git -C "$checkout" status --porcelain)"
    mkdir "$work/cache-$replica" "$work/temp-$replica"
    for cgo in 1 0; do
        executable="$work/release-cgo-$cgo-$replica"
        (
            cd "$checkout/research/authorization-proof"
            export CGO_ENABLED="$cgo" GOCACHE="$work/cache-$replica" TMPDIR="$work/temp-$replica"
            timeout --kill-after=5s 3m go build -mod=readonly -trimpath -o "$executable" ./cmd/release-proof
        )
        go version -m -json "$executable" | jq -e --arg rev "$REBUILD_SHA" --arg cgo "$cgo" '
            .GoVersion == "go1.26.8" and
            .Path == "github.com/edgepillar/zenon-btc-vault/research/authorization-proof/cmd/release-proof" and
            (.Settings | map({key: .Key, value: .Value}) | from_entries |
              .GOOS == "linux" and .GOARCH == "amd64" and .GOAMD64 == "v1" and
              .CGO_ENABLED == $cgo and .["-trimpath"] == "true" and
              .["vcs.revision"] == $rev and .["vcs.modified"] == "false")
        ' > /dev/null
        size="$(stat --format=%s "$executable")"
        (( size > 0 && size <= 128 * 1024 * 1024 ))
        digest="$(sha256sum < "$executable" | cut -d' ' -f1)"
        printf 'Release verifier: source=%s toolchain=go1.26.8 platform=linux/amd64 CGO_ENABLED=%s replica=%s bytes=%s sha256=%s\n' \
            "$REBUILD_SHA" "$cgo" "$replica" "$size" "$digest"
    done
done

if cmp -s "$work/release-cgo-1-a" "$work/release-cgo-1-b"; then
    printf 'CGO_ENABLED=1 byte equality: true\n'
else
    printf 'CGO_ENABLED=1 byte equality: false\n'
fi

relocated_modules="$work/relocated-modules"
mkdir "$work/cache-relocated"
(
    cd "$GITHUB_WORKSPACE/rebuild-a/research/authorization-proof"
    mv -- "$GOMODCACHE" "$relocated_modules"
    trap 'mv -- "$relocated_modules" "$GOMODCACHE"' EXIT
    CGO_ENABLED=0 GOCACHE="$work/cache-relocated" TMPDIR="$work/temp-a" GOMODCACHE="$relocated_modules" \
        timeout --kill-after=5s 3m go build -mod=readonly -trimpath \
        -o "$work/release-relocated-modules" ./cmd/release-proof
)
if cmp -s "$work/release-cgo-0-a" "$work/release-relocated-modules"; then
    printf 'Pure Go module cache relocation byte equality: true\n'
else
    printf 'Pure Go module cache relocation byte equality: false\n'
fi

python3 -B - "$work" "$GOMODCACHE" "$relocated_modules" <<'PY'
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

section_line = re.compile(
    r"^\s*\[\s*[1-9][0-9]*\]\s+(\S+)\s+(\S+)\s+[0-9a-f]+\s+([0-9a-f]+)\s+([0-9a-f]+)\s"
)


def file_backed_sections(path):
    headers = subprocess.check_output(["readelf", "--wide", "--section-headers", path], text=True, timeout=10)
    sections = {}
    with open(path, "rb") as binary:
        for line in headers.splitlines():
            match = section_line.match(line)
            if match is None:
                continue
            name, kind, offset, size = match.groups()
            if kind == "NOBITS":
                continue
            length = int(size, 16)
            if name in sections or length > 128 * 1024 * 1024:
                raise ValueError("Unexpected ELF section table")
            binary.seek(int(offset, 16))
            payload = binary.read(length)
            if len(payload) != length:
                raise ValueError("Incomplete ELF section")
            sections[name] = {"offset": int(offset, 16), "bytes": length,
                              "sha256": hashlib.sha256(payload).hexdigest()}
    if ".text" not in sections:
        raise ValueError("Missing ELF code section")
    return sections


def compare(first, second):
    return sorted(name for name in first.keys() | second.keys()
                  if first.get(name, {}).get("sha256") != second.get(name, {}).get("sha256"))


def line_table_contains(root, path, section):
    with path.open("rb") as binary:
        binary.seek(section["offset"])
        return root.encode() + b"/" in binary.read(section["bytes"])


work = Path(sys.argv[1])
for profile in ("0", "1"):
    first, second = (file_backed_sections(work / f"release-cgo-{profile}-{replica}") for replica in ("a", "b"))
    print("ELF section inventory: " + json.dumps({"cgo": int(profile), "sections": first,
                                                 "differentSectionsInReplicaB": compare(first, second)}, sort_keys=True))

baseline = work / "release-cgo-0-a"
relocated = work / "release-relocated-modules"
before, after = map(file_backed_sections, (baseline, relocated))
print("Module cache relocation inventory: " + json.dumps({
    "changedContents": compare(before, after),
    "baselineLineTableIncludesCacheRoot": line_table_contains(sys.argv[2], baseline, before[".gopclntab"]),
    "relocatedLineTableIncludesCacheRoot": line_table_contains(sys.argv[3], relocated, after[".gopclntab"]),
}, sort_keys=True))
PY

if ! cmp -s "$work/release-cgo-0-a" "$work/release-cgo-0-b"; then
    printf 'CGO_ENABLED=0 byte equality: false\n'
    exit 1
fi
printf 'CGO_ENABLED=0 byte equality: true\n'
mv "$work/release-cgo-0-a" "$work/release-proof"
