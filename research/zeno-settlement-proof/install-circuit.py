"""Stream released Groth16 circuits and verify the pinned key."""

import gzip
import hashlib
import json
import shutil
import sys
import tarfile
from contextlib import nullcontext
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Optional
from urllib.request import Request, urlopen


MIB = 1024**2
MAX_UNPACKED = 26 * 1024**3
MAX_MEMBER_COUNT = 64
FILES = {"groth16_vk.bin", "groth16_pk.bin", "groth16_circuit.bin", "constraints.json"}
FREE_SPACE_FLOOR = 10 * 1024**3


@dataclass(frozen=True)
class CircuitArchive:
    url: str
    etag: str
    size: int
    vk_size: int
    vk_sha256: str
    sha256: Optional[str] = None
    s3_checksum: Optional[str] = None
    members: Optional[dict[str, tuple[int, str]]] = None


ZIREN = CircuitArchive(
    url="https://zkm-toolchain.s3.us-west-2.amazonaws.com/v2.0.0-groth16.tar.gz",
    etag='"28b1550007090ddb26232c7224854666-1391"',
    size=11_660_948_984,
    vk_size=428,
    vk_sha256="b3e14fe98042c3ff6f219172965bddd8dda586c556adac9b4acbd285e13d3cdb",
    sha256="d8fe235382c59306fc663182b07ae736abcf8c2bcec19a54af565dbe6f032d29",
)

SP1 = CircuitArchive(
    url="https://sp1-circuits.s3-us-east-2.amazonaws.com/v6.1.0-groth16.tar.gz",
    etag='"06c0c00b698a872f5a78cb31056d077b-741"',
    size=6_211_807_514,
    vk_size=492,
    vk_sha256="4388a21c687fdd5f218d7e3d13190cac4c5355818d3605fd5fb811df468ee696",
    sha256="18beebb6cd0cc9b4d4a240ee4f49511da6c2a7e51724bad4232de538a9147810",
    s3_checksum="YwP5cL7BIIg=",
    members={
        "constraints.json": (
            111_997_113, "1fb0b3d5f59c45b8f41973b111604aba2402db3c8e887074300ab8d164def92b",
        ),
        "groth16_circuit.bin": (
            2_437_991_441, "d6a66be2702206e2b1a20bebf7096142864feac9e399a309e5e6e00353264cbc",
        ),
        "groth16_pk.bin": (
            5_862_173_061, "c3760e0e3b58487f8704680d5b3ad32a9fbca9f3cb0749d69055c4f1271ca167",
        ),
        "groth16_vk.bin": (
            492, "4388a21c687fdd5f218d7e3d13190cac4c5355818d3605fd5fb811df468ee696",
        ),
    },
)


class PinnedStream:
    def __init__(self, response, size, *, report_progress=False):
        self.response = response
        self.size = size
        self.remaining = size
        self.digest = hashlib.sha256()
        self.progress_interval = 256 * MIB
        self.next_report = self.progress_interval if report_progress else size + 1

    def read(self, size):
        if not 0 <= size <= MIB:
            raise ValueError("Invalid archive read size")
        data = self.response.read(min(self.remaining, size))
        if not data and size and self.remaining:
            raise EOFError("Circuit archive transport ended early")
        self.remaining -= len(data)
        self.digest.update(data)
        received = self.size - self.remaining
        if received >= self.next_report:
            print(f"RELEASE_SP1_CIRCUIT_STREAM received_bytes={received} expected_bytes={self.size}",
                  file=sys.stderr, flush=True)
            self.next_report += self.progress_interval
        return data


class BoundedExpansion:
    def __init__(self, source):
        self.source = source
        self.remaining = MAX_UNPACKED + MIB

    def read(self, size):
        data = self.source.read(min(size, self.remaining + 1))
        self.remaining -= len(data)
        if self.remaining < 0:
            raise ValueError("Circuit stream exceeds its expansion limit")
        return data


def extract(response, spec, destination=None):
    if response.geturl() != spec.url or response.status != 200:
        raise ValueError("Unexpected circuit archive source")
    if response.headers.get("ETag") != spec.etag or int(response.headers["Content-Length"]) != spec.size:
        raise ValueError("Circuit archive version or size differs")
    if spec.s3_checksum and (
        response.headers.get("x-amz-checksum-type") != "FULL_OBJECT"
        or response.headers.get("x-amz-checksum-crc64nvme") != spec.s3_checksum
    ):
        raise ValueError("Unexpected circuit archive checksum metadata")
    if destination is not None and spec.sha256 is None:
        raise ValueError("Installation requires a pinned archive SHA-256")
    stream = PinnedStream(response, spec.size, report_progress=spec is SP1)
    members = {}
    expanded = 0
    with gzip.GzipFile(fileobj=stream) as decoder:
        uncompressed = BoundedExpansion(decoder)
        with tarfile.open(fileobj=uncompressed, mode="r|") as archive:
            for index, member in enumerate(archive):
                path = PurePosixPath(member.name)
                if index >= MAX_MEMBER_COUNT or path.is_absolute() or ".." in path.parts:
                    raise ValueError("Unexpected circuit archive path or member count")
                if member.isdir():
                    continue
                if not member.isreg() or member.size <= 0:
                    raise ValueError("Unexpected circuit archive member type or size")
                expanded += member.size
                if expanded > MAX_UNPACKED:
                    raise ValueError("Circuit archive exceeds its expansion limit")
                if path.name not in FILES:
                    continue
                if path.name in members:
                    raise ValueError("Duplicate circuit archive member")
                if path.name == "groth16_vk.bin" and member.size != spec.vk_size:
                    raise ValueError("Unexpected circuit verifying key size")
                if spec.members is not None and member.size != spec.members[path.name][0]:
                    raise ValueError("Circuit member size differs from its manifest")
                target = nullcontext()
                if destination is not None:
                    if shutil.disk_usage(destination).free < FREE_SPACE_FLOOR + member.size:
                        raise ValueError("Insufficient disk headroom for a circuit member")
                    target = (destination / path.name).open("xb")
                digest = hashlib.sha256()
                with target as output, archive.extractfile(member) as source:
                    while chunk := source.read(MIB):
                        digest.update(chunk)
                        if output is not None:
                            output.write(chunk)
                member_sha = digest.hexdigest()
                if spec.members is not None and member_sha != spec.members[path.name][1]:
                    raise ValueError("Circuit member SHA-256 differs from its manifest")
                members[path.name] = {"bytes": member.size, "sha256": member_sha}
                if destination is not None:
                    print(f"SETTLEMENT_CIRCUIT_MEMBER {path.name} {member.size}", flush=True)
        # Require the gzip trailer, including when tar ends before it.
        padding = 0
        while chunk := uncompressed.read(MIB):
            padding += len(chunk)
            if padding > MIB or any(chunk):
                raise ValueError("Unexpected trailing circuit archive content")
    if stream.remaining or members.keys() != FILES:
        raise ValueError("Incomplete circuit archive")
    archive_sha = stream.digest.hexdigest()
    if spec.sha256 is not None and archive_sha != spec.sha256:
        raise ValueError("Circuit archive SHA-256 differs")
    if members["groth16_vk.bin"]["sha256"] != spec.vk_sha256:
        raise ValueError("Circuit key differs from the source-pinned verifier")
    return {
        "url": spec.url,
        "etag": spec.etag,
        "archiveBytes": spec.size,
        "archiveSha256": archive_sha,
        "expandedFileBytes": expanded,
        "members": members,
    }


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--sp1-install":
        spec, destination = SP1, Path(sys.argv[2])
    elif len(sys.argv) == 2 and sys.argv[1] == "--sp1-manifest":
        spec, destination = SP1, None
    elif len(sys.argv) == 2:
        spec, destination = ZIREN, Path(sys.argv[1])
    else:
        raise SystemExit("usage: install-circuit.py <Ziren output directory> | --sp1-manifest | --sp1-install <directory>")
    headers = {"If-Match": spec.etag}
    if spec.s3_checksum:
        headers["x-amz-checksum-mode"] = "ENABLED"
    if destination is not None:
        if spec.sha256 is None:
            raise SystemExit("Circuit installation requires the archive SHA-256")
        destination.mkdir(mode=0o700)
        if spec.members is not None:
            install_bytes = sum(size for size, _ in spec.members.values())
            if shutil.disk_usage(destination).free < FREE_SPACE_FLOOR + install_bytes:
                raise SystemExit(f"Circuit installation needs {install_bytes} bytes above the disk floor")
            print(f"RELEASE_SP1_CIRCUIT_INSTALL installed_bytes={install_bytes} reserve_bytes={FREE_SPACE_FLOOR}",
                  flush=True)
    with urlopen(Request(spec.url, headers=headers), timeout=60) as response:
        result = extract(response, spec, destination)
    if spec is SP1:
        print(f"RELEASE_SP1_CIRCUIT_MANIFEST {json.dumps(result, sort_keys=True)}", flush=True)
    else:
        print(f"SETTLEMENT_CIRCUIT_ARCHIVE_SHA256 {result['archiveSha256']}", flush=True)
