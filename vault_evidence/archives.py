"""Read bounded evidence archives and verify their exact manifests."""

from contextlib import contextmanager
from hashlib import sha256
from io import BytesIO
import stat
from zipfile import ZIP_DEFLATED, ZIP_STORED, Path, ZipFile

from regtest import require

from .proofs import digest32


MAX_ARCHIVE_BYTES = 100 * 1024


@contextmanager
def checked_archive(stream, byte_count, expected_digest, limits, *, max_archive_bytes=MAX_ARCHIVE_BYTES):
    require(0 < byte_count <= max_archive_bytes, "Evidence archive exceeds its transport limit")
    data = stream.read(byte_count + 1)
    require(len(data) == byte_count and sha256(data).digest() == digest32(expected_digest),
            "Evidence archive does not match its original digest and size")
    with ZipFile(BytesIO(data)) as archive:
        members = archive.infolist()
        require(len(members) == len(limits) and {member.filename for member in members} == set(limits),
                "Unexpected evidence archive members")
        for member in members:
            mode = stat.S_IFMT(member.external_attr >> 16)
            require(mode in (0, stat.S_IFREG) and 0 < member.file_size <= limits[member.filename] and
                    not member.flag_bits & 1 and member.compress_type in (ZIP_STORED, ZIP_DEFLATED),
                    "Evidence archive contains an invalid member")
        yield Path(archive)


def read_member(root, name, limit):
    with (root / name).open("rb") as source:
        data = source.read(limit + 1)
    require(0 < len(data) <= limit, "Unexpected evidence member size")
    return data


def verify_manifest(root, name, limits):
    expected = limits.keys() - {name}
    manifest = {}
    for line in read_member(root, name, limits[name]).decode("ascii").splitlines():
        digest, member = line.split("  ", 1)
        require(member in expected and member not in manifest, "Unexpected evidence manifest entry")
        with (root / member).open("rb") as source:
            actual = sha256()
            size = 0
            while chunk := source.read(min(1024**2, limits[member] + 1 - size)):
                size += len(chunk)
                require(size <= limits[member], "Unexpected evidence member size")
                actual.update(chunk)
        require(size > 0 and actual.digest() == digest32(digest), "Evidence member does not match the manifest")
        manifest[member] = digest
    require(set(manifest) == expected, "Evidence manifest is incomplete")
    return manifest
