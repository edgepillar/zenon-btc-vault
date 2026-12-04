"""Restore exact members from a bounded payable evidence archive."""

from hashlib import sha256
from io import BytesIO
from pathlib import Path
import stat
import sys
from zipfile import ZIP_DEFLATED, ZIP_STORED, ZipFile


FORMATS = {
    "proposal": (32_768, {
        "pending.json": 8_192, "assigned-inputs.json": 49_152, "proposal.json": 49_152,
        "statement.json": 2_048, "targets.json": 2_048, "capture.sha256": 1_024,
    }),
    "checkpoint": (10 * 1024**2, {"checkpoint.tar": 64 * 1024**2}),
    "bitcoin-handoff": (32_768, {
        "bitcoin-blocks.json": 2 * 256 * 1024 + 4096, "registrations.json": 8192,
        "targets.json": 2048, "bitcoin-handoff.json": 1024, "release-capture.sha256": 512,
    }),
    "proof-b-registration": (8192, {
        "payable-authorizations.json": 49_152, "bitcoin-registration.json": 8192,
        "proof-b-registration.json": 2048,
    }),
    "paired-proof-b": (16_384, {"payable-proof-b.json": 8192, "proof-b-receipt.json": 4096}),
    "paired-acceptance": (65_536, {
        "acceptance.json": 96 * 1024, "acceptance.sha256": 2048, "pending.json": 8192,
        "proposal.json": 49_152, "statement.json": 2048, "native.json": 2048,
        "native-preflight.json": 4096, "native-checkpoint.json": 256 * 1024, "native-replay.json": 4096,
        "fixture.json": 8192, "groth16.json": 4096, "submission.json": 4096,
    }),
    "archived-acceptance": (32_768, {
        "acceptance.json": 96 * 1024, "acceptance.sha256": 1024, "submission.json": 4096,
        "native.json": 2048, "native-checkpoint.json": 256 * 1024, "native-replay.json": 4096,
        "payable-authorizations.json": 32_768, "bitcoin-registration.json": 16_384,
    }),
    "groth16": (8192, {"fixture.json": 8192, "fixture.sha256": 128, "groth16.json": 4096}),
}


def restore(source, kind, size, digest, target):
    maximum, limits = FORMATS[kind]
    if not 0 < size <= maximum:
        raise SystemExit("Unexpected payable capture archive size")
    raw = source.read(size + 1)
    if len(raw) != size or sha256(raw).hexdigest() != digest:
        raise SystemExit("Payable capture archive differs from the selected artifact")

    with ZipFile(BytesIO(raw)) as archive:
        members = archive.infolist()
        if len(members) != len(limits) or {member.filename for member in members} != limits.keys():
            raise SystemExit("Unexpected payable capture archive members")
        for member in members:
            mode = stat.S_IFMT(member.external_attr >> 16)
            if (mode not in (0, stat.S_IFREG) or
                    not 0 < member.file_size <= limits[member.filename] or
                    member.flag_bits & 1 or member.compress_type not in (ZIP_STORED, ZIP_DEFLATED)):
                raise SystemExit("Unexpected payable capture member type or size")
        for member in members:
            with archive.open(member) as data, (target / member.filename).open("xb") as output:
                remaining = member.file_size
                while remaining:
                    chunk = data.read(min(remaining, 1024**2))
                    if not chunk:
                        raise SystemExit("Truncated payable capture member")
                    output.write(chunk)
                    remaining -= len(chunk)
                if data.read(1):
                    raise SystemExit("Payable capture member exceeds its declared size")


if __name__ == "__main__":
    kind, size_arg, digest, directory = sys.argv[1:]
    restore(sys.stdin.buffer, kind, int(size_arg), digest, Path(directory))
    print(f"PAYABLE_CAPTURE_ARCHIVE {kind} {size_arg} {digest}")
