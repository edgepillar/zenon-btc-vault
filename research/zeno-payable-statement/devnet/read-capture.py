"""Hydrate the pinned payable capture archives with per-member bounds."""

from hashlib import sha256
from io import BytesIO
from pathlib import Path
import stat
import sys
from zipfile import ZipFile


kind, size_arg, digest, directory = sys.argv[1:]
size = int(size_arg)
target = Path(directory)
formats = {
    "proposal": (32_768, {
        "pending.json": 8_192, "assigned-inputs.json": 49_152, "proposal.json": 49_152,
        "statement.json": 2_048, "targets.json": 2_048, "capture.sha256": 1_024,
    }),
    "checkpoint": (10 * 1024 * 1024, {"checkpoint.tar": 42_321_920}),
    "release-checkpoint": (24 * 1024 * 1024, {"checkpoint.tar": 96 * 1024 * 1024}),
    "bitcoin-handoff": (576 * 1024, {
        "bitcoin-blocks.json": 2 * 256 * 1024 + 4096, "registrations.json": 8192,
        "targets.json": 2048, "bitcoin-handoff.json": 1024, "release-capture.sha256": 256,
    }),
    "groth16": (16_384, {"fixture.json": 8192, "fixture.sha256": 256, "groth16.json": 4096}),
    "acceptance": (256 * 1024, {
        "acceptance.json": 49_152, "acceptance.sha256": 2048, "submission.json": 8192,
        "native.json": 2048, "native-checkpoint.json": 256 * 1024, "native-replay.json": 8192,
        "payable-authorizations.json": 49_152, "bitcoin-registration.json": 8192,
    }),
    "proof-b": (24 * 1024, {"payable-proof-b.json": 8192, "receipt.json": 8192}),
    "sp1-proof": (16 * 1024, {"sp1-groth16-proof.bin": 356, "sp1-groth16.vk": 492, "sp1-receipt.json": 8192}),
}
max_zip, limits = formats[kind]
if not 0 < size <= max_zip:
    raise SystemExit("Unexpected payable capture archive size")
raw = sys.stdin.buffer.read(size + 1)
if len(raw) != size or sha256(raw).hexdigest() != digest:
    raise SystemExit("Payable capture archive differs from the selected artifact")

with ZipFile(BytesIO(raw)) as archive:
    members = archive.infolist()
    if len(members) != len(limits) or {item.filename for item in members} != limits.keys():
        raise SystemExit("Unexpected payable capture archive members")
    for member in members:
        mode = stat.S_IFMT(member.external_attr >> 16)
        limit = limits[member.filename]
        if mode not in (0, stat.S_IFREG) or not 0 < member.file_size <= limit:
            raise SystemExit("Unexpected payable capture member type or size")
        if kind == "checkpoint" and member.file_size != limit:
            raise SystemExit("Unexpected payable checkpoint length")
    for member in members:
        with archive.open(member) as source, (target / member.filename).open("xb") as output:
            remaining = member.file_size
            while remaining:
                chunk = source.read(min(remaining, 1024 * 1024))
                if not chunk:
                    raise SystemExit("Truncated payable capture member")
                output.write(chunk)
                remaining -= len(chunk)
            if source.read(1):
                raise SystemExit("Payable capture member exceeds its declared size")
print(f"PAYABLE_CAPTURE_ARCHIVE {kind} {size} {digest}")
