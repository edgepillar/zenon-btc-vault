"""Check and materialize the original PR #48 payable capture."""

from pathlib import Path
import shutil
import sys

from regtest import require

from .archives import checked_archive, verify_manifest


ARCHIVE_BYTES = 9_965_879
ARCHIVE_SHA256 = "4bdc9718d97afa2f8d534b85b50a4de37e2dc8388bc67095ff5cecadd730c25e"
MEMBER_LIMITS = {
    "assigned-inputs.json": 256 * 1024,
    "bitcoin-blocks.json": 16 * 1024**2,
    "bitcoin-handoff.json": 1024**2,
    "capture.sha256": 4096,
    "checkpoint.tar": 528 * 1024**2,
    "pending.json": 8192,
    "proposal.json": 128 * 1024,
    "registrations.json": 256 * 1024,
    "statement.json": 4096,
    "targets.json": 64 * 1024,
    "verified-funding.json": 1024**2,
}


def restore_archive(stream, target):
    allocation = sum(MEMBER_LIMITS.values())
    require(shutil.disk_usage(target.parent).free >= 10 * 1024**3 + 2 * allocation,
            "Insufficient space for the payable capture and restored databases")
    with checked_archive(stream, ARCHIVE_BYTES, ARCHIVE_SHA256, MEMBER_LIMITS,
                         max_archive_bytes=ARCHIVE_BYTES) as archive:
        target.mkdir(mode=0o700)
        for name in MEMBER_LIMITS:
            with (archive / name).open("rb") as source, (target / name).open("xb") as output:
                shutil.copyfileobj(source, output, length=1024**2)
    verify_manifest(target, "capture.sha256", MEMBER_LIMITS)
    print(f"VAULT_PAYABLE_CAPTURE_VERIFIED {ARCHIVE_BYTES} bytes sha256:{ARCHIVE_SHA256}")


if __name__ == "__main__":
    [directory] = sys.argv[1:]
    restore_archive(sys.stdin.buffer, Path(directory))
