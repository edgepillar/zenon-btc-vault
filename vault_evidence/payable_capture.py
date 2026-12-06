"""Check bounded archives for the current payable Vault evidence chain."""

import json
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


def materialize(stream, target, size, digest, limits, manifest, maximum, allocation):
    require(shutil.disk_usage(target.parent).free >= 10 * 1024**3 + allocation,
            "Insufficient space for the payable evidence archive")
    with checked_archive(stream, size, digest, limits, max_archive_bytes=maximum) as archive:
        target.mkdir(mode=0o700)
        for name in limits:
            with (archive / name).open("rb") as source, (target / name).open("xb") as output:
                shutil.copyfileobj(source, output, length=1024**2)
    return verify_manifest(target, manifest, limits)


def restore_archive(stream, target):
    materialize(stream, target, ARCHIVE_BYTES, ARCHIVE_SHA256, MEMBER_LIMITS, "capture.sha256",
                ARCHIVE_BYTES, 2 * sum(MEMBER_LIMITS.values()))
    print(f"VAULT_PAYABLE_CAPTURE_VERIFIED {ARCHIVE_BYTES} bytes sha256:{ARCHIVE_SHA256}")


def restore_guest(stream, target, pin):
    limits = {"payable-host": 128 * 1024**2, "guest.json": 4096, "guest.sha256": 512}
    manifest = materialize(stream, target, pin["bytes"], pin["archiveSha256"], limits,
                           "guest.sha256", 129 * 1024**2, sum(limits.values()))
    require(manifest == {"payable-host": pin["hostSha256"], "guest.json": pin["manifestSha256"]},
            "The payable guest archive differs from the qualified host or manifest")
    print(f"VAULT_PAYABLE_GUEST_ARCHIVE_VERIFIED {pin['artifact']} sha256:{pin['archiveSha256']}")


if __name__ == "__main__":
    directory, *pins = sys.argv[1:]
    if not pins:
        restore_archive(sys.stdin.buffer, Path(directory))
    else:
        [pin] = pins
        restore_guest(sys.stdin.buffer, Path(directory), json.loads(Path(pin).read_text(encoding="utf-8")))
