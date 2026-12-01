"""Seal the private portions of a disposable regtest handoff."""

from hashlib import sha256
from io import BytesIO
from struct import pack, unpack
import subprocess

from regtest import require

from .proofs import digest32
from .regtest_checkpoint import MAX_CHECKPOINT_BYTES


MAX_RELAYER_BACKUP_BYTES = 1024 * 1024
MAX_REGISTRATION_BYTES = 16 * 1024
MEMBER_LIMITS = (MAX_CHECKPOINT_BYTES, MAX_REGISTRATION_BYTES, MAX_RELAYER_BACKUP_BYTES)
DOMAIN = b"zenon-btc-vault/regtest-handoff\x00\x01"
MAX_ENVELOPE_BYTES = sum(MEMBER_LIMITS) + 4096


def seal_handoff(blocks, registration, relayer_backup, recipient, binding):
    data = bytearray(DOMAIN + digest32(binding))
    for member, limit in zip((blocks, registration, relayer_backup), MEMBER_LIMITS):
        require(0 < len(member) <= limit, "A regtest handoff member exceeds its bound")
        data.extend(pack(">I", len(member)))
        data.extend(member)
    result = subprocess.run(
        ["openssl", "cms", "-encrypt", "-binary", "-outform", "DER", "-aes-256-gcm",
         "-recip", str(recipient), "-keyopt", "rsa_padding_mode:oaep", "-keyopt", "rsa_oaep_md:sha256"],
        input=data, capture_output=True, timeout=30,
    )
    require(result.returncode == 0 and 0 < len(result.stdout) <= MAX_ENVELOPE_BYTES,
            "Could not seal the bounded regtest handoff")
    return result.stdout


def open_handoff(envelope, recipient, private_key, binding, envelope_sha):
    require(0 < len(envelope) <= MAX_ENVELOPE_BYTES and sha256(envelope).digest() == digest32(envelope_sha),
            "The sealed regtest handoff differs from its recorded digest")
    result = subprocess.run(
        ["openssl", "cms", "-decrypt", "-binary", "-inform", "DER",
         "-recip", str(recipient), "-inkey", str(private_key)],
        input=envelope, capture_output=True, timeout=30,
    )
    require(result.returncode == 0, "The sealed regtest handoff did not authenticate")
    stream = BytesIO(result.stdout)
    prefix = DOMAIN + digest32(binding)
    require(stream.read(len(prefix)) == prefix, "The regtest handoff belongs to a different proposal")
    members = []
    for limit in MEMBER_LIMITS:
        raw_size = stream.read(4)
        require(len(raw_size) == 4, "A regtest handoff member length is incomplete")
        size, = unpack(">I", raw_size)
        require(0 < size <= limit, "A regtest handoff member exceeds its bound")
        member = stream.read(size)
        require(len(member) == size, "A regtest handoff member is incomplete")
        members.append(member)
    require(not stream.read(1), "The regtest handoff contains trailing data")
    blocks, registration, relayer_backup = members
    return blocks, registration, relayer_backup
