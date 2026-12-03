"""Reference encoding for the proposed full-digest Phase A anchor."""

from dataclasses import dataclass
from hashlib import sha256
from struct import pack


DOMAIN = b"zenon-btc-vault/phase-a-checkpoint\x00\x01"
MAGIC = b"ZNN1"


@dataclass(frozen=True)
class PhaseAAnchor:
    chain_id: int
    genesis: bytes
    epoch: int
    height: int
    momentum_hash: bytes
    state_root: bytes
    qc_hash: bytes

    def __post_init__(self):
        lengths = ((self.chain_id, 64), (self.epoch, 32), (self.height, 64))
        if any(type(value) is not int or not 0 <= value < (1 << bits) for value, bits in lengths):
            raise ValueError("Checkpoint chain ID, epoch and height must fit their unsigned wire fields")
        hashes = (self.genesis, self.momentum_hash, self.state_root, self.qc_hash)
        if any(type(value) is not bytes or len(value) != 32 for value in hashes):
            raise ValueError("Checkpoint genesis, Momentum, state and QC digests must each be 32 bytes")

    def payload(self) -> bytes:
        header = pack(">4sIQ", MAGIC, self.epoch, self.height)
        preimage = b"".join((
            DOMAIN, pack(">Q", self.chain_id), self.genesis, header,
            self.momentum_hash, self.state_root, self.qc_hash,
        ))
        return header + sha256(preimage).digest()

    def op_return_script(self) -> bytes:
        payload = self.payload()
        return b"\x6a" + bytes([len(payload)]) + payload
