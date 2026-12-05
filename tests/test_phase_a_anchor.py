"""Fixed wire vector and field-binding controls for the proposed anchor."""

from dataclasses import replace
from hashlib import sha256, sha3_256
from pathlib import Path
import unittest

from vault_evidence.phase_a_anchor import PhaseAAnchor


ANCHOR = PhaseAAnchor(
    chain_id=1777,
    genesis=bytes(range(32)),
    epoch=9,
    height=144,
    momentum_hash=bytes(range(32, 64)),
    state_root=bytes(range(64, 96)),
    qc_hash=bytes(range(96, 128)),
)
EXPECTED_PAYLOAD = bytes.fromhex(
    "5a4e4e31000000090000000000000090"
    "8ad330b54b3b3f320d14a06f986fa0b71a8a425e71db77f608539f00a4ce778b"
)


class PhaseAAnchorTests(unittest.TestCase):
    def test_known_payload_and_script(self):
        self.assertEqual(ANCHOR.payload(), EXPECTED_PAYLOAD)
        self.assertEqual(ANCHOR.op_return_script(), b"\x6a\x30" + EXPECTED_PAYLOAD)

    def test_digest_commits_to_each_field(self):
        changes = {
            "chain_id": ANCHOR.chain_id + 1,
            "genesis": ANCHOR.genesis[:-1] + b"\xff",
            "epoch": ANCHOR.epoch + 1,
            "height": ANCHOR.height + 1,
            "momentum_hash": ANCHOR.momentum_hash[:-1] + b"\xff",
            "state_root": ANCHOR.state_root[:-1] + b"\xff",
            "qc_hash": ANCHOR.qc_hash[:-1] + b"\xff",
        }
        for field, value in changes.items():
            with self.subTest(field=field):
                changed = replace(ANCHOR, **{field: value})
                self.assertNotEqual(changed.payload()[16:], EXPECTED_PAYLOAD[16:])

    def test_rejects_fields_outside_the_proposed_wire_format(self):
        for field, value in (
            ("chain_id", True), ("epoch", -1), ("epoch", 1 << 32), ("height", 1 << 64),
            ("genesis", b""), ("momentum_hash", bytes(31)), ("state_root", bytes(33)),
            ("qc_hash", "00" * 32),
        ):
            with self.subTest(field=field, value=value):
                with self.assertRaises(ValueError):
                    replace(ANCHOR, **{field: value})

    def test_stage_2_candidate_preimage_and_tagged_hash(self):
        fixture = (
            Path(__file__).resolve().parents[1]
            / "research/phase-a-bitcoin-spv/tests/stage_2_taproot_candidate.txt"
        )
        fields = dict(line.split(" ", 1) for line in fixture.read_text(encoding="ascii").splitlines())
        preimage = (
            b"ZNN_CKPT_V5"
            + (1777).to_bytes(4, "big")
            + (9).to_bytes(8, "big")
            + (144).to_bytes(8, "big")
            + bytes(range(64))
        )
        self.assertEqual(len(preimage), 95)
        self.assertEqual(preimage.hex(), fields["preimage"])
        digest = sha3_256(preimage).digest()
        self.assertEqual(digest.hex(), fields["sha3_256"])
        tag = sha256(b"TapTweak").digest()
        internal_key = bytes.fromhex(fields["internal_key"])
        self.assertEqual(len(internal_key), 32)
        self.assertEqual(sha256(tag + tag + internal_key + digest).hexdigest(), fields["tap_tweak"])
        output_key = bytes.fromhex(fields["output_key"])
        self.assertEqual(len(output_key), 32)
        self.assertEqual((b"\x51\x20" + output_key).hex(), fields["script_pubkey"])
