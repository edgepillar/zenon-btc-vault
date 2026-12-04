from hashlib import sha256
from io import BytesIO
import json
import unittest
from zipfile import ZipFile

from regtest import RegtestError
from vault_evidence.babe_profile import (
    PROFILE_SCHEMA,
    PROGRAM_KEY,
    PROJECTION,
    RECURSION_ROOT,
    read_verified_profile,
)


class ProjectedArchiveTests(unittest.TestCase):
    def setUp(self):
        self.instance = "11" * 32
        self.native_key = "22" * 32
        journal = bytes.fromhex("7c81df6efbf55f119cdac73ac1a5fe8527858669c45e046a545dfe297dc78911")
        self.members = {
            "verifying-key.bin": bytes(360),
            "proof.bin": bytes(128),
            "public-inputs.bin": PROGRAM_KEY[::-1] + journal + RECURSION_ROOT[::-1],
        }
        self.projected_key = sha256(self.members["verifying-key.bin"]).hexdigest()

    def encode(self):
        manifest = {
            "schema": PROFILE_SCHEMA,
            "instance": self.instance,
            "proofBKeySha256": self.native_key,
            "projection": PROJECTION,
            "files": {name: {"bytes": len(data), "sha256": sha256(data).hexdigest()}
                      for name, data in self.members.items()},
        }
        archive_bytes = BytesIO()
        with ZipFile(archive_bytes, "w") as archive:
            archive.writestr("manifest.json", json.dumps(manifest))
            for name, data in self.members.items():
                archive.writestr(name, data)
        return archive_bytes.getvalue()

    def read(self, raw, *, expected_instance=None):
        return read_verified_profile(
            BytesIO(raw), len(raw), sha256(raw).hexdigest(),
            expected_instance or self.instance, self.native_key, self.projected_key,
        )

    def test_delivers_only_the_bound_packet_to_the_proof_verifier(self):
        self.assertEqual(self.read(self.encode()), b"".join(self.members.values()))

    def test_rejects_archive_for_another_selected_instance(self):
        with self.assertRaisesRegex(RegtestError, "different release registration"):
            self.read(self.encode(), expected_instance="33" * 32)

    def test_rejects_another_projected_key_with_matching_manifest(self):
        self.members["verifying-key.bin"] = b"\xaa" * 360
        with self.assertRaisesRegex(RegtestError, "differs from the registered key"):
            self.read(self.encode())

    def test_rejects_wrong_journal_even_when_the_archive_digests_match(self):
        inputs = self.members["public-inputs.bin"]
        self.members["public-inputs.bin"] = inputs[:32] + bytes(32) + inputs[64:]
        with self.assertRaisesRegex(RegtestError, "differ from the registered release statement"):
            self.read(self.encode())
