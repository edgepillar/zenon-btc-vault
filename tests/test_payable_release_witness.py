import io
import unittest
from hashlib import sha256
from unittest.mock import Mock

from regtest import RegtestError
from vault_evidence.payable_release_witness import (
    bind_submission, manifest_members, read_pinned, require_paired_submission, witness_claims,
)


class PayableReleaseWitnessTests(unittest.TestCase):
    def test_unpaired_submission_is_refused(self):
        with self.assertRaisesRegex(RegtestError, "Expected a paired Phase 2 submission"):
            require_paired_submission({"schema": 1, "repository": "edgepillar/zenon-btc-vault"})

    def test_paired_submission_requires_a_source_revision_and_attempt(self):
        submission = {"schema": 1, "repository": "edgepillar/zenon-btc-vault", "source": "a" * 40,
                      "bitcoinRegistrationSha256": "1" * 64, "releaseCaptureSha256": "2" * 64,
                      "run": 111, "attempt": 1, "groth16Artifact": 222, "groth16Attempt": 1,
                      "captureRun": 333, "captureArtifact": 444,
                      "bitcoinRegistrationRun": 555, "bitcoinRegistrationArtifact": 666}
        require_paired_submission(submission)
        with self.assertRaisesRegex(RegtestError, "Invalid paired source revision"):
            require_paired_submission({**submission, "source": "a" * 38})
        with self.assertRaisesRegex(RegtestError, "Invalid paired submission source"):
            require_paired_submission({**submission, "groth16Attempt": 0})

    def test_pinned_member_requires_exact_bytes_and_size(self):
        path = Mock()
        path.name = "acceptance.json"
        path.is_file.return_value = True
        path.is_symlink.return_value = False
        payload = b'{"schema":2}'
        path.open.side_effect = lambda mode: io.BytesIO(payload)
        digest = sha256(payload).hexdigest()
        self.assertEqual(read_pinned(path, digest, len(payload)), payload)
        with self.assertRaisesRegex(RegtestError, "Unexpected digest"):
            read_pinned(path, "0" * 64, len(payload))
        with self.assertRaisesRegex(RegtestError, "Unexpected size"):
            read_pinned(path, digest, len(payload) - 1)

    def test_capture_links_reject_missing_and_repeated_members(self):
        expected = ("capture.sha256", "bitcoin-handoff.json")
        proposal = f"{'1' * 64}  {expected[0]}\n".encode()
        bitcoin = f"{'2' * 64}  {expected[1]}\n".encode()
        self.assertEqual(manifest_members(proposal + bitcoin, expected), dict(zip(expected, ("1" * 64, "2" * 64))))
        for malformed in (proposal, proposal + bitcoin + proposal):
            with self.assertRaisesRegex(RegtestError, "Unexpected paired capture manifest"):
                manifest_members(malformed, expected)

    def test_submission_binds_proof_and_cut(self):
        proof = {"journal": "1" * 64, "guestKey": "0x" + "2" * 64, "proofSha256": "3" * 64}
        transaction = {"send": "4" * 64, "receive": "5" * 64}
        acceptance = {**proof, "accepted": {**transaction, "height": 140}, "eligible": {"height": 169}}
        checkpoint = {"cut": {"hash": "6" * 64, "height": 199}}
        replay = {**checkpoint, "headerSignatures": 31, "cutStatePaths": 6}
        submission = {**proof, **transaction, **replay, "acceptedHeight": 140, "eligibleHeight": 169}
        bind_submission(submission, acceptance, checkpoint, replay)
        for field, changed in (("journal", "7" * 64), ("guestKey", "0x" + "7" * 64),
                               ("proofSha256", "7" * 64), ("receive", "7" * 64),
                               ("eligibleHeight", 168), ("cut", {"hash": "7" * 64, "height": 199}),
                               ("headerSignatures", 30), ("cutStatePaths", 5)):
            with self.subTest(field=field), self.assertRaisesRegex(RegtestError, "Submission differs"):
                bind_submission({**submission, field: changed}, acceptance, checkpoint, replay)

    def test_paired_claims_carry_the_original_package_digests(self):
        claims = [{"target": {"txid": str(index) * 64, "vout": 0}, "asset": str(index) * 64,
                   "input": index + 10, "owner": str(index + 2) * 64, "source": str(index + 4) * 64,
                   "registration": ["registered leaves"], "priorAbsence": "pre-state proof",
                   "authorization": "post-state proof"} for index in (1, 2)]
        packages = [{
            **{field: claim[field] for field in ("target", "asset", "input")},
            "targetBytes": "fixed target bytes", "signedBytesSha256": str(index) * 64,
            "signedChildSha256": str(index + 2) * 64, "signed": "raw bytes excluded from witness",
        } for index, claim in enumerate(claims, 1)]
        authorization = {"claims": claims}
        result = witness_claims(authorization, {"packages": packages})
        self.assertEqual([item["signedBytesSha256"] for item in result], ["1" * 64, "2" * 64])
        self.assertEqual([item["signedChildSha256"] for item in result], ["3" * 64, "4" * 64])
        self.assertTrue(all("signed" not in item for item in result))
        with self.assertRaisesRegex(RegtestError, "differs from its payable authorization"):
            witness_claims(authorization, {"packages": packages[::-1]})
        with self.assertRaisesRegex(RegtestError, "Expected two original payout claims"):
            witness_claims(authorization, {"packages": packages[:1]})


if __name__ == "__main__":
    unittest.main()
