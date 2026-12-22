import json
from pathlib import Path
import tempfile
import unittest

from regtest import RegtestError
from lane_a.swap import payout_policy
from tests.lane_a_counterparty import Operator, require_apart


class OperatorTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.base = Path(directory.name)

    def test_a_party_keeps_its_files_private(self):
        party = Operator(self.base)
        path = party.write("payout-policy", payout_policy({"txid": "11" * 32, "vout": 1}, 2_500, "5120"))
        self.assertEqual([entry.stat().st_mode & 0o777 for entry in (party.home, path)], [0o700, 0o600])
        self.assertEqual(json.loads(party.read("payout-policy")),
                         {"outpoint": "11" * 32 + ":1", "sats": 2_500, "script": "5120", "refund_delay": 6})
        with self.assertRaisesRegex(RegtestError, "could not run cat"):
            party.read("missing")
        party.close()
        self.assertEqual(list(self.base.iterdir()), [])

    def test_the_separation_check_refuses_one_user_and_failed_commands(self):
        depositor, other = Operator(self.base), Operator(self.base)
        state = self.base / "state"
        state.mkdir(mode=0o700)
        # Two parties of the same user can read each other's files.
        with self.assertRaisesRegex(RegtestError, "can read the other's files"):
            require_apart(depositor, other, state)
        # A party whose commands all fail reads nothing, which must not pass for separation.
        other.prefix = ["false"]
        with self.assertRaisesRegex(RegtestError, "cannot read its own files"):
            require_apart(depositor, other, state)


if __name__ == "__main__":
    unittest.main()
