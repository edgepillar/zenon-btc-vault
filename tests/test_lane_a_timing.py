import unittest

from regtest import RegtestError
from vault_evidence.lane_a_timing import DisclosureBudget


class DisclosureBudgetTests(unittest.TestCase):
    def budget(self, **changes):
        fields = {"bitcoin_inclusion_blocks": 2, "payout_confirmations": 2, "bitcoin_wait_seconds": 15,
                  "zenon_claim_seconds": 10, "bitcoin_block_seconds": 5}
        return DisclosureBudget(**{**fields, **changes})

    def test_accepts_a_wait_that_covers_the_planned_blocks(self):
        # Inclusion within two blocks plus a second confirmation spans three blocks of five seconds.
        self.assertEqual(self.budget().bitcoin_wait_seconds, 15)

    def test_refuses_a_wait_shorter_than_the_planned_blocks(self):
        for changes in ({"bitcoin_wait_seconds": 14}, {"bitcoin_block_seconds": 600}, {"payout_confirmations": 6}):
            with self.subTest(changes=changes), self.assertRaisesRegex(RegtestError, "shorter than its planned blocks"):
                self.budget(**changes)

    def test_refuses_fields_that_are_not_positive_integers(self):
        for name in ("bitcoin_inclusion_blocks", "payout_confirmations", "bitcoin_wait_seconds",
                     "zenon_claim_seconds", "bitcoin_block_seconds"):
            for value in (0, -1, True, 1.0):
                with self.subTest(name=name, value=value), self.assertRaisesRegex(RegtestError, "positive integers"):
                    self.budget(**{name: value})
