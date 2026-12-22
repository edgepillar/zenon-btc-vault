from dataclasses import replace
from math import log
import unittest
from unittest.mock import Mock, patch

from mock_release import Withdrawal
from regtest import RegtestError
from regtest_taproot import FundingBlock
from vault_evidence.lane_a_timing import (
    ZENON_REORG_MOMENTUMS, AgreedLock, DisclosureBudget, RefundBudget, ZenonLockObservation, block_wait_seconds,
    late_probability, require_agreed_lock, require_buried_lock, require_disclosure_window, require_fee_reserve,
    require_refund_first, unpinnable_fee,
)


class DisclosureBudgetTests(unittest.TestCase):
    def budget(self, **changes):
        fields = {"funding_confirmations": 3, "bitcoin_inclusion_blocks": 2, "payout_confirmations": 2, "bitcoin_wait_seconds": 15,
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
        for name in ("funding_confirmations", "bitcoin_inclusion_blocks", "payout_confirmations", "bitcoin_wait_seconds",
                     "zenon_claim_seconds", "bitcoin_block_seconds"):
            for value in (0, -1, True, 1.0):
                with self.subTest(name=name, value=value), self.assertRaisesRegex(RegtestError, "positive integers"):
                    self.budget(**{name: value})


LOCK = ZenonLockObservation(1777, "ab" * 32, 9, 1_000_000, "cd" * 32, 1_043_200, "ef" * 32, "12345", "zts1znn", "z1me",
                            1, "77" * 32, 9)


class AgreedLockTests(unittest.TestCase):
    AGREED = AgreedLock("12345", "zts1znn", "z1me", "77" * 32)

    def test_every_term_must_match(self):
        require_agreed_lock(LOCK, self.AGREED)
        for changes, reason in (
            ({"point": "78" * 32}, "another secret"), ({"point_type": 0}, "another secret"),
            ({"point_type": 2}, "another secret"), ({"recipient": "z1other"}, "another address"),
            ({"amount": "1234"}, "another amount or token"), ({"amount": "123450"}, "another amount or token"),
            ({"token": "zts1qsr"}, "another amount or token"),
        ):
            with self.subTest(changes=changes), self.assertRaisesRegex(RegtestError, reason):
                require_agreed_lock(replace(LOCK, **changes), self.AGREED)

    def test_an_observation_is_whole_or_without_a_lock(self):
        absent = ZenonLockObservation(1777, "ab" * 32, 9, 1_000_000, "cd" * 32)
        with self.assertRaisesRegex(RegtestError, "absent"):
            require_agreed_lock(absent, self.AGREED)
        for name in ("expiry", "lock_sha256", "amount", "token", "recipient", "point_type", "point", "lock_height"):
            with self.subTest(name=name), self.assertRaisesRegex(RegtestError, "Incomplete"):
                replace(LOCK, **{name: None})


class BuriedLockTests(unittest.TestCase):
    def test_a_lock_that_the_chain_can_still_drop_is_refused(self):
        # A node drops at most thirty Momentums, so the thirtieth on top of the lock's own makes it permanent.
        young, buried = (replace(LOCK, height=height, lock_height=100) for height in (129, 130))
        with self.assertRaisesRegex(RegtestError, "not buried deeply enough to sign"):
            require_buried_lock(young, ZENON_REORG_MOMENTUMS + 1)
        require_buried_lock(buried, ZENON_REORG_MOMENTUMS + 1)

    def test_a_lock_is_no_newer_than_the_frontier(self):
        for height in (0, 10, True):
            with self.subTest(height=height), self.assertRaisesRegex(RegtestError, "newer than the frontier"):
                replace(LOCK, lock_height=height)


class RefundFirstTests(unittest.TestCase):
    BUDGET = RefundBudget(lock_confirmations=31, refund_inclusion_blocks=3, refund_confirmations=1,
                          zenon_claim_seconds=900, bitcoin_block_seconds=1_200, tolerance=1e-6)

    def test_waits_are_the_tail_of_independent_blocks(self):
        # One block outlasts t with chance exp(-t / interval).
        self.assertEqual(block_wait_seconds(1, 600, 1e-6), int(600 * log(1e6)) + 1)
        for blocks in (1, 8, 146):
            for interval in (5, 600, 1_200):
                wait = block_wait_seconds(blocks, interval, 1e-6)
                self.assertLessEqual(late_probability(blocks, wait, interval), 1e-6)
                self.assertGreater(late_probability(blocks, wait - 1, interval), 1e-6)
                self.assertGreater(wait, blocks * interval)
        # At one block every ten minutes, seven blocks outlast three hours about once in a thousand times.
        self.assertAlmostEqual(late_probability(7, 3 * 3_600, 600), 0.00104, places=5)

    def test_the_lock_must_outlast_the_refund(self):
        funding = FundingBlock(100, "34" * 32, "5120" + "78" * 32)
        lock = LOCK
        withdrawal = Withdrawal("zenon:1777", "lane-a", lock.ptlc_id, "12" * 32, 0, 100_000, "5120" + "56" * 32)

        def check(tip, lock, observed=None):
            with patch("vault_evidence.lane_a_timing.current_funding_tip", return_value=tip):
                return require_refund_first(Mock(), withdrawal, funding, approved_lock=lock,
                                            observe_lock=lambda _: observed or lock, budget=self.BUDGET)
        # Twelve hours are enough from the funding block on; three are not.
        self.assertEqual(check(100, lock), 100)
        refused = "could expire before the depositor's refund confirms"
        with self.assertRaisesRegex(RegtestError, refused):
            check(100, replace(lock, expiry=lock.timestamp + 3 * 3_600))
        # Six blocks to maturity, then up to two more: the exact second is still refused.
        needed = block_wait_seconds(8, 1_200, 1e-6) + 900
        self.assertEqual(self.BUDGET.seconds(6), needed)
        with self.assertRaisesRegex(RegtestError, refused):
            check(100, replace(lock, expiry=lock.timestamp + needed))
        self.assertEqual(check(100, replace(lock, expiry=lock.timestamp + needed + 1)), 100)
        # Each block that has passed shortens the wait, down to a refund that could be in the next one.
        waits = [self.BUDGET.seconds(max(1, 106 - tip)) for tip in range(100, 108)]
        self.assertEqual(waits, sorted(waits, reverse=True))
        self.assertEqual(waits[5], waits[7])
        with self.assertRaisesRegex(RegtestError, "observation changed"):
            check(100, lock, replace(lock, height=10))

    def test_refuses_budgets_without_a_margin(self):
        for changes in ({"refund_inclusion_blocks": 0}, {"bitcoin_block_seconds": 1.0}, {"zenon_claim_seconds": -1}):
            with self.subTest(changes=changes), self.assertRaisesRegex(RegtestError, "positive integers"):
                replace(self.BUDGET, **changes)
        for tolerance in (0.0, 0.01, 1, float("nan")):
            with self.subTest(tolerance=tolerance), self.assertRaisesRegex(RegtestError, "small chance"):
                replace(self.BUDGET, tolerance=tolerance)


class FeeReserveTests(unittest.TestCase):
    def test_our_child_outbids_the_largest_hostile_one(self):
        # On Bitcoin Core 32.1 a 1,000 vB child that paid 1,130 sats needed 1,146 from ours, at its relay increment
        # of 0.1 sat/vB. The fee here leaves room for the 1 sat/vB of older nodes.
        self.assertEqual(unpinnable_fee(124, 153, 1), 1_124 + 153)
        self.assertEqual(unpinnable_fee(124, 153, 10), 11_240 + 153)
        self.assertEqual(unpinnable_fee(124, 153, 1.5), 1_686 + 153)
        self.assertGreater(unpinnable_fee(124, 153, 1), 1_146)

    def test_the_sponsor_coin_covers_that_fee_and_its_change(self):
        self.assertEqual(require_fee_reserve(1_277 + 330, 124, 153, 1), 1_277)
        with self.assertRaisesRegex(RegtestError, "cannot outbid a hostile fee child"):
            require_fee_reserve(1_277 + 329, 124, 153, 1)


class DisclosureDepthTests(unittest.TestCase):
    def test_the_secret_waits_for_a_buried_funding(self):
        funding = FundingBlock(100, "34" * 32, "5120" + "78" * 32)
        withdrawal = Withdrawal("zenon:1777", "lane-a", LOCK.ptlc_id, "12" * 32, 0, 100_000, "5120" + "56" * 32)
        budget = DisclosureBudget(funding_confirmations=2, bitcoin_inclusion_blocks=3, payout_confirmations=1,
                                  bitcoin_wait_seconds=4_800, zenon_claim_seconds=900, bitcoin_block_seconds=1_200)

        def check(tip):
            with patch("vault_evidence.lane_a_timing.current_funding_tip", return_value=tip):
                return require_disclosure_window(Mock(), withdrawal, funding, approved_lock=LOCK,
                                                 observe_lock=lambda _: LOCK, budget=budget)
        with self.assertRaisesRegex(RegtestError, "not buried deeply enough"):
            check(100)
        # Between the second confirmation and the last height at which three blocks still end before the refund.
        self.assertEqual([check(101), check(102)], [101, 102])
        with self.assertRaisesRegex(RegtestError, "reaches CSV maturity"):
            check(103)
