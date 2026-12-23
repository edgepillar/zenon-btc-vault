"""The payout's offers against miners that look ahead."""

import importlib.util
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch
from dataclasses import replace

from lane_a.counterparty import Counterparty
from regtest_taproot import REFUND_DELAY
from tests.lane_a_fakes import TERMS

DIRECTORY = Path(__file__).parents[1] / "research/lane-a-fees"
spec = importlib.util.spec_from_file_location("waiting", DIRECTORY / "waiting.py")
waiting = importlib.util.module_from_spec(spec)
sys.modules["waiting"] = waiting
spec.loader.exec_module(waiting)


class WaitingTests(unittest.TestCase):
    def test_the_offers_are_those_of_the_program(self):
        for vault_sats in (100_000, 1_000_000, 100_000_000):
            for feerate in (1, 5, 20):
                for blocks in (3, 4):
                    with self.subTest(vault_sats=vault_sats, feerate=feerate, blocks=blocks):
                        program = Counterparty.__new__(Counterparty)
                        program.terms = replace(TERMS, vault_sats=vault_sats, feerate=feerate)
                        program.rpc, fee, fees = None, 0, {}
                        with patch("lane_a.counterparty.first_fee", lambda _, agreed, vsize, blocks: agreed):
                            for left in range(blocks, 0, -1):
                                program.watch = Mock(tip=REFUND_DELAY - 1 - left)
                                fees[left] = fee = program.next_fee(Mock(height=0), fee)
                        self.assertEqual(waiting.offers(vault_sats, feerate, blocks), fees)

    def test_no_pool_waits_unless_it_finds_more_than_every_third_block(self):
        """The two earlier schedules of 23 December 2026 paid the largest pools of that week for waiting, and then a
        hostile depositor's refund could come first."""
        pools = waiting.pools()
        for vault_sats, feerate in ((100_000_000, 5), (1_000_000, 5), (100_000, 5)):
            for blocks in (3, 4):
                with self.subTest(vault_sats=vault_sats, blocks=blocks):
                    now = waiting.offers(vault_sats, feerate, blocks)
                    for name in ("the week's shares", "one with 30 percent"):
                        for hostile in (False, True):
                            fee, last, lost = waiting.play(pools[name], now, vault_sats, hostile=hostile)
                            self.assertEqual((last, lost), (0, 0))
                            self.assertEqual(round(fee * vault_sats), now[blocks])
                    # A pool with more than a third of the hash rate can still gain by waiting.
                    self.assertGreater(waiting.play(pools["one with 35 percent"], now, vault_sats)[1], 0)
        for last, step in ((4, 4), (4, 16)):
            before = waiting.offers(100_000_000, 5, 4, last, step)
            self.assertGreater(waiting.play(pools["the week's shares"], before, 100_000_000, hostile=True)[2], 0.1)

    def test_the_report(self):
        self.assertEqual((DIRECTORY / "report.txt").read_text(encoding="utf-8"), waiting.report())


if __name__ == "__main__":
    unittest.main()
