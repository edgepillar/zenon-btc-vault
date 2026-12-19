"""Checks the delay race against closed forms and a simulation, and that the
committed report is what the script prints."""

import importlib.util
from pathlib import Path
import random
import unittest

ROOT = Path(__file__).resolve().parent.parent
RACE = ROOT / "research" / "zeno-multi-asset-vault" / "delay-race"
SPEC = importlib.util.spec_from_file_location("delay_race", RACE / "race.py")
race = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(race)
# The deep checkpoints take several seconds, so the tests share one report.
REPORT = race.report()


def simulate(rng, q, needed, blocks):
    """One campaign of the restarting miner, event by event. Returns the
    block intervals until the capture and the blocks that the miner mined."""
    now = 0.0
    mined = 0
    while True:
        mine = theirs = 0
        proposed = None
        while True:
            arrival = now + rng.expovariate(1.0)
            if proposed is not None and arrival > proposed + blocks:
                return proposed + blocks, mined
            now = arrival
            if rng.random() < q:
                mine += 1
                mined += 1
            else:
                theirs += 1
            if theirs > mine:
                break
            if proposed is None and mine >= needed:
                proposed = now


class DelayRaceTests(unittest.TestCase):
    def test_the_committed_report_is_current(self):
        self.assertEqual((RACE / "report.txt").read_text(encoding="utf-8"), REPORT)

    def test_a_window_is_either_held_or_lost(self):
        for q, lead, blocks in ((0.1, 0, 0.5), (0.3, 3, 24), (0.45, 8, 144), (0.4, 0, 6)):
            outcome = race.window(q, lead, blocks)
            self.assertAlmostEqual(outcome.held + outcome.lost, 1.0, places=12)
        self.assertEqual(race.window(0.3, 0, 0).held, 1.0)

    def test_one_block_with_no_delay(self):
        # The miner captures with its first block if that block comes first,
        # so a branch succeeds with probability q, lasts one block and costs
        # the one block that the vault then follows.
        for q in (0.1, 0.3, 0.45):
            result = race.campaign(q, 1, 0)
            self.assertAlmostEqual(result.chance, q, places=12)
            self.assertAlmostEqual(result.time, 1.0, places=12)
            self.assertAlmostEqual(result.private / result.chance, 1.0, places=12)

    def test_the_simulation_agrees(self):
        rng = random.Random(20261218)
        for q, needed, blocks, runs in ((0.4, 8, 24, 2000), (0.3, 8, 0.5, 1000)):
            exact = race.campaign(q, needed, blocks)
            outcomes = [simulate(rng, q, needed, blocks) for _ in range(runs)]
            time = sum(outcome[0] for outcome in outcomes) / runs
            mined = sum(outcome[1] for outcome in outcomes) / runs
            self.assertLess(abs(time / (exact.time / exact.chance) - 1), 0.1)
            self.assertLess(abs(mined / (exact.private / exact.chance) - 1), 0.1)

    def test_the_design_quotes_the_report(self):
        design = (ROOT / "research" / "zeno-multi-asset-vault" / "registrar-spv.md").read_text(encoding="utf-8")
        rows = [line for line in REPORT.splitlines() if line.startswith("|")]
        self.assertEqual(len(rows), 2 + 5 + 2 + 6 + 2 + 4 + 2 + 4)
        for row in rows:
            self.assertIn(row + "\n", design)

    def test_the_design_quotes_the_reaction_figures(self):
        # A relayer's reaction shortens a delay: three minutes off an hour's
        # checkpoint delay, or a delay of none at all.
        design = (ROOT / "research" / "zeno-multi-asset-vault" / "registrar-spv.md").read_text(encoding="utf-8")
        design = " ".join(design.split())
        checkpoint = race.FIXTURE_DEPTH + 1
        quotes = (
            (checkpoint, 0, "about 3 years and 49,000 BTC"),
            (checkpoint, 360, "12 years and 190,000 BTC"),
            (checkpoint, 342, "11 years and 170,000 BTC"),
            (race.REFUND_BLOCKS, 0, "about 330 days and 15,000 BTC"),
            (race.REFUND_BLOCKS, 60, "360 days and 16,000 BTC"),
        )
        for needed, momentums, quote in quotes:
            self.assertEqual(race.cell(0.10, needed, momentums).replace(", ", " and "), quote.removeprefix("about "))
            self.assertIn(quote, design)

    def test_the_depths_keep_a_recent_proof_within_the_bound(self):
        for depth in race.DEPTHS:
            momentums = race.deepest_delay(depth)
            self.assertLessEqual(momentums, race.LONGEST_DELAY)
            self.assertLessEqual(depth + race.MAX_ADVANCE + race.expected_blocks(momentums), race.PROOF_HEADERS + 0.5)
        self.assertEqual([race.deepest_delay(depth) for depth in race.DEPTHS], [2160, 2160, 2160, 2160, 1260, 60])
        for momentums in race.CADENCE_DELAYS:
            depth = race.cadence_depth(momentums)
            blocks = race.expected_blocks(momentums)
            self.assertLessEqual(depth + 2 * blocks, race.PROOF_HEADERS)
            # One advance must move the checkpoint faster than Bitcoin mines,
            # with a quarter to spare.
            self.assertGreaterEqual(min(race.MAX_ADVANCE, race.ADVANCE_HEADERS - depth), blocks / 0.75)
        self.assertEqual([race.cadence_depth(momentums) for momentums in race.CADENCE_DELAYS], [160, 148, 136, 124])

    def test_the_relaying_gas_matches_the_design(self):
        # Moving the checkpoint 48 blocks every eight hours at the fixture's
        # depth and delay takes about 22 million gas a day.
        self.assertEqual(race.gas(race.stepped_gas(7, 30)), "22 million")
        self.assertEqual(race.call_gas(race.ADVANCE_GAS, 54), 3_617_326)


if __name__ == "__main__":
    unittest.main()
