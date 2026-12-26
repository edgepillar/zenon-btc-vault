"""Checks the delay race against closed forms and a simulation, and that the
committed report is what the script prints."""

import importlib.util
import math
import os
from pathlib import Path
import random
import unittest

ROOT = Path(__file__).resolve().parent.parent
RACE = ROOT / "research" / "zeno-multi-asset-vault" / "delay-race"
SPEC = importlib.util.spec_from_file_location("delay_race", RACE / "race.py")
race = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(race)
REPORT = (RACE / "report.txt").read_text(encoding="utf-8")
# The deep checkpoints take longer than all of the other tests here.
in_ci = unittest.skipUnless(os.environ.get("CI"), "Takes most of a minute, so only CI runs it")
# The refund block and its six descendants, in the fixture.
REFUND_BLOCKS = 7


def simulate(rng, strategy, q, needed, blocks, response=0.0):
    """One campaign of a miner that follows a strategy, event by event.
    Returns the block intervals until the capture and the blocks lost. A lead
    of the public chain ends the delay once it has lasted for `response`."""
    now = lost = 0.0
    while True:
        mine = theirs = 0
        proposed = behind = None
        while mine >= needed and theirs - mine < strategy.end or (mine, theirs) in strategy.stays:
            arrival = now + rng.expovariate(1.0)
            if behind is not None and min(arrival, (proposed or 0) + blocks) >= behind + response:
                proposed = behind = None
            if proposed is not None and arrival > proposed + blocks:
                return proposed + blocks, lost + mine
            now = arrival
            if rng.random() < q:
                mine += 1
            else:
                theirs += 1
            if theirs <= mine:
                behind = None
                if proposed is None and mine >= needed:
                    proposed = now
            elif proposed is not None and behind is None:
                behind = now
        if mine <= theirs:
            lost += mine


def cost_by_trial(q, needed, blocks, soonest, deficit=60):
    """What `best` finds, in another way: the prize at which a miner that
    decides at each step gets just as much as it spends."""
    p, theirs = 1 - q, 1 if soonest else 0
    windows = [race.window(q, lead, blocks) for lead in range(needed + 1)]
    spent = [w.held * blocks + w.lost_time if soonest else w.held_private + w.lost_private for w in windows]

    def gains(prize):
        def begins(lead):
            return prize * windows[lead].held - spent[lead] + windows[lead].lost * behind[1]
        behind = [0.0] * (deficit + 2)
        for _ in range(300):
            behind[0] = begins(0)
            for k in range(1, deficit + 1):
                behind[k] = max(0.0, q * (behind[k - 1] - 1) + p * (behind[k + 1] - theirs))
        row = [begins(needed - b) for b in range(needed)] + behind
        for a in range(needed - 1, -1, -1):
            for b in range(needed + deficit, -1, -1):
                after = 0.0 if a == b == 0 else row[b + 1]
                stop = a if a > b and not soonest else 0.0
                row[b] = q * (row[b] - 1) + p * (after - theirs)
                if (a, b) != (0, 0):
                    row[b] = max(stop, row[b])
        return row[0] > 0
    low, high = 1.0, 1e9
    for _ in range(60):
        middle = (low * high) ** 0.5
        low, high = (low, middle) if gains(middle) else (middle, high)
    return high


class DelayRaceTests(unittest.TestCase):
    @in_ci
    def test_the_committed_report_is_current(self):
        self.assertEqual(race.report(), REPORT)

    def test_a_window_is_either_held_or_lost(self):
        for q, lead, blocks in ((0.1, 0, 0.5), (0.3, 3, 24), (0.45, 8, 144), (0.4, 0, 6)):
            outcome = race.window(q, lead, blocks)
            self.assertAlmostEqual(outcome.held + outcome.lost, 1.0, places=12)
        self.assertEqual(race.window(0.3, 0, 0).held, 1.0)

    def test_a_walk_that_is_behind(self):
        # From one block behind, the next block decides if two behind is the
        # end, and the chances of a fair game are known.
        chance, steps = race.catch_up(0.3, 1, 2)
        self.assertAlmostEqual(chance, 0.3)
        self.assertAlmostEqual(steps, 1.0)
        chance, steps = race.catch_up(0.5 - 1e-6, 2, 5)
        self.assertAlmostEqual(chance, 3 / 5, places=4)
        self.assertAlmostEqual(steps, 2 * 3, places=3)
        self.assertEqual(race.catch_up(0.4, 3, 3), (0.0, 0.0))

    def test_one_block_with_no_delay(self):
        # The miner captures with its next block, whoever found the ones
        # before, and loses that one.
        for q in (0.1, 0.3, 0.45):
            self.assertAlmostEqual(race.best(q, 1, 0, soonest=True).cost, 1 / q, places=9)
            self.assertAlmostEqual(race.best(q, 1, 0, soonest=False).cost, 1.0, places=9)

    def test_another_way_to_the_same_costs(self):
        for q, needed, blocks in ((0.4, 8, 6), (0.45, 5, 0.5), (0.3, 7, 1), (0.45, 12, 24)):
            for soonest in (True, False):
                with self.subTest(q=q, needed=needed, blocks=blocks, soonest=soonest):
                    cost = race.best(q, needed, blocks, soonest=soonest).cost
                    self.assertAlmostEqual(cost_by_trial(q, needed, blocks, soonest) / cost, 1.0, places=6)

    def test_a_response_time_counts_the_same_for_every_delay(self):
        for q in (0.1, 0.3, 0.45):
            # Without one it is the window that the prices take, but for the steps of a Momentum.
            self.assertAlmostEqual(race.through(q, 360, 0) / race.window(q, 0, 6).held, 1.0, delta=0.02)
            for response in (6, 18):
                more = [race.through(q, momentums, response) / race.through(q, momentums, 0)
                        for momentums in (60, 360, 720)]
                self.assertLess(max(more) - min(more), 0.002)
                expected = math.exp((1 - q) * race.expected_blocks(response))
                self.assertAlmostEqual(more[0] / expected, 1.0, delta=0.015)

    def test_a_response_time_lowers_the_price_by_no_more(self):
        # The same strategies against relayers that take three minutes.
        rng, response = random.Random(20261225), race.expected_blocks(18)
        for q, needed, blocks in ((0.4, 8, 6), (0.45, 8, 36)):
            strategy = race.best(q, needed, blocks, soonest=True)
            spent = sum(simulate(rng, strategy, q, needed, blocks, response)[0] for _ in range(6000)) / 6000
            more = race.through(q, 360, 18) / race.through(q, 360, 0)
            self.assertLess(1 / more - 0.04, spent / strategy.cost)
            self.assertLess(spent / strategy.cost, 1.0)

    def test_the_simulation_agrees(self):
        rng = random.Random(20261223)
        for q, needed, blocks, runs in ((0.4, 8, 24, 1500), (0.45, 12, 6, 1500), (0.3, 8, 0.5, 700)):
            # A miner that starts again whenever it is behind.
            simple = race.Strategy(0.0, frozenset((a, b) for a in range(needed) for b in range(a + 1)), 1)
            for aim, soonest in ((0, True), (1, False)):
                with self.subTest(q=q, needed=needed, blocks=blocks, soonest=soonest):
                    strategy = race.best(q, needed, blocks, soonest=soonest)
                    spent = [sum(simulate(rng, each, q, needed, blocks)[aim] for _ in range(runs)) / runs
                             for each in (strategy, simple)]
                    self.assertLess(abs(spent[0] / strategy.cost - 1), 0.1)
                    self.assertGreater(spent[1], 0.95 * strategy.cost)

    def test_the_design_quotes_the_report(self):
        design = "".join((RACE.parent / page).read_text(encoding="utf-8")
                         for page in ("registrar-spv.md", "light-vault-design.md"))
        rows = [line for line in REPORT.splitlines() if line.startswith("|")]
        self.assertEqual(len(rows), 2 + 5 + 2 + 9 + 2 + 6 + 2 + 2 + 2 + 3)
        for row in rows:
            self.assertIn(row + "\n", design)

    @in_ci
    def test_the_design_quotes_the_reaction_figures(self):
        # A relayer's reaction shortens a delay: three minutes off an hour's
        # checkpoint delay, or a delay of none at all.
        design = (ROOT / "research" / "zeno-multi-asset-vault" / "registrar-spv.md").read_text(encoding="utf-8")
        design = " ".join(design.split())
        checkpoint = race.FIXTURE_DEPTH + 1
        quotes = (
            (0.10, checkpoint, 0, "about 350 days or 16,000 BTC"),
            (0.10, checkpoint, 360, "8.3 years or 140,000 BTC"),
            (0.10, checkpoint, 342, "7.5 years or 120,000 BTC"),
            (0.10, REFUND_BLOCKS, 0, "about 120 days or 5,300 BTC"),
            (0.10, REFUND_BLOCKS, 60, "170 days or 7,500 BTC"),
            # Deep checkpoints, and one without any delay.
            (0.45, 145, 360, "about 14 days or 1,200 BTC"),
            (0.45, 577, 360, "about 6.9 years or 140,000 BTC"),
            (0.45, 577, 0, "about 5.7 years or 120,000 BTC"),
            (0.45, 144, 8640, "about 64 days or 3,400 BTC"),
        )
        for share, needed, momentums, quote in quotes:
            self.assertEqual(race.cell(share, needed, momentums).replace(", ", " or ", 1), quote.removeprefix("about "))
            self.assertIn(quote, design)
        # An hour or two instead of six lowers the price of a deep checkpoint by about a third at most.
        six, two, one = (race.lost_btc(race.best(0.45, 577, race.expected_blocks(momentums), soonest=False))
                         for momentums in (2160, 720, 360))
        self.assertTrue(0.2 < 1 - two / six < 1 - one / six < 0.36)

    def test_a_pause_of_a_week_leaves_a_deployment_in_reach(self):
        for depth, momentums in race.SETTINGS:
            with self.subTest(depth=depth, momentums=momentums):
                self.assertLessEqual(momentums, race.LONGEST_DELAY)
                self.assertGreater(race.standstill(depth, momentums), race.PAUSE_DAYS)
                # One move must cover more blocks than Bitcoin mines within the delay, with a quarter to spare.
                self.assertGreaterEqual(race.MAX_ADVANCE, race.expected_blocks(momentums) / 0.75)
        self.assertEqual([race.days(race.recovery(momentums)) for momentums in (360, 720, 2160)],
                         ["1 day", "2.3 days", "21 days"])
        # No call over as many headers may need more than an input's gas.
        self.assertLess(race.call_gas(race.FINALIZE_GAS, race.MAX_HEADERS), 90_000_000)

    def test_the_relaying_gas_matches_the_design(self):
        # Moving the checkpoint 48 blocks every eight hours at the fixture's
        # depth and delay takes about 23 million gas a day. A call over 370
        # headers is measured too and lies within a percent of that line.
        self.assertEqual(race.gas(race.stepped_gas(7, 30)), "23 million")
        self.assertEqual(race.call_gas(race.ADVANCE_GAS, 54), 3_672_952)
        self.assertLess(abs(race.call_gas(race.ADVANCE_GAS, 370) / 19_655_214 - 1), 0.01)


if __name__ == "__main__":
    unittest.main()
