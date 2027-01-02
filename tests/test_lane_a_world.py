"""Random swaps in a small world, with both operators' own programs or with one of them and a hostile party.

Each seed is another swap, and a failure tells the story of its seed. LANE_A_SWAPS sets how many there are of each kind,
40 in CI and 5 elsewhere, and LANE_A_FIRST_SWAP the first seed.
"""

import os
from pathlib import Path
import tempfile
import unittest

from lane_a.swap import FEE_CHILD_VSIZE, LARGEST_CHILD_VSIZE, PAYOUT_VSIZE, REFUND_VSIZE
from regtest import RegtestError
from regtest_taproot import REFUND_DELAY
from tests.lane_a_fakes import PAYOUT_TXID, TERMS
from tests.lane_a_world import BitcoinNode, Spend, World, payout

SWAPS = int(os.environ.get("LANE_A_SWAPS", 40 if os.environ.get("CI") else 5))
FIRST_SWAP = int(os.environ.get("LANE_A_FIRST_SWAP", 0))
# What a place in a block may cost when the depositor signs, in sats per vB, and what the whole vault pays for if the
# payout has the largest child.
SIGNING_PRICE = TERMS.signing_limit / (PAYOUT_VSIZE + LARGEST_CHILD_VSIZE)
HIGHEST_PRICE = TERMS.last_fee / (PAYOUT_VSIZE + LARGEST_CHILD_VSIZE)
# What the counterparty's own payout offers at least for the last block before the refund.
LAST_OFFER = TERMS.payout_floor(1) / (PAYOUT_VSIZE + FEE_CHILD_VSIZE)


class WorldTestCase(unittest.TestCase):
    def each_swap(self, play):
        for seed in range(FIRST_SWAP, FIRST_SWAP + SWAPS):
            with self.subTest(seed=seed), tempfile.TemporaryDirectory() as directory:
                world = World(seed, Path(directory))
                try:
                    play(world)
                except AssertionError as error:
                    self.fail(f"{error}\n{world.story()}")

    def assert_nobody_overpaid(self, world):
        """What the party that has the BTC pays for a place is in proportion to what that costs. Blocks that come within
        seconds of each other can still double it a few times. The payout also offers a share of the vault that grows
        towards the last block before the refund."""
        paid, cost = world.fee()
        allowed = 8 * max(cost, world.terms.first_refund_fee)
        if world.find(PAYOUT_TXID) is not None:
            # It offered that when it waited with the fewest blocks left. A longer chain can have dropped some since, or
            # the vault, and an offer cannot be taken back. Once the refund can come, it goes on doubling.
            left = world.fewest_left
            allowed = max(allowed, world.terms.payout_floor(left) if left > 1 else world.terms.last_fee)
        self.assertLessEqual(paid, allowed)


def disturb(world, party, faults):
    """One fault, which lasts forty minutes at most."""
    random = world.random
    fault, seconds = random.choice(faults), min(2_400, random.expovariate(1 / 300))
    world.notes.append((world.now, fault, party.name, round(seconds)))
    if fault in ("program", "machine"):
        party.crash(seconds, with_nodes=fault == "machine")
    elif fault == "bitcoin":
        party.lose_bitcoin(seconds)
    elif fault == "network":
        random.choice((party.node, party.account)).cut_off(seconds)
    elif fault == "zenon":
        party.lose_zenon(seconds)
    elif fault == "disk":
        party.fill_the_disk(seconds)
    elif fault == "price":
        world.set_price(min(20, max(0.2, world.price * random.uniform(0.3, 6))), full=random.random() < 0.4)
    elif fault == "mempool":
        random.choice(list(world.nodes.values())).crash()
    elif fault == "block":
        world.reorganize()
    else:
        world.contract.reorganize()


def take_the_end_back(world):
    """In a third of the swaps a longer chain drops the block with which a program has ended, just when places have
    become dearer. What the other party has sent can then come first."""
    random = world.random

    def drop():
        world.set_price(world.price * random.uniform(1, 30))
        world.reorganize()
        world.at(random.uniform(1_800, 14_400), lambda: world.set_price(random.uniform(1, 10)))
    if random.random() < 0.3:
        world.when(lambda: any(party.over and party.status in ("paid", "refunded") for party in world.parties.values()),
                   drop)


def die_at_any_step(world, party):
    """In half of the swaps the honest party's program dies in the middle of what it does, mostly once both have
    signed. Before that it would only end in the refund."""
    world.mortals = [party]
    for _ in range(world.random.choice([0, 0, 1, 2])):
        world.last_moments.add(world.random.randrange(1, world.random.choice([600, 2_000, 6_000])))


OWN_FAULTS = ["program", "machine", "bitcoin", "network", "zenon", "disk"]


class HonestTests(WorldTestCase):
    def test_both_parties_exchange_their_sides_or_keep_them(self):
        """Programs, nodes and connections fail, prices jump, and both chains drop their last blocks."""
        self.each_swap(self.play)

    def play(self, world):
        random, parties = world.random, list(world.parties.values())
        world.price, world.lost_answers = random.choice([0.2, 1, 3, 8]), 0.05
        world.poll_seconds = random.choice([5, 30, 60])
        world.confuse_clocks()
        # In most of the swaps programs also die in the middle of what they do.
        world.mortals = parties
        for _ in range(random.randrange(4)):
            world.last_moments.add(random.randrange(1, random.choice([200, 600, 2_000])))
        for _ in range(random.randrange(6)):
            world.at(random.uniform(0, 7_200), lambda: disturb(
                world, random.choice(parties), [*OWN_FAULTS, "price", "price", "mempool", "block", "momentum"]))
        if random.random() < 0.2:
            world.when(lambda: parties[1].logged("LOCKED"),
                       lambda: world.at(random.uniform(0, 300), world.contract.reorganize))
        take_the_end_back(world)
        # Without a vault, one of the programs can wait for the other for ever.
        world.run(lambda: all(party.over for party in parties) or
                  world.hours > 25 and world.funded_at() is None)
        depositor, counterparty = parties
        if world.funded_at() is None:
            self.assertEqual(world.contract.holder, "counterparty")
            return
        btc = world.btc()
        if world.btc() is not None:
            self.assert_nobody_overpaid(world)
        if (btc, world.contract.holder) == ("depositor", "depositor"):
            # A longer chain dropped the payout while the depositor's Zenon node was down, and the refund was on its way
            # before the claim. An honest operator then learns that it owes something.
            self.assertIn("refund", depositor.process.outcome)
            self.assertEqual((depositor.status, counterparty.status), ("claimed", "lost"))
            return
        self.assertIn((btc, world.contract.holder, depositor.status, counterparty.status), [
            ("counterparty", "depositor", "claimed", "paid"), ("depositor", "counterparty", "refunded", "reclaimed"),
            # Its program ends before it locks anything if it finds the vault too late.
            ("depositor", "counterparty", "refunded", "nothing_locked"),
            # A longer Zenon chain has dropped the lock for good.
            ("depositor", "counterparty", "refunded", "never_locked"),
            ("depositor", "counterparty", "refunded", None)])


class AwayTests(WorldTestCase):
    """Both parties are honest, but once both have signed a machine can be off for up to a day and a half. In some of
    these swaps no block has room for the payout for hours."""

    def test_a_party_that_comes_back_late_does_not_burn_the_vault(self):
        self.each_swap(self.play)

    def play(self, world):
        random, (depositor, counterparty) = world.random, world.parties.values()
        # A small vault waits for days before it begins where a place costs more than its terms plan for.
        unit, surge = world.terms.feerate / TERMS.feerate, [1]
        world.poll_seconds, world.price = random.choice([5, 60]), random.choice([0.5, 2, 5]) * unit
        hours = {party: random.choice([0, random.uniform(0, 36)]) for party in (depositor, counterparty)}

        def wander():
            calm = world.price / surge[0] * random.uniform(0.67, 1.5)
            world.price = min(15 * unit, max(0.3 * unit, calm)) * surge[0]
            world.at(600, wander)

        def rise():
            # The whole vault would not pay for a place.
            surge[0] = random.uniform(500, 2_000) / world.price
            world.at(3_600 * random.uniform(3, 18), lambda: surge.__setitem__(0, 1))

        def leave():
            for party, away in hours.items():
                if away:
                    party.crash(3_600 * away, with_nodes=random.random() < 0.7)
        world.at(0, wander)
        world.when(lambda: depositor.logged("SIGNED"), leave)
        dear = random.random() < 0.4
        if dear:
            world.when(lambda: counterparty.logged("PAYOUT_SENT"), rise)

        def lose_the_vault():
            # It is only a few blocks old then, if it is there at all.
            funded = world.funded_at()
            if funded is not None and world.height - funded < 3:
                world.reorganize(world.height - funded + 1)
        if random.random() < 0.3:
            world.when(lambda: counterparty.logged("PAYOUT_SENT"),
                       lambda: world.at(random.uniform(0, 900), lose_the_vault))
        world.run(lambda: depositor.over and counterparty.over, hours=80)
        end = world.btc(), world.contract.holder, depositor.status, counterparty.status
        ends = [("counterparty", "depositor", "claimed", "paid"),
                ("depositor", "counterparty", "refunded", "reclaimed")]
        if not counterparty.logged("LOCKED"):
            # Blocks came so quickly that its program found the vault too late, and ended.
            ends.append(("depositor", "counterparty", "refunded", None))
        payout_block = world.find(PAYOUT_TXID)
        if 3_600 * hours[depositor] > TERMS.lock_seconds - 7_200 or dear and hours[depositor] and (
                payout_block is not None and world.blocks[payout_block]["arrived"] > world.contract.expiry - 60):
            # The payout has come through, and the lock has expired since. Or it came through only then, after the
            # depositor's node had lost it, since no peer tells a node of an old payment again. The counterparty's
            # program takes the ZNN back if it has not ended before.
            ends += [("counterparty", "lock", "lost", "paid"), ("counterparty", "counterparty", "lost", "reclaimed")]
        self.assertIn(end, ends)
        if end[:2] == ("counterparty", "counterparty"):
            # An honest operator then learns that it owes something.
            self.assertEqual(counterparty.process.outcome["payout"], world.payout_txid)
        self.assert_nobody_overpaid(world)


class HardLuckTests(WorldTestCase):
    """Both parties are honest, but the price rises just when the payout has been sent, and then both sides fail."""

    def test_every_outcome_is_true_and_the_depositor_keeps_a_side(self):
        self.each_swap(self.play)

    def play(self, world):
        random, (depositor, counterparty) = world.random, world.parties.values()
        world.poll_seconds = random.choice([5, 30])

        def rise():
            world.set_price(world.price * random.uniform(5, 500), full=random.random() < 0.3)
            world.at(random.uniform(1_800, 14_400), lambda: world.set_price(random.uniform(1, 10)))
            depositor.lose_zenon(random.choice([0, random.uniform(0, 14_400)]))
            if random.random() < 0.5:
                counterparty.crash(random.uniform(0, 14_400), with_nodes=random.random() < 0.5)
            for _ in range(random.randrange(4)):
                world.at(random.uniform(0, 10_800), lambda: disturb(
                    world, depositor, [*OWN_FAULTS, "zenon", "zenon", "mempool", "block", "momentum"]))
        world.when(lambda: counterparty.logged("PAYOUT_SENT"), rise)
        take_the_end_back(world)
        world.run(lambda: depositor.over and counterparty.over)
        btc, znn = world.btc(), world.contract.holder
        self.assertIn((depositor.status, znn, btc), [
            # The payout can still be on its way, since the depositor is done when it has the ZNN.
            ("claimed", "depositor", "counterparty"), ("refunded", "counterparty", "depositor"),
            # Without a view of the Zenon chain it sent its refund, and got the ZNN before that was in a block.
            ("claimed", "depositor", "depositor")])
        # If blocks come quickly, its program finds the vault too late and ends before it locks anything.
        back = "reclaimed" if counterparty.logged("LOCKED") else None
        self.assertEqual(counterparty.status, {("depositor", "counterparty"): "paid", ("counterparty", "depositor"):
                                               back, ("depositor", "depositor"): "lost"}[znn, btc])
        # An honest operator then learns that it owes something.
        self.assertTrue((znn, btc) != ("depositor", "depositor") or "refund" in depositor.process.outcome)


class HostileCounterpartyTests(WorldTestCase):
    """It has the payout with both signatures and gives it to whom it likes, with a child as large as it likes."""

    def test_the_depositor_keeps_one_side(self):
        """That holds while the price rises less than almost fourfold, and otherwise if a peer tells the depositor's
        node about the payout and the node does not crash in the seconds before its program looks."""
        self.each_swap(self.play)

    def play(self, world):
        random, (depositor, counterparty) = world.random, world.parties.values()
        world.poll_seconds, world.estimates = random.choice([5, 20]), True
        die_at_any_step(world, depositor)
        # The most that the depositor accepts, once the vault is there, and then more.
        price = SIGNING_PRICE * random.uniform(0.5, 1)
        world.when(lambda: world.funded_at() is not None, lambda: world.set_price(price))
        miners, highest, given = [world.nodes[name] for name in "abc"], 10, []
        if random.random() < 0.7:
            highest = 3.6
            # The depositor's only peer is none of the miners' nodes, and has the refund first.
            peer = world.nodes["peer"] = BitcoinNode(world, "peer")
            for miner in miners:
                miner.peers = [other for other in miner.peers if other is not depositor.node]
            depositor.node.peers, peer.peers = [peer], [depositor.node, miners[0]]
            miners[0].peers.append(peer)

        def give(nodes, fee, size):
            given.append(world.now)
            world.children += 1
            for node in nodes:
                try:
                    node.offer(payout(f"child-{world.children}", fee, size))
                except RegtestError as error:
                    world.notes.append((world.now, node.name, "refuses the payout:", error))

        def take_over():
            counterparty.process.kill()
            world.notes.append((world.now, "from now on the counterparty is hostile"))
            world.set_price(world.price * random.uniform(1, highest), full=random.random() < 0.3)
            left = world.contract.expiry - world.now
            world.at(left + 10, reclaim)
            if random.random() < 0.6:
                # It waits for the refund, and then no miner's node takes that any more.
                fee = random.choice([TERMS.last_fee, random.randrange(TERMS.fee_limit, TERMS.last_fee)])
                world.when(lambda: depositor.node.spend is not None,
                           lambda: give([*miners, counterparty.node], fee, LARGEST_CHILD_VSIZE))
            for _ in range(random.randrange(3)):
                world.at(random.uniform(0, left + 7_200), lambda: give(
                    random.sample(miners, random.randrange(1, 4)), random.randrange(200, TERMS.last_fee),
                    random.choice([FEE_CHILD_VSIZE, LARGEST_CHILD_VSIZE])))
            for _ in range(random.randrange(3)):
                world.at(random.uniform(0, left - 7_200), lambda: disturb(
                    world, depositor, [*OWN_FAULTS, "block", "momentum"]))

        def reclaim():
            world.contract.reclaim()
            world.at(random.expovariate(1 / 6_000), mine)

        def mine():
            # A block of its own can hold the payout without a child, if the chain holds the vault.
            if world.contract.holder == "counterparty" and world.funded_at() is not None and world.spender() is None:
                world.add_block([PAYOUT_TXID])
        # Its own program would send the payout at once.
        world.when(lambda: depositor.logged("SIGNED"), take_over)
        world.run(lambda: depositor.over)
        kept = world.contract.holder == "depositor", world.btc() == "depositor"
        if world.funded_at() is None:
            # A longer chain has dropped the vault, and its price no longer pays for a place. The coins are still the
            # depositor's.
            self.assertFalse(depositor.over)
        elif kept == (False, False):
            # The refund's last offer needs a block in the last hour.
            end, opens = world.contract.expiry, world.funded_at() + REFUND_DELAY - 1
            if world.dropped_vault and (opens > world.height or world.blocks[opens]["arrived"] > end - 3_600):
                # A longer chain had dropped it, and places were so dear that it came back too late for a refund.
                return
            offered = any(end - 3_600 < block["arrived"] < end for block in world.blocks)
            unseen = highest == 10 and given and depositor.node.knows_since >= given[0]
            self.assertTrue(not offered or unseen and world.price > HIGHEST_PRICE)
        else:
            # A refund that was on its way can win after the claim.
            self.assertEqual(depositor.status, "claimed" if kept[0] else "refunded")


class HostileDepositorTests(WorldTestCase):
    """It opens the lock when it sees the payout. As soon as it can, it gives everybody a refund with a large and cheap
    child."""

    def test_the_counterparty_keeps_one_side(self):
        """That holds while a third of the vault pays for a place, whenever the price rises, and whether or not the
        counterparty's node knows of it."""
        self.each_swap(self.play)

    def play(self, world):
        random, (depositor, counterparty) = world.random, world.parties.values()
        world.poll_seconds, world.price = random.choice([5, 20]), random.uniform(0.5, 4)
        die_at_any_step(world, counterparty)
        # Between the payout and the refund it has to raise its fee with each block.
        world.downtimes, before = [5, 20], world.price

        def rise():
            times = random.uniform(1, 4) if random.random() < 0.5 else random.uniform(4, 60)
            world.set_price(min(LAST_OFFER, world.price * times), full=random.random() < 0.4)
        if random.random() < 0.5:
            # The depositor signs so late that only three blocks are left for the payout, and at best just after the price
            # has risen. If it does not, an honest swap costs the depositor no more.
            world.holds_back = lambda op: op == "complete" and world.height < world.funded_at() + 2
            if random.random() < 0.7:
                world.when(lambda: world.funded_at() is not None and world.height >= world.funded_at() + 2, rise)
        for _ in range(random.randrange(2)):
            world.at(random.uniform(0, 7_200), world.reorganize)
        fee = random.choice([1_000, 5_000, 30_000])
        refund = Spend(("refund-hostile", "child-cheap"), (fee, TERMS.vault_sats - fee), (REFUND_VSIZE, 37_900))

        def opens():
            return world.funded_at() is not None and world.height + 1 >= world.funded_at() + REFUND_DELAY

        def take_over():
            depositor.process.kill()
            world.contract.unlock()
            if random.random() < 0.2:
                # To a clock that is ahead each block looks older than the offer that it has left out.
                world.off["counterparty"] += random.uniform(600, 7_200)
            world.notes.append((world.now, "from now on the depositor is hostile"))
            if random.random() < 0.7:
                rise()
                if random.random() < 0.3:
                    disturb(world, counterparty, ["disk"])
            elif world.estimates and world.price == before:
                # The first payout pays enough, so the program is needed only for the outcome.
                disturb(world, counterparty, OWN_FAULTS)
            world.when(opens, give)

        def give():
            for node in world.nodes.values():
                try:
                    node.offer(refund)
                except RegtestError as error:
                    world.notes.append((world.now, node.name, "refuses the refund:", error))
        world.when(lambda: world.find(PAYOUT_TXID) is not None or
                   depositor.node.spend is not None and not depositor.node.spend.is_refund, take_over)
        world.run(lambda: counterparty.over)
        if world.btc() != "counterparty" and world.contract.holder == "depositor":
            # Some blocks came so quickly that the raise of the fee could not reach the miners in between, which takes
            # some forty answers of the node. The refund then has the vault, or keeps the payout out until its own price
            # is enough.
            times = [world.reached[world.funded_at() + number] for number in range(REFUND_DELAY)]
            quick = 45 + 40 * world.latency
            self.assertTrue(any(later - time < quick for time, later in zip(times, times[1:])))
        elif counterparty.status == "nothing_locked" or world.contract.expiry is None:
            # Its program died before that, or blocks came so quickly that the vault was too old, and the swap ended.
            self.assertEqual(world.contract.holder, "counterparty")
        else:
            self.assertIn((counterparty.status, world.btc()), [("paid", "counterparty"), ("reclaimed", "depositor")])


if __name__ == "__main__":
    unittest.main()
