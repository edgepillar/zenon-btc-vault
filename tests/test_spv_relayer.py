from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
import io
import json
import sys
import unittest
from unittest import mock

from regtest import RegtestError
from test_spv_evidence import FORK, MAIN, FakeRPC, heights
from vault_evidence import spv_relayer
from vault_evidence.spv_evidence import Chain, Parameters, advance, evidence, presentation
from vault_evidence.spv_relayer import Proposal, VaultState, block_work, decide, decide_nodes, read_node, read_nodes


def node(blocks, checkpoint, tip):
    """A node's active chain from just above `checkpoint` to `tip`."""
    return Chain(checkpoint + 1, blocks[checkpoint:tip])


def work(height):
    """Chain work at a regtest height: every block, genesis included,
    carries two hashes of work."""
    return 2 * (height + 1)


def state(checkpoint, momentum=0, best=None, *proposals, blocks=MAIN):
    hash_ = blocks[checkpoint - 1].hash if checkpoint else MAIN[0].prev_hash
    return VaultState(
        checkpoint=checkpoint, checkpoint_hash=hash_, checkpoint_work=work(checkpoint), momentum=momentum,
        best_hash=None if best is None else best[0], best_work=None if best is None else best[1],
        proposals=proposals)


def tip(blocks, height):
    return blocks[height - 1].hash, work(height)


class WorkRPC(FakeRPC):
    """Also serves each block's chain work, as `getblockheader` does."""

    def call(self, method, *params):
        if method == "getblockheader" and len(params) == 1:
            self.methods.append(method)
            return {"chainwork": format(work(self.hashes.index(params[0]) + 1), "064x")}
        return super().call(method, *params)


class FailingRPC:
    def call(self, method, *params):
        raise OSError("Connection refused")


class DecisionTests(unittest.TestCase):
    def test_counts_work_as_bitcoin_core_does(self):
        header = lambda bits: bytes(72) + bits.to_bytes(4, "little") + bytes(4)
        self.assertEqual(block_work(header(0x207fffff)), 2)
        # Bitcoin's genesis target: 0x0100010001 expected hashes.
        self.assertEqual(block_work(header(0x1d00ffff)), 4295032833)
        self.assertEqual(block_work(header(0x1d80ffff)), 0)
        self.assertEqual(block_work(header(0x1d000000)), 0)
        self.assertEqual(sum(block_work(block.header) for block in MAIN[:114]), work(114) - work(0))

    def test_advances_once_the_checkpoint_can_move_refresh_blocks(self):
        # From the genesis checkpoint an advance moves MAX_ADVANCE blocks.
        action = decide(node(MAIN, 0, 114), state(0))
        self.assertEqual((action.action, action.method, action.checkpoint), ("advance", "advance_checkpoint", 48))
        self.assertEqual(action.evidence, advance(node(MAIN, 0, 114), 0)[0])
        # From 96, the tip at 114 lets the checkpoint move to 107.
        chain = node(MAIN, 96, 114)
        self.assertEqual(decide(chain, state(96), refresh=48).action, "idle")
        self.assertEqual(decide(chain, state(96), refresh=12).action, "idle")
        action = decide(chain, state(96, best=tip(MAIN, 114)), refresh=11)
        self.assertEqual((action.action, action.checkpoint), ("advance", 107))
        self.assertEqual(action.reason, "The checkpoint can move 11 blocks")
        self.assertEqual(action.evidence, evidence(heights("main_headers", 97, 114)))
        self.assertEqual(decide(node(MAIN, 106, 114), state(106, best=tip(MAIN, 113)), refresh=1).reason,
                         "The checkpoint can move 1 block")
        self.assertEqual(decide(chain, state(96), refresh=12).reason,
                         "The checkpoint can move 11 blocks, fewer than 12")
        # A vault that has seen the fork's heavier tip refuses the main chain.
        self.assertEqual(decide(chain, state(96, best=tip(FORK, 120)), refresh=11).action, "behind")
        # Equal work counts only for the same tip.
        self.assertEqual(decide(chain, state(96, best=tip(FORK, 114)), refresh=11).action, "behind")

    def test_waits_for_and_finalizes_a_proposal_on_the_nodes_chain(self):
        proposal = Proposal(113, FORK[112].hash, 100)
        chain = node(FORK, 96, 120)
        # Something may still be proposed above block 113, so the relayer
        # reads its node again after each interval, and wakes when the delay
        # ends.
        action = decide(chain, state(96, 129, tip(FORK, 120), proposal), refresh=17)
        self.assertEqual((action.action, action.checkpoint, action.wake_at, action.poll, action.evidence),
                         ("wait", 113, 130, True, None))
        # Nothing can be proposed above the full move, so it only waits for
        # the delay to end.
        full = Proposal(96, MAIN[95].hash, 100)
        action = decide(node(MAIN, 48, 114), state(48, 129, tip(MAIN, 114), full))
        self.assertEqual((action.action, action.checkpoint, action.wake_at, action.poll), ("wait", 96, 130, False))
        action = decide(chain, state(96, 130, tip(FORK, 120), proposal))
        self.assertEqual((action.action, action.method, action.checkpoint),
                         ("finalize", "finalize_checkpoint", 113))
        self.assertEqual(action.evidence, evidence(heights("fork_headers", 97, 120)))
        # Block 107 is on both branches, so a node on either finalizes it.
        below_fork = Proposal(107, MAIN[106].hash, 100)
        for blocks, height in ((MAIN, 114), (FORK, 120)):
            action = decide(node(blocks, 96, height), state(96, 130, None, below_fork))
            self.assertEqual((action.action, action.checkpoint), ("finalize", 107))
        # A node behind the vault's best tip is behind instead, before the
        # delay ends too, so the relayer reads it again after each interval.
        for momentum in (129, 130):
            action = decide(node(FORK, 96, 119), state(96, momentum, tip(FORK, 120), proposal))
            self.assertEqual(action.action, "behind")

    def test_proposes_beside_a_short_proposal(self):
        # A caller cut the main chain at 56 to propose block 49, one block
        # above the checkpoint at 48. The vault keeps it and takes a higher
        # block on the same chain beside it. The node's chain to 114 reaches
        # the full move to block 96.
        short = Proposal(49, MAIN[48].hash, 0)
        chain = node(MAIN, 48, 114)
        action = decide(chain, state(48, 10, tip(MAIN, 56), short))
        self.assertEqual((action.action, action.method, action.checkpoint), ("queue", "advance_checkpoint", 96))
        self.assertEqual(action.evidence, advance(chain, 48)[0])
        self.assertEqual(action.reason, "The node's chain holds the proposed checkpoints and a block 47 blocks above "
                         "the highest")
        # A chain to 100 lets it propose block 93, fewer than 48 blocks above
        # block 49, so with the default refresh it reads its node again.
        shorter = node(MAIN, 48, 100)
        action = decide(shorter, state(48, 10, tip(MAIN, 56), short))
        self.assertEqual((action.action, action.checkpoint, action.wake_at, action.poll), ("wait", 49, 30, True))
        action = decide(shorter, state(48, 10, tip(MAIN, 56), short), refresh=1)
        self.assertEqual((action.action, action.checkpoint), ("queue", 93))
        # Above its own block 93, which lies 44 blocks above block 49, it
        # proposes again only for as many more, or for the full move.
        own = Proposal(93, MAIN[92].hash, 10)
        action = decide(shorter, state(48, 20, tip(MAIN, 100), short, own), refresh=1)
        self.assertEqual((action.action, action.wake_at, action.poll), ("wait", 30, True))
        action = decide(chain, state(48, 20, tip(MAIN, 100), short, own), refresh=1)
        self.assertEqual((action.action, action.checkpoint), ("queue", 96))
        self.assertEqual(action.reason, "The node's chain holds the proposed checkpoints and a block 3 blocks above "
                         "the highest")
        # Short of the full move, the vault takes no block within 8 of the
        # highest: block 92 lies 7 above block 85, so the relayer waits.
        near = Proposal(85, MAIN[84].hash, 10)
        action = decide(node(MAIN, 48, 99), state(48, 20, tip(MAIN, 92), short, near), refresh=1)
        self.assertEqual((action.action, action.poll), ("wait", True))
        # With the full move proposed it only waits for the lowest delay to
        # end. It then finalizes block 49, and block 96 once its own has.
        full = Proposal(96, MAIN[95].hash, 10)
        action = decide(chain, state(48, 20, tip(MAIN, 114), short, full))
        self.assertEqual((action.action, action.wake_at, action.poll), ("wait", 30, False))
        action = decide(chain, state(48, 30, tip(MAIN, 114), short, full))
        self.assertEqual((action.action, action.method, action.checkpoint), ("finalize", "finalize_checkpoint", 49))
        action = decide(chain, state(48, 40, tip(MAIN, 114), short, full))
        self.assertEqual((action.action, action.checkpoint), ("finalize", 96))

    def test_proposes_only_the_full_move_beside_seven(self):
        # Earlier full moves left blocks 50 and 83 one block above the ones
        # below them. Beside six, a block 8 above the highest is proposed.
        heights_ = (49, 50, 58, 66, 74, 82, 83)
        proposals = [Proposal(height, MAIN[height - 1].hash, 10 + index) for index, height in enumerate(heights_)]
        action = decide(node(MAIN, 48, 97), state(48, 20, tip(MAIN, 89), *proposals[:6]), refresh=1)
        self.assertEqual((action.action, action.checkpoint), ("queue", 90))
        # Beside seven, block 91 is not taken, so the relayer reads its node
        # again until the full move to block 96.
        action = decide(node(MAIN, 48, 98), state(48, 20, tip(MAIN, 90), *proposals), refresh=1)
        self.assertEqual((action.action, action.wake_at, action.poll), ("wait", 40, True))
        action = decide(node(MAIN, 48, 103), state(48, 20, tip(MAIN, 90), *proposals), refresh=1)
        self.assertEqual((action.action, action.checkpoint), ("queue", 96))

    def test_replaces_proposals_off_the_nodes_chain(self):
        # Block 100 is on both branches, and main block 110 waits beside it.
        # The node follows the heavier fork, which holds block 100 but not
        # block 110, so its advance drops block 110 and proposes the fork's
        # block 113 without waiting.
        shared = Proposal(100, MAIN[99].hash, 100)
        main = Proposal(110, MAIN[109].hash, 101)
        fork = node(FORK, 96, 120)
        action = decide(fork, state(96, 102, tip(MAIN, 114), shared, main))
        self.assertEqual((action.action, action.method, action.checkpoint), ("replace", "advance_checkpoint", 113))
        self.assertEqual(action.evidence, advance(fork, 96)[0])
        self.assertEqual(action.reason, "The node's chain does not hold every proposed checkpoint and is heavier "
                         "than the vault's best tip")
        # Once block 100's delay has passed, the fork node's finalization drops
        # block 110 and stores block 100 at once.
        for momentum in (130, 131):
            action = decide(fork, state(96, momentum, tip(MAIN, 114), shared, main))
            self.assertEqual((action.action, action.method, action.checkpoint),
                             ("replace", "finalize_checkpoint", 100))
            self.assertEqual(action.evidence, advance(fork, 96)[0])
            # Its evidence presents the heavier chain, so it could also go
            # alone.
            self.assertTrue(action.presents)
        self.assertEqual(action.reason, "The node's chain does not hold every proposed checkpoint and is heavier "
                         "than the vault's best tip; its finalization drops them and stores the highest one it "
                         "holds whose delay has passed")
        # A main node holds both and has nothing to propose.
        action = decide(node(MAIN, 96, 114), state(96, 102, tip(MAIN, 114), shared, main), refresh=1)
        self.assertEqual(action.action, "wait")
        # A fork node lighter than the vault's best tip is behind, whether or
        # not it holds every proposal.
        fork_block = Proposal(110, FORK[109].hash, 101)
        action = decide(node(FORK, 96, 119), state(96, 102, tip(FORK, 120), shared, fork_block), refresh=1)
        self.assertEqual(action.action, "behind")
        lighter = state(96, 102, tip(FORK, 120), shared, main)
        self.assertEqual(decide(node(FORK, 96, 119), lighter).action, "behind")
        # A heavier one whose block lies only 6 above block 100 still
        # presents its chain, which drops block 110 and proposes nothing.
        action = decide(node(FORK, 96, 113), state(96, 102, tip(MAIN, 110), shared, main))
        self.assertEqual((action.action, action.method, action.checkpoint), ("replace", "advance_checkpoint", 100))
        self.assertEqual(action.reason, "The node's chain does not hold every proposed checkpoint and is heavier "
                         "than the vault's best tip; its advance drops them and proposes nothing")
        # The same holds for a lone proposal off the node's chain.
        action = decide(node(FORK, 96, 120), state(96, 101, tip(MAIN, 114), main))
        self.assertEqual((action.action, action.checkpoint), ("replace", 113))
        action = decide(node(MAIN, 104, 110), state(104, 0, None, Proposal(105, bytes(32), 0)))
        self.assertEqual((action.action, action.checkpoint), ("replace", 104))
        self.assertEqual(decide(node(MAIN, 104, 110), state(104)).action, "idle")
        # A node on the lighter branch cannot replace the fork's proposal.
        action = decide(node(MAIN, 96, 114), state(96, 0, tip(FORK, 120), Proposal(113, FORK[112].hash, 0)))
        self.assertEqual(action.action, "behind")

    def test_overtakes_a_best_tip_off_the_nodes_chain(self):
        # A refund recorded with the fork up to block 110 made its tip the
        # vault's best. The node's main chain to 114 is heavier and presents
        # itself at once, though the checkpoint moves fewer blocks than the
        # refresh interval.
        chain = node(MAIN, 96, 114)
        action = decide(chain, state(96, 0, tip(FORK, 110)), refresh=48)
        self.assertEqual((action.action, action.method, action.checkpoint),
                         ("overtake", "advance_checkpoint", 107))
        self.assertEqual(action.evidence, advance(chain, 96)[0])
        self.assertEqual(action.reason, "The node's chain does not hold the vault's best tip and is heavier")
        action = decide(node(FORK, 96, 120), state(96, 0, tip(MAIN, 114)), refresh=48)
        self.assertEqual((action.action, action.checkpoint), ("overtake", 113))
        # A best tip on the node's chain, at its tip or below, needs nothing.
        for height in (97, 110, 114):
            self.assertEqual(decide(chain, state(96, 0, tip(MAIN, height)), refresh=48).action, "idle")
        # A best tip at least as heavy as the node's chain, on the fork or
        # ahead of a lagging node, needs the operator.
        for best, height in ((tip(FORK, 114), 114), (tip(FORK, 120), 114), (tip(MAIN, 114), 112)):
            action = decide(node(MAIN, 96, height), state(96, 0, best), refresh=48)
            self.assertEqual(action.action, "behind")
            self.assertEqual(action.reason, "The node's chain does not hold the vault's best tip and is not heavier")
        # A heavier chain too short to advance still presents itself, with an
        # advance that proposes nothing.
        short = node(MAIN, 104, 110)
        action = decide(short, state(104, 0, tip(FORK, 108)))
        self.assertEqual((action.action, action.method, action.checkpoint), ("overtake", "advance_checkpoint", 104))
        self.assertEqual(action.evidence, presentation(short, 104))
        self.assertEqual(action.reason, "The node's chain does not hold the vault's best tip and is heavier; its "
                         "advance proposes nothing")
        # Beside proposals, an advance presents the chain at once, and
        # proposes a block where the vault takes one. Once the lowest delay
        # ends, the finalization overtakes instead.
        action = decide(chain, state(96, 129, tip(FORK, 110), Proposal(99, MAIN[98].hash, 100)))
        self.assertEqual((action.action, action.method, action.checkpoint), ("overtake", "advance_checkpoint", 107))
        self.assertEqual(action.reason, "The node's chain holds the proposed checkpoints but not the vault's best "
                         "tip, and is heavier")
        proposal = Proposal(107, MAIN[106].hash, 100)
        action = decide(chain, state(96, 129, tip(FORK, 110), proposal))
        self.assertEqual((action.action, action.method, action.checkpoint), ("overtake", "advance_checkpoint", 107))
        self.assertEqual(action.evidence, presentation(chain, 96))
        self.assertEqual(action.reason, "The node's chain holds the proposed checkpoints but not the vault's best "
                         "tip, and is heavier; its advance proposes nothing")
        action = decide(chain, state(96, 130, tip(FORK, 110), proposal))
        self.assertEqual((action.action, action.method, action.checkpoint),
                         ("overtake", "finalize_checkpoint", 107))
        self.assertEqual(action.evidence, advance(chain, 96)[0])
        self.assertTrue(action.presents)
        self.assertEqual(action.reason, "The node's chain holds the proposed checkpoints, the lowest of which has "
                         "waited out its delay, but not the vault's best tip, and is heavier")
        # Over the full move, nothing else can be proposed, and the advance
        # presents the chain all the same.
        full = Proposal(96, MAIN[95].hash, 100)
        action = decide(node(MAIN, 48, 114), state(48, 110, tip(FORK, 110), full))
        self.assertEqual((action.action, action.method, action.checkpoint), ("overtake", "advance_checkpoint", 96))
        # With the best tip on the node's chain, it is a plain finalization,
        # and with a best tip at least as heavy the node is behind.
        for height in (97, 114):
            action = decide(chain, state(96, 130, tip(MAIN, height), proposal))
            self.assertEqual((action.action, action.method), ("finalize", "finalize_checkpoint"))
        action = decide(chain, state(96, 130, tip(FORK, 114), proposal))
        self.assertEqual(action.action, "behind")
        # Before the delay ends, a best tip off the node's chain that is at
        # least as heavy makes the node behind too, so the relayer reads it
        # again after each interval instead of waiting out the delay, beside
        # the full move as well.
        for best in (tip(FORK, 114), tip(FORK, 120)):
            action = decide(chain, state(96, 129, best, proposal))
            self.assertEqual((action.action, action.wake_at), ("behind", None))
            self.assertEqual(action.reason, "The node's chain holds the proposed checkpoints but not the vault's best "
                             "tip, and is not heavier")
        self.assertEqual(decide(node(MAIN, 48, 114), state(48, 110, tip(FORK, 120), full)).action, "behind")

    def test_decides_with_a_deployments_parameters(self):
        # A checkpoint 20 blocks below the tip, a delay of 300 Momentums and
        # a life of 500, where the fixture's vault has 7, 30 and 60.
        chain, deep = node(MAIN, 48, 114), Parameters(depth=20, delay=300, life=500)

        def at(momentum, *proposals, late=0):
            return replace(state(48, momentum, tip(MAIN, 114), *proposals), late=late, vault=deep)

        action = decide(chain, at(100), 8)
        self.assertEqual((action.action, action.checkpoint), ("advance", 94))
        self.assertEqual(decide(chain, state(48, 100, tip(MAIN, 114)), 8).checkpoint, 96)
        proposal = Proposal(94, MAIN[93].hash, 100)
        action = decide(chain, at(399, proposal), 8)
        self.assertEqual((action.action, action.wake_at), ("wait", 400))
        for momentum, expected in ((400, "finalize"), (599, "finalize"), (600, "renew")):
            self.assertEqual(decide(chain, at(momentum, proposal), 8).action, expected)
        action = decide(chain, at(700, proposal, late=600), 8)
        self.assertEqual((action.action, action.wake_at), ("wait", 900))
        self.assertEqual(decide(chain, at(900, proposal, late=600), 8).action, "finalize")

    def test_finalizes_against_a_tie_at_the_edge(self):
        # One call carries 14 headers here, so from the checkpoint at 96 it
        # reaches 110, where the fork's block ties the main chain. The node's
        # whole chain to 114 is heavier but does not fit, so the relayer
        # waits for block 107's delay to end, finalizes it without fork
        # choice, with the headers up to it alone, and then outweighs the
        # fork's block within the vault's move delay.
        chain = node(MAIN, 96, 114)
        proposal = Proposal(107, MAIN[106].hash, 100)

        def at_edge(*args, late=0):
            return replace(state(*args), late=late, vault=Parameters(most=14))

        action = decide(chain, at_edge(96, 129, tip(FORK, 110), proposal))
        self.assertEqual((action.action, action.checkpoint, action.wake_at, action.poll), ("wait", 107, 130, True))
        self.assertEqual(action.reason, "The node's chain holds the proposed checkpoints but not the vault's best "
                         "tip, and is heavier only beyond the edge; no delay has passed")
        action = decide(chain, at_edge(96, 130, tip(FORK, 110), proposal))
        self.assertEqual((action.action, action.method, action.checkpoint),
                         ("overtake", "finalize_checkpoint", 107))
        self.assertEqual(action.evidence, evidence(heights("main_headers", 97, 107)))
        # Evidence that stops at the proposal presents no heavier chain.
        self.assertFalse(action.presents)
        self.assertEqual(action.reason, "The node's chain holds the proposed checkpoints, the lowest of which has "
                         "waited out its delay, but not the vault's best tip, and is heavier only beyond the "
                         "edge; its finalization moves the checkpoint without fork choice")
        # A node whose whole chain is no heavier is behind.
        action = decide(node(MAIN, 96, 110), at_edge(96, 130, tip(FORK, 110), proposal))
        self.assertEqual(action.action, "behind")
        action = decide(chain, at_edge(96, 130, tip(FORK, 114), proposal))
        self.assertEqual(action.action, "behind")
        action = decide(node(MAIN, 107, 114), at_edge(107, 131, tip(FORK, 110)))
        self.assertEqual((action.action, action.method), ("overtake", "advance_checkpoint"))
        # With block 99's delay passed and block 107's not, the headers
        # still reach 107, which the vault stores instead if the call
        # lands after that delay ends.
        beside = (Proposal(99, MAIN[98].hash, 100), Proposal(107, MAIN[106].hash, 101))
        action = decide(chain, at_edge(96, 130, tip(FORK, 110), *beside))
        self.assertEqual((action.action, action.method, action.checkpoint),
                         ("overtake", "finalize_checkpoint", 99))
        self.assertEqual(action.evidence, evidence(heights("main_headers", 97, 107)))
        # The fork's own block 109 waits above the shared block 99. While
        # only block 99's delay has passed, the relayer finalizes it; once
        # block 109's has too, the vault would store that one, which the
        # node does not hold.
        proposals = (Proposal(99, MAIN[98].hash, 100), Proposal(109, FORK[108].hash, 120))
        action = decide(chain, at_edge(96, 130, tip(FORK, 110), *proposals))
        self.assertEqual((action.action, action.method, action.checkpoint),
                         ("overtake", "finalize_checkpoint", 99))
        self.assertEqual(action.evidence, evidence(heights("main_headers", 97, 99)))
        self.assertEqual(action.reason, "The node's chain does not hold every proposed checkpoint and is heavier "
                         "only beyond the edge; its finalization stores the highest one whose delay has "
                         "passed, which it holds, without fork choice")
        self.assertEqual(decide(chain, at_edge(96, 150, tip(FORK, 110), *proposals)).action, "behind")
        action = decide(chain, at_edge(96, 129, tip(FORK, 110), *proposals))
        self.assertEqual((action.action, action.checkpoint, action.wake_at, action.poll), ("wait", 99, 130, True))
        self.assertEqual(action.reason, "The node's chain does not hold every proposed checkpoint and is heavier "
                         "only beyond the edge; no delay has passed")
        # A proposal that has waited too long takes a chain to the edge,
        # with which it needs no second delay, whether or not one runs.
        full = evidence(heights("main_headers", 97, 110))
        late = (Proposal(99, MAIN[98].hash, 100), Proposal(109, FORK[108].hash, 150))
        for waiting, target in (((proposal,), 107), (late, 99)):
            for started in (0, 159):
                action = decide(chain, at_edge(96, 160, tip(FORK, 110), *waiting, late=started))
                self.assertEqual((action.action, action.method, action.checkpoint),
                                 ("overtake", "finalize_checkpoint", target))
                self.assertEqual(action.evidence, full)
                self.assertFalse(action.presents)

    def test_starts_a_second_delay_for_a_late_proposal(self):
        # A finalization 60 Momentums or more after the proposal only starts
        # a second delay, and the next one that ends within it stores the
        # block. The presented chain does not reach the edge.
        proposal = Proposal(113, FORK[112].hash, 100)
        chain = node(FORK, 96, 120)

        def at(momentum, late=0, *more, best=tip(FORK, 120)):
            vault = replace(state(96, momentum, best, proposal, *more), late=late)
            action = decide(chain, vault, refresh=17)
            return action.action, action.method, action.checkpoint, action.wake_at
        finalize = "finalize_checkpoint"
        self.assertEqual(at(159), ("finalize", finalize, 113, None))
        self.assertEqual(at(160), ("renew", finalize, 113, None))
        self.assertEqual(decide(chain, state(96, 160, tip(FORK, 120), proposal)).evidence, presentation(chain, 96))
        # An older second delay does not count, and neither does one whose
        # own time to finalize has passed.
        self.assertEqual(at(160, 90), ("renew", finalize, 113, None))
        self.assertEqual(at(161, 161), ("wait", None, 113, 191))
        self.assertEqual(at(190, 161), ("wait", None, 113, 191))
        self.assertEqual(at(191, 161), ("finalize", finalize, 113, None))
        self.assertEqual(at(220, 161), ("finalize", finalize, 113, None))
        self.assertEqual(at(221, 161), ("renew", finalize, 113, None))
        # A younger proposal beside it needs none, and a second delay that
        # ends sooner stores the late one.
        lower = Proposal(105, FORK[104].hash, 20)
        vault = state(96, 99, tip(FORK, 120), lower, Proposal(113, FORK[112].hash, 70))
        action = decide(chain, vault)
        self.assertEqual((action.action, action.wake_at), ("wait", 100))
        self.assertEqual(decide(chain, replace(vault, momentum=100)).action, "finalize")
        self.assertEqual(decide(chain, replace(vault, late=69)).checkpoint, 105)
        self.assertEqual(decide(chain, replace(vault, late=69)).action, "finalize")
        # A second delay does not end a younger proposal's first one.
        self.assertEqual(at(129, 90), ("wait", None, 113, 130))
        # A heavier chain than a foreign best tip is presented at once.
        self.assertEqual(at(160, best=tip(MAIN, 114)), ("overtake", finalize, 113, None))
        self.assertEqual(at(170, 161, best=tip(MAIN, 114)), ("overtake", "advance_checkpoint", 113, None))

    def test_replaces_proposals_above_a_late_one_with_an_advance(self):
        # The vault refuses a finalization while the second delay runs, so
        # the chain that drops the foreign proposal comes with an advance.
        chain = node(MAIN, 48, 114)
        own, foreign = Proposal(60, MAIN[59].hash, 0), Proposal(90, FORK[111].hash, 65)
        for late, method in ((0, "advance_checkpoint"), (65, "advance_checkpoint"), (36, "finalize_checkpoint")):
            vault = replace(state(48, 70, (FORK[99].hash, work(100)), own, foreign), late=late)
            action = decide(chain, vault)
            self.assertEqual((action.action, action.method), ("replace", method), late)

    def test_reports_a_node_without_the_checkpoint(self):
        # The vault's checkpoint is the fork's block 108; the node follows main.
        action = decide(node(MAIN, 108, 114), state(108, blocks=FORK))
        self.assertEqual(action.action, "disconnected")
        self.assertEqual(decide(None, state(114)).action, "idle")
        self.assertEqual(decide(None, state(114, best=tip(MAIN, 114))).action, "idle")
        self.assertEqual(decide(None, state(96, 0, None, Proposal(97, bytes(32), 0))).action, "behind")
        action = decide(None, state(110, best=tip(MAIN, 114)))
        self.assertEqual(action.action, "behind")
        self.assertEqual(action.reason, "The node has no block above the checkpoint, but the vault's best tip is above it")

    def test_refuses_inconsistent_input(self):
        chain = node(MAIN, 96, 114)
        for refresh in (0, 49):
            with self.assertRaisesRegex(RegtestError, "refresh interval"):
                decide(chain, state(96), refresh=refresh)
        for heights_ in ((96,), (145,), (100, 100), (100, 99), (100, 145)):
            with self.assertRaisesRegex(RegtestError, "within one advance"):
                decide(chain, state(96, 0, None, *(Proposal(height, bytes(32), 0) for height in heights_)))
        with self.assertRaisesRegex(RegtestError, "32-byte"):
            decide(chain, state(96, 0, None, Proposal(100, bytes(31), 0)))
        with self.assertRaisesRegex(RegtestError, "cannot come before"):
            decide(chain, state(96, 0, None, Proposal(100, bytes(32), 5), Proposal(110, bytes(32), 4)))
        with self.assertRaisesRegex(RegtestError, "just above the checkpoint"):
            decide(node(MAIN, 95, 114), state(96))


class NodeTests(unittest.TestCase):
    def views(self, *chains, checkpoint=96, stored=None):
        stored = MAIN[checkpoint - 1].hash if stored is None else stored
        return read_nodes([WorkRPC(blocks) if blocks is not None else FailingRPC() for blocks in chains],
                          checkpoint, stored)

    def test_reads_what_each_node_shows(self):
        rpc = WorkRPC(MAIN[:114])
        view = read_node(rpc, 96, MAIN[95].hash)
        self.assertEqual((view.status, view.tip, view.checkpoint_hash, view.checkpoint_work),
                         ("connected", 114, MAIN[95].hash, work(96)))
        self.assertEqual((view.work, view.tip_hash()), (work(114), MAIN[113].hash))
        # The relayer reads each block's header, not the whole block.
        self.assertEqual(view.chain.headers(97, 114), b"".join(block.header for block in MAIN[96:114]))
        self.assertNotIn("getblock", rpc.methods)
        at = read_node(WorkRPC(MAIN[:96]), 96, MAIN[95].hash)
        self.assertEqual((at.status, at.chain, at.work, at.tip_hash()), ("connected", None, work(96), MAIN[95].hash))
        self.assertEqual(read_node(WorkRPC(MAIN[:90]), 96, MAIN[95].hash).status, "below")
        self.assertEqual(read_node(WorkRPC(FORK[:120]), 110, MAIN[109].hash).status, "disconnected")
        self.assertEqual(read_node(FailingRPC(), 96).status, "failed")

    def test_decides_from_the_heaviest_node(self):
        vault = state(96, 101, tip(MAIN, 114), Proposal(110, MAIN[109].hash, 100))
        for order, chosen, other in (((MAIN[:114], FORK[:120]), 2, 1), ((FORK[:120], MAIN[:114]), 1, 2)):
            report = decide_nodes(self.views(*order), vault)
            self.assertEqual((report.action.action, report.action.checkpoint), ("replace", 113))
            self.assertEqual(report.action.evidence, advance(node(FORK, 96, 120), 96)[0])
            self.assertEqual([entry["chosen"] for entry in report.nodes], [n == chosen for n in (1, 2)])
            self.assertEqual([(alert.key, alert.message) for alert in report.alerts], [
                (f"node-{other}-branch", f"Node {other} follows a branch no heavier than node {chosen}'s")])
        # Equal work on two branches: the first node decides.
        report = decide_nodes(self.views(MAIN[:114], FORK[:114]), state(96))
        self.assertEqual([alert.key for alert in report.alerts], ["node-2-branch"])
        self.assertTrue(report.nodes[0]["chosen"])
        # Two nodes on the same tip raise nothing.
        self.assertEqual(decide_nodes(self.views(MAIN[:114], MAIN[:114]), state(96)).alerts, ())

    def test_alerts_on_a_lagging_node(self):
        report = decide_nodes(self.views(MAIN[:110], MAIN[:114], MAIN[:112]), state(96, best=tip(MAIN, 114)),
                              refresh=11)
        self.assertEqual((report.action.action, report.action.checkpoint), ("advance", 107))
        self.assertEqual(report.nodes, (
            {"node": 1, "status": "connected", "tip": 110, "chosen": False},
            {"node": 2, "status": "connected", "tip": 114, "chosen": True},
            {"node": 3, "status": "connected", "tip": 112, "chosen": False},
        ))
        self.assertEqual([(alert.key, alert.message) for alert in report.alerts],
                         [("node-1-lagging", "Node 1 is 4 blocks behind node 2")])
        self.assertEqual(decide_nodes(self.views(MAIN[:110], MAIN[:114]), state(96), lag_alert=5).alerts, ())
        # A node at the checkpoint itself is on the chosen branch.
        report = decide_nodes(self.views(MAIN[:96], MAIN[:114]), state(96))
        self.assertEqual([alert.message for alert in report.alerts], ["Node 1 is 18 blocks behind node 2"])

    def test_alerts_on_nodes_that_cannot_help(self):
        report = decide_nodes(self.views(None, MAIN[:90], FORK[:120], MAIN[:114], checkpoint=110), state(110))
        self.assertEqual(report.action.action, "idle")
        self.assertEqual([entry["status"] for entry in report.nodes], ["failed", "below", "disconnected", "connected"])
        self.assertEqual([(alert.key, alert.message) for alert in report.alerts], [
            ("node-1-failed", "Node 1's RPC failed"),
            ("node-2-below", "Node 2's tip is below the vault's checkpoint"),
            ("node-3-disconnected", "Node 3's chain does not hold the vault's checkpoint"),
        ])
        # Without a connected node the action names the problem.
        report = decide_nodes(self.views(None, FORK[:120], MAIN[:100], checkpoint=110), state(110))
        self.assertEqual((report.action.action, report.action.reason),
                         ("disconnected", "No node's chain holds the vault's checkpoint"))
        report = decide_nodes(self.views(None, MAIN[:100], checkpoint=110), state(110))
        self.assertEqual((report.action.action, report.action.reason),
                         ("behind", "No node reaches the vault's checkpoint"))
        with self.assertRaisesRegex(RegtestError, "No node answered"):
            decide_nodes(self.views(None, None), state(110))
        with self.assertRaisesRegex(RegtestError, "lag alert"):
            decide_nodes(self.views(MAIN[:114]), state(96), lag_alert=0)

    def test_one_node_raises_no_alerts(self):
        for chains in ((MAIN[:90],), (FORK[:120],)):
            report = decide_nodes(self.views(*chains, checkpoint=110), state(110))
            self.assertEqual(report.alerts, ())
        self.assertEqual(decide_nodes(self.views(MAIN[:90], checkpoint=110), state(110)).action.action, "behind")

    def test_first_connected_node_fixes_a_missing_checkpoint_hash(self):
        views = read_nodes([FailingRPC(), WorkRPC(MAIN[:114]), WorkRPC(FORK[:120])], 110)
        self.assertEqual([view.status for view in views], ["failed", "connected", "disconnected"])
        self.assertEqual(views[1].checkpoint_hash, MAIN[109].hash)


class CommandTests(unittest.TestCase):
    def run_main(self, *flags, nodes=(FORK[:120],)):
        argv = ["spv_relayer"]
        for port in range(1, len(nodes) + 1):
            argv += ["--rpc-port", str(port), "--cookie", "cookie"]
        argv += flags
        rpcs = {port: WorkRPC(blocks) for port, blocks in enumerate(nodes, 1)}
        output = io.StringIO()
        with mock.patch.object(spv_relayer, "BitcoinRPC", side_effect=lambda port, cookie: rpcs[port]), \
                mock.patch.object(sys, "argv", argv), redirect_stdout(output):
            spv_relayer.main()
        return json.loads(output.getvalue())

    def test_decides_from_the_node_over_rpc(self):
        best = ["--best-hash", FORK[119].hash.hex(), "--best-work", work(120).to_bytes(32, "big").hex()]
        proposal = ["--proposal", "113", FORK[112].hash.hex(), "100"]
        checkpoint = ["--checkpoint", "96", "--checkpoint-hash", FORK[95].hash.hex()]
        self.assertEqual(self.run_main(*checkpoint, "--momentum", "130", *best, *proposal), {
            "action": "finalize", "method": "finalize_checkpoint",
            "evidence": evidence(heights("fork_headers", 97, 120)).hex(), "checkpoint": 113, "wakeAt": None,
            "poll": False, "presents": False,
            "reason": "The node's chain holds the proposed checkpoints and the lowest one's delay has passed",
            "nodes": [{"node": 1, "status": "connected", "tip": 120, "chosen": True}], "alerts": [],
        })
        waiting = self.run_main(*checkpoint, "--momentum", "120", *best, *proposal, "--refresh", "17")
        self.assertEqual((waiting["action"], waiting["wakeAt"], waiting["poll"]), ("wait", "130", True))
        # The highest proposal whose own delay has passed is stored.
        early = ["--proposal", "105", FORK[104].hash.hex(), "90"]
        both = self.run_main(*checkpoint, "--momentum", "130", *best, *early, *proposal)
        self.assertEqual((both["action"], both["checkpoint"]), ("finalize", 113))
        both = self.run_main(*checkpoint, "--momentum", "125", *best, *early, *proposal)
        self.assertEqual((both["action"], both["checkpoint"]), ("finalize", 105))
        # Without a stored hash the node's block stands for the checkpoint.
        refreshed = self.run_main("--checkpoint", "96", "--momentum", "0", "--refresh", "17")
        self.assertEqual((refreshed["action"], refreshed["checkpoint"], refreshed["presents"]), ("advance", 113, True))
        moved = self.run_main("--checkpoint", "108", "--checkpoint-hash", MAIN[107].hash.hex(), "--momentum", "0")
        self.assertEqual(moved["action"], "disconnected")
        self.assertEqual(self.run_main("--checkpoint", "120", "--momentum", "0")["action"], "idle")
        self.assertEqual(self.run_main("--checkpoint", "121", "--momentum", "0")["action"], "behind")

    def test_decides_from_several_nodes(self):
        report = self.run_main("--checkpoint", "96", "--momentum", "0", "--refresh", "11", "--lag-alert", "4",
                               nodes=(MAIN[:110], MAIN[:114], FORK[:120]))
        self.assertEqual((report["action"], report["checkpoint"]), ("advance", 113))
        self.assertEqual([entry["chosen"] for entry in report["nodes"]], [False, False, True])
        self.assertEqual(report["alerts"], [
            {"key": "node-1-branch", "message": "Node 1 follows a branch no heavier than node 3's"},
            {"key": "node-2-branch", "message": "Node 2 follows a branch no heavier than node 3's"},
        ])

    def test_refuses_partial_flags(self):
        with self.assertRaisesRegex(RegtestError, "height, a hash and a Momentum"):
            self.run_main("--checkpoint", "96", "--momentum", "0", "--proposal", "113", FORK[112].hash.hex(), "x")
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            self.run_main("--checkpoint", "96", "--momentum", "0", "--proposal", "113")
        with self.assertRaisesRegex(RegtestError, "--best-work"):
            self.run_main("--checkpoint", "96", "--momentum", "0", "--best-hash", FORK[119].hash.hex())
        with self.assertRaisesRegex(RegtestError, "one --rpc-port and one --cookie"):
            self.run_main("--checkpoint", "96", "--momentum", "0", "--cookie", "cookie")


if __name__ == "__main__":
    unittest.main()
