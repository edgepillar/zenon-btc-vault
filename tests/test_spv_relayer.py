from contextlib import redirect_stdout
import io
import json
import sys
import unittest
from unittest import mock

from regtest import RegtestError
from test_spv_evidence import FORK, MAIN, FakeRPC, heights
from vault_evidence import spv_relayer
from vault_evidence.spv_evidence import Chain, advance, evidence
from vault_evidence.spv_relayer import Pending, VaultState, block_work, decide


def node(blocks, checkpoint, tip):
    """A node's active chain from just above `checkpoint` to `tip`."""
    return Chain(checkpoint + 1, blocks[checkpoint:tip])


def work(height):
    """Chain work at a regtest height: every block, genesis included,
    carries two hashes of work."""
    return 2 * (height + 1)


def state(checkpoint, momentum=0, best=None, pending=None, blocks=MAIN):
    hash_ = blocks[checkpoint - 1].hash if checkpoint else MAIN[0].prev_hash
    return VaultState(
        checkpoint=checkpoint, checkpoint_hash=hash_, checkpoint_work=work(checkpoint), momentum=momentum,
        best_hash=None if best is None else best[0], best_work=None if best is None else best[1],
        pending=pending)


def tip(blocks, height):
    return blocks[height - 1].hash, work(height)


class WorkRPC(FakeRPC):
    """Also serves each block's chain work, as `getblockheader` does."""

    def call(self, method, *params):
        if method == "getblockheader":
            return {"chainwork": format(work(self.hashes.index(params[0]) + 1), "064x")}
        return super().call(method, *params)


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
        pending = Pending(113, FORK[112].hash, 100)
        chain = node(FORK, 96, 120)
        action = decide(chain, state(96, momentum=129, best=tip(FORK, 120), pending=pending))
        self.assertEqual((action.action, action.checkpoint, action.wake_at, action.evidence), ("wait", 113, 130, None))
        action = decide(chain, state(96, momentum=130, best=tip(FORK, 120), pending=pending))
        self.assertEqual((action.action, action.method, action.checkpoint),
                         ("finalize", "finalize_checkpoint", 113))
        self.assertEqual(action.evidence, evidence(heights("fork_headers", 97, 120)))
        # Block 107 is on both branches, so a node on either finalizes it.
        below_fork = Pending(107, MAIN[106].hash, 100)
        for blocks, height in ((MAIN, 114), (FORK, 120)):
            action = decide(node(blocks, 96, height), state(96, momentum=130, pending=below_fork))
            self.assertEqual((action.action, action.checkpoint), ("finalize", 107))
        # A node behind the vault's best tip waits instead.
        action = decide(node(FORK, 96, 119), state(96, momentum=130, best=tip(FORK, 120), pending=pending))
        self.assertEqual(action.action, "behind")

    def test_replaces_a_proposal_off_the_nodes_chain(self):
        # The vault knows the main tip at 114 and holds a proposal of main
        # block 110. The node follows the heavier fork, which replaces it
        # without waiting for the delay.
        pending = Pending(110, MAIN[109].hash, 100)
        action = decide(node(FORK, 96, 120), state(96, momentum=101, best=tip(MAIN, 114), pending=pending))
        self.assertEqual((action.action, action.method, action.checkpoint), ("replace", "advance_checkpoint", 113))
        self.assertEqual(action.evidence, advance(node(FORK, 96, 120), 96)[0])
        # The same tip as the vault's best also passes fork choice.
        fork_pending = Pending(110, FORK[109].hash, 100)
        action = decide(node(MAIN, 96, 114), state(96, best=tip(MAIN, 114), pending=fork_pending))
        self.assertEqual((action.action, action.checkpoint), ("replace", 107))
        # A node on the lighter branch cannot replace the fork's proposal.
        action = decide(node(MAIN, 96, 114), state(96, best=tip(FORK, 120), pending=Pending(113, FORK[112].hash, 0)))
        self.assertEqual(action.action, "behind")
        # A heavier chain too short to advance waits for more blocks.
        action = decide(node(MAIN, 104, 110), state(104, pending=Pending(105, bytes(32), 0)))
        self.assertEqual((action.action, action.wake_at), ("wait", None))
        self.assertEqual(decide(node(MAIN, 104, 110), state(104)).action, "idle")

    def test_reports_a_node_without_the_checkpoint(self):
        # The vault's checkpoint is the fork's block 108; the node follows main.
        action = decide(node(MAIN, 108, 114), state(108, blocks=FORK))
        self.assertEqual(action.action, "disconnected")
        self.assertEqual(decide(None, state(114)).action, "idle")
        self.assertEqual(decide(None, state(96, pending=Pending(97, bytes(32), 0))).action, "behind")

    def test_refuses_inconsistent_input(self):
        chain = node(MAIN, 96, 114)
        for refresh in (0, 49):
            with self.assertRaisesRegex(RegtestError, "refresh interval"):
                decide(chain, state(96), refresh=refresh)
        with self.assertRaisesRegex(RegtestError, "within one advance"):
            decide(chain, state(96, pending=Pending(145, bytes(32), 0)))
        with self.assertRaisesRegex(RegtestError, "32-byte"):
            decide(chain, state(96, pending=Pending(100, bytes(31), 0)))
        with self.assertRaisesRegex(RegtestError, "just above the checkpoint"):
            decide(node(MAIN, 95, 114), state(96))


class CommandTests(unittest.TestCase):
    def run_main(self, *flags):
        argv = ["spv_relayer", "--rpc-port", "1", "--cookie", "cookie", *flags]
        output = io.StringIO()
        with mock.patch.object(spv_relayer, "BitcoinRPC", return_value=WorkRPC(FORK[:120])), \
                mock.patch.object(sys, "argv", argv), redirect_stdout(output):
            spv_relayer.main()
        return json.loads(output.getvalue())

    def test_decides_from_the_node_over_rpc(self):
        best = ["--best-hash", FORK[119].hash.hex(), "--best-work", work(120).to_bytes(32, "big").hex()]
        pending = ["--pending-height", "113", "--pending-hash", FORK[112].hash.hex(), "--pending-momentum", "100"]
        checkpoint = ["--checkpoint", "96", "--checkpoint-hash", FORK[95].hash.hex()]
        self.assertEqual(self.run_main(*checkpoint, "--momentum", "130", *best, *pending), {
            "action": "finalize", "method": "finalize_checkpoint",
            "evidence": evidence(heights("fork_headers", 97, 120)).hex(), "checkpoint": 113, "wakeAt": None,
            "reason": "The node's chain holds the pending checkpoint and its delay has passed",
        })
        waiting = self.run_main(*checkpoint, "--momentum", "120", *best, *pending)
        self.assertEqual((waiting["action"], waiting["wakeAt"]), ("wait", "130"))
        # Without a stored hash the node's block stands for the checkpoint.
        refreshed = self.run_main("--checkpoint", "96", "--momentum", "0", "--refresh", "17")
        self.assertEqual((refreshed["action"], refreshed["checkpoint"]), ("advance", 113))
        moved = self.run_main("--checkpoint", "108", "--checkpoint-hash", MAIN[107].hash.hex(), "--momentum", "0")
        self.assertEqual(moved["action"], "disconnected")
        self.assertEqual(self.run_main("--checkpoint", "120", "--momentum", "0")["action"], "idle")

    def test_refuses_partial_flags(self):
        with self.assertRaisesRegex(RegtestError, "--pending-momentum"):
            self.run_main("--checkpoint", "96", "--momentum", "0", "--pending-height", "113")
        with self.assertRaisesRegex(RegtestError, "--best-work"):
            self.run_main("--checkpoint", "96", "--momentum", "0", "--best-hash", FORK[119].hash.hex())
        with self.assertRaisesRegex(RegtestError, "below the vault's checkpoint"):
            self.run_main("--checkpoint", "121", "--momentum", "0")


if __name__ == "__main__":
    unittest.main()
