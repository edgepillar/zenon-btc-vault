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
from vault_evidence.spv_relayer import Pending, VaultState, block_work, decide, decide_nodes, read_node, read_nodes


def node(blocks, checkpoint, tip):
    """A node's active chain from just above `checkpoint` to `tip`."""
    return Chain(checkpoint + 1, blocks[checkpoint:tip])


def work(height):
    """Chain work at a regtest height: every block, genesis included,
    carries two hashes of work."""
    return 2 * (height + 1)


def state(checkpoint, momentum=0, best=None, pending=None, blocks=MAIN, queued=None):
    hash_ = blocks[checkpoint - 1].hash if checkpoint else MAIN[0].prev_hash
    return VaultState(
        checkpoint=checkpoint, checkpoint_hash=hash_, checkpoint_work=work(checkpoint), momentum=momentum,
        best_hash=None if best is None else best[0], best_work=None if best is None else best[1],
        pending=pending, queued=queued)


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
        pending = Pending(113, FORK[112].hash, 100)
        chain = node(FORK, 96, 120)
        # Something may still queue above block 113, so the relayer reads
        # its node again rather than sleeping until the delay ends.
        action = decide(chain, state(96, momentum=129, best=tip(FORK, 120), pending=pending), refresh=17)
        self.assertEqual((action.action, action.checkpoint, action.wake_at, action.evidence), ("wait", 113, None, None))
        # Nothing can queue above the full move, so it sleeps until the
        # delay ends.
        full = Pending(96, MAIN[95].hash, 100)
        action = decide(node(MAIN, 48, 114), state(48, momentum=129, best=tip(MAIN, 114), pending=full))
        self.assertEqual((action.action, action.checkpoint, action.wake_at), ("wait", 96, 130))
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

    def test_queues_behind_a_short_proposal(self):
        # A caller cut the main chain at 56 to propose block 49, one block
        # above the checkpoint at 48. The vault leaves it pending and queues
        # a higher block on the same chain behind it. The node's chain to 114
        # reaches the full move to block 96.
        pending = Pending(49, MAIN[48].hash, 0)
        chain = node(MAIN, 48, 114)
        action = decide(chain, state(48, momentum=10, best=tip(MAIN, 56), pending=pending))
        self.assertEqual((action.action, action.method, action.checkpoint), ("queue", "advance_checkpoint", 96))
        self.assertEqual(action.evidence, advance(chain, 48)[0])
        self.assertEqual(action.reason, "The node's chain holds the pending checkpoint and a block 47 blocks above "
                         "the pending one")
        # A chain to 100 lets it queue block 93, fewer than 48 blocks above
        # the pending one, so with the default refresh it reads its node
        # again instead.
        shorter = node(MAIN, 48, 100)
        action = decide(shorter, state(48, momentum=10, best=tip(MAIN, 56), pending=pending))
        self.assertEqual((action.action, action.checkpoint, action.wake_at), ("wait", 49, None))
        action = decide(shorter, state(48, momentum=10, best=tip(MAIN, 56), pending=pending), refresh=1)
        self.assertEqual((action.action, action.checkpoint), ("queue", 93))
        # Above its own queued block 93, which moves 44 blocks, it queues
        # again only for as many more, or for the full move.
        queued = Pending(93, MAIN[92].hash, 10)
        action = decide(shorter, state(48, momentum=20, best=tip(MAIN, 100), pending=pending, queued=queued),
                        refresh=1)
        self.assertEqual((action.action, action.wake_at), ("wait", None))
        action = decide(chain, state(48, momentum=20, best=tip(MAIN, 100), pending=pending, queued=queued),
                        refresh=1)
        self.assertEqual((action.action, action.checkpoint), ("queue", 96))
        self.assertEqual(action.reason, "The node's chain holds the pending checkpoint and a block 3 blocks above "
                         "the queued one")
        # With the full move queued it sleeps until the pending one's delay
        # ends, then finalizes it, and the queued one once its own has.
        queued = Pending(96, MAIN[95].hash, 10)
        action = decide(chain, state(48, momentum=20, best=tip(MAIN, 114), pending=pending, queued=queued))
        self.assertEqual((action.action, action.wake_at), ("wait", 30))
        action = decide(chain, state(48, momentum=30, best=tip(MAIN, 114), pending=pending, queued=queued))
        self.assertEqual((action.action, action.method, action.checkpoint), ("finalize", "finalize_checkpoint", 49))
        action = decide(chain, state(48, momentum=40, best=tip(MAIN, 114), pending=pending, queued=queued))
        self.assertEqual((action.action, action.checkpoint), ("finalize", 96))

    def test_replaces_a_queued_proposal_off_the_nodes_chain(self):
        # Block 107 is pending on both branches, and main block 110 is
        # queued behind it. The node follows the heavier fork, which holds
        # block 107 but not block 110, so it queues the fork's block 113 in
        # its place without waiting.
        pending = Pending(107, MAIN[106].hash, 100)
        queued = Pending(110, MAIN[109].hash, 101)
        fork = node(FORK, 96, 120)
        action = decide(fork, state(96, momentum=102, best=tip(MAIN, 114), pending=pending, queued=queued))
        self.assertEqual((action.action, action.method, action.checkpoint), ("replace", "advance_checkpoint", 113))
        self.assertEqual(action.evidence, advance(fork, 96)[0])
        self.assertEqual(action.reason, "The node's chain holds the pending checkpoint but not the queued one and is "
                         "heavier than the vault's best tip")
        # A main node holds both and has nothing to queue.
        action = decide(node(MAIN, 96, 114), state(96, momentum=102, best=tip(MAIN, 114), pending=pending,
                                                    queued=queued), refresh=1)
        self.assertEqual(action.action, "wait")
        # A fork node lighter than the vault's best tip waits when it holds
        # the queued block and is behind when it does not. A heavier one too
        # short to queue above block 107 waits for the finalization, which
        # presents its chain and drops the queued block.
        action = decide(node(FORK, 96, 119), state(96, momentum=102, best=tip(FORK, 120), pending=pending,
                                                    queued=Pending(110, FORK[109].hash, 101)), refresh=1)
        self.assertEqual(action.action, "wait")
        lighter = state(96, momentum=102, best=tip(FORK, 120), pending=pending, queued=queued)
        self.assertEqual(decide(node(FORK, 96, 119), lighter).action, "behind")
        short = state(96, momentum=102, best=tip(MAIN, 110), pending=pending, queued=queued)
        action = decide(node(FORK, 96, 113), short)
        self.assertEqual((action.action, action.wake_at), ("wait", None))
        self.assertEqual(action.reason, "The node's chain does not hold the queued checkpoint but is too short to "
                         "queue its own")
        action = decide(node(FORK, 96, 113), state(96, momentum=130, best=tip(MAIN, 110), pending=pending,
                                                    queued=queued))
        self.assertEqual((action.action, action.method, action.checkpoint),
                         ("overtake", "finalize_checkpoint", 107))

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

    def test_overtakes_a_best_tip_off_the_nodes_chain(self):
        # A refund recorded with the fork up to block 110 made its tip the
        # vault's best. The node's main chain to 114 is heavier and presents
        # itself at once, though the checkpoint moves fewer blocks than the
        # refresh interval.
        chain = node(MAIN, 96, 114)
        action = decide(chain, state(96, best=tip(FORK, 110)), refresh=48)
        self.assertEqual((action.action, action.method, action.checkpoint),
                         ("overtake", "advance_checkpoint", 107))
        self.assertEqual(action.evidence, advance(chain, 96)[0])
        self.assertEqual(action.reason, "The node's chain does not hold the vault's best tip and is heavier")
        action = decide(node(FORK, 96, 120), state(96, best=tip(MAIN, 114)), refresh=48)
        self.assertEqual((action.action, action.checkpoint), ("overtake", 113))
        # A best tip on the node's chain, at its tip or below, needs nothing.
        for height in (97, 110, 114):
            self.assertEqual(decide(chain, state(96, best=tip(MAIN, height)), refresh=48).action, "idle")
        # A best tip at least as heavy as the node's chain, on the fork or
        # ahead of a lagging node, needs the operator.
        for best, height in ((tip(FORK, 114), 114), (tip(FORK, 120), 114), (tip(MAIN, 114), 112)):
            action = decide(node(MAIN, 96, height), state(96, best=best), refresh=48)
            self.assertEqual(action.action, "behind")
            self.assertEqual(action.reason, "The node's chain does not hold the vault's best tip and is not heavier")
        # A heavier chain too short to advance waits for more blocks.
        action = decide(node(MAIN, 104, 110), state(104, best=tip(FORK, 108)))
        self.assertEqual((action.action, action.wake_at), ("wait", None))
        self.assertEqual(action.reason, "The node's chain does not hold the vault's best tip but is too short to advance")
        # Over a pending proposal, an advance presents the chain only by
        # queueing a higher block, which it does at once. Without one, the
        # node's chain waits out the delay and then overtakes with the
        # finalization.
        action = decide(chain, state(96, momentum=129, best=tip(FORK, 110), pending=Pending(100, MAIN[99].hash, 100)))
        self.assertEqual((action.action, action.method, action.checkpoint), ("overtake", "advance_checkpoint", 107))
        self.assertEqual(action.reason, "The node's chain holds the pending checkpoint but not the vault's best tip, "
                         "and is heavier")
        pending = Pending(107, MAIN[106].hash, 100)
        action = decide(chain, state(96, momentum=129, best=tip(FORK, 110), pending=pending))
        self.assertEqual((action.action, action.wake_at), ("wait", None))
        action = decide(chain, state(96, momentum=130, best=tip(FORK, 110), pending=pending))
        self.assertEqual((action.action, action.method, action.checkpoint),
                         ("overtake", "finalize_checkpoint", 107))
        self.assertEqual(action.evidence, advance(chain, 96)[0])
        self.assertEqual(action.reason, "The node's chain holds the pending checkpoint, whose delay has passed, "
                         "but not the vault's best tip, and is heavier")
        # With the best tip on the node's chain, it is a plain finalization,
        # and with a best tip at least as heavy the node is behind.
        for height in (97, 114):
            action = decide(chain, state(96, momentum=130, best=tip(MAIN, height), pending=pending))
            self.assertEqual((action.action, action.method), ("finalize", "finalize_checkpoint"))
        action = decide(chain, state(96, momentum=130, best=tip(FORK, 114), pending=pending))
        self.assertEqual(action.action, "behind")

    def test_reports_a_node_without_the_checkpoint(self):
        # The vault's checkpoint is the fork's block 108; the node follows main.
        action = decide(node(MAIN, 108, 114), state(108, blocks=FORK))
        self.assertEqual(action.action, "disconnected")
        self.assertEqual(decide(None, state(114)).action, "idle")
        self.assertEqual(decide(None, state(114, best=tip(MAIN, 114))).action, "idle")
        self.assertEqual(decide(None, state(96, pending=Pending(97, bytes(32), 0))).action, "behind")
        action = decide(None, state(110, best=tip(MAIN, 114)))
        self.assertEqual(action.action, "behind")
        self.assertEqual(action.reason, "The node has no block above the checkpoint, but the vault's best tip is above it")

    def test_refuses_inconsistent_input(self):
        chain = node(MAIN, 96, 114)
        for refresh in (0, 49):
            with self.assertRaisesRegex(RegtestError, "refresh interval"):
                decide(chain, state(96), refresh=refresh)
        with self.assertRaisesRegex(RegtestError, "within one advance"):
            decide(chain, state(96, pending=Pending(145, bytes(32), 0)))
        with self.assertRaisesRegex(RegtestError, "32-byte"):
            decide(chain, state(96, pending=Pending(100, bytes(31), 0)))
        with self.assertRaisesRegex(RegtestError, "only behind a pending one"):
            decide(chain, state(96, queued=Pending(100, bytes(32), 0)))
        for height in (100, 99, 145):
            with self.assertRaisesRegex(RegtestError, "between the pending one"):
                decide(chain, state(96, pending=Pending(100, bytes(32), 0), queued=Pending(height, bytes(32), 0)))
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
        pending = Pending(110, MAIN[109].hash, 100)
        vault = state(96, momentum=101, best=tip(MAIN, 114), pending=pending)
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
        pending = ["--pending-height", "113", "--pending-hash", FORK[112].hash.hex(), "--pending-momentum", "100"]
        checkpoint = ["--checkpoint", "96", "--checkpoint-hash", FORK[95].hash.hex()]
        self.assertEqual(self.run_main(*checkpoint, "--momentum", "130", *best, *pending), {
            "action": "finalize", "method": "finalize_checkpoint",
            "evidence": evidence(heights("fork_headers", 97, 120)).hex(), "checkpoint": 113, "wakeAt": None,
            "reason": "The node's chain holds the pending checkpoint and its delay has passed",
            "nodes": [{"node": 1, "status": "connected", "tip": 120, "chosen": True}], "alerts": [],
        })
        waiting = self.run_main(*checkpoint, "--momentum", "120", *best, *pending, "--refresh", "17")
        self.assertEqual((waiting["action"], waiting["wakeAt"]), ("wait", None))
        # A queued checkpoint whose delay has passed too is stored at once.
        queued = ["--queued-height", "113", "--queued-hash", FORK[112].hash.hex(), "--queued-momentum", "100"]
        early = ["--pending-height", "110", "--pending-hash", FORK[109].hash.hex(), "--pending-momentum", "90"]
        both = self.run_main(*checkpoint, "--momentum", "130", *best, *early, *queued)
        self.assertEqual((both["action"], both["checkpoint"]), ("finalize", 113))
        # Without a stored hash the node's block stands for the checkpoint.
        refreshed = self.run_main("--checkpoint", "96", "--momentum", "0", "--refresh", "17")
        self.assertEqual((refreshed["action"], refreshed["checkpoint"]), ("advance", 113))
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
        with self.assertRaisesRegex(RegtestError, "--pending-momentum"):
            self.run_main("--checkpoint", "96", "--momentum", "0", "--pending-height", "113")
        with self.assertRaisesRegex(RegtestError, "--queued-momentum"):
            self.run_main("--checkpoint", "96", "--momentum", "0", "--queued-height", "113")
        with self.assertRaisesRegex(RegtestError, "--best-work"):
            self.run_main("--checkpoint", "96", "--momentum", "0", "--best-hash", FORK[119].hash.hex())
        with self.assertRaisesRegex(RegtestError, "one --rpc-port and one --cookie"):
            self.run_main("--checkpoint", "96", "--momentum", "0", "--cookie", "cookie")


if __name__ == "__main__":
    unittest.main()
