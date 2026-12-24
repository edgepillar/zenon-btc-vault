from contextlib import redirect_stdout
from dataclasses import replace
import io
import json
import sys
import unittest
from unittest import mock

from regtest import RegtestError
from test_spv_evidence import FORK, FORK_HEIGHT, MAIN, FakeRPC, argument, heights
from test_spv_relayer import FailingRPC, tip, work
from vault_evidence import spv_refund
from vault_evidence.spv_evidence import Parameters, evidence, final_evidence
from vault_evidence.spv_refund import HELD, Delays, Deposit, Vault, decide, read_view

# The refund that Core's main chain confirms in block 108 and its fork in block 109, and another one of the deposit.
REFUND = MAIN[FORK_HEIGHT - 1].transactions[1].txid
OTHER = bytes(range(32))
ANCHOR, MOVED = MAIN[FORK_HEIGHT - 1].hash, FORK[FORK_HEIGHT].hash
RECORDED = Deposit(
    funded=102, recorded=REFUND, anchor=ANCHOR, anchor_height=FORK_HEIGHT, anchor_work=work(114), revision=30)
CLAIMED = replace(RECORDED, claim=31, claimed=300)


class Node(FakeRPC):
    """Also serves each block's chain work, and the refund's output as long as it is `unspent`."""

    def __init__(self, chain_blocks, index=True, unspent=False):
        super().__init__(chain_blocks, index)
        self.unspent = unspent

    def call(self, method, *params, limit=None):
        if method == "gettxout":
            self.calls.append((method, *params))
            holds = [height for height, block in enumerate(self.hashes, 1) if params[0] in self.txids[block]]
            if not (self.unspent and holds and params[1:] == (0, False)):
                return None
            return {"bestblock": self.hashes[-1], "confirmations": len(self.hashes) - holds[0] + 1}
        answer = super().call(method, *params, limit=limit)
        if method == "getblockheader" and len(params) == 1:
            answer["chainwork"] = format(work(answer["height"]), "064x")
        return answer


def vault(checkpoint=48, momentum=400, best=tip(MAIN, 114), **more):
    return Vault(checkpoint, MAIN[checkpoint - 1].hash, momentum, *best, moved=100, reorganized=0, **more)


def step(blocks, vault, deposit, refunds=(REFUND,), index=True):
    return decide(read_view(Node(blocks, index), vault, deposit, list(refunds)), vault, deposit)


class DecisionTests(unittest.TestCase):
    def waits(self, action, reason, wake_at=None):
        self.assertEqual((action.step, action.wake_at, action.method), ("wait", wake_at, None))
        self.assertIn(reason, action.reason)

    def test_records_the_refund_once_it_is_deep_enough(self):
        self.waits(step(MAIN[:113], vault(best=(None, None)), Deposit(funded=102)), "7 confirmations")
        for index in (True, False):
            action = step(MAIN[:114], vault(best=(None, None)), Deposit(funded=102), (OTHER, REFUND), index)
            self.assertEqual((action.step, action.method, action.number), ("record", "record_bitcoin_refund", None))
            self.assertEqual(action.evidence, evidence(heights("main_headers", 49, 114), argument("refund_witness")))
        self.waits(step(MAIN[:114], vault(), Deposit(funded=102), (OTHER,)), "holds no refund")
        self.waits(step(MAIN[:114], vault(best=tip(FORK, 114)), Deposit(funded=102)), "at least as heavy")

    def test_claims_waits_out_the_delay_and_approves(self):
        action = step(MAIN[:114], vault(), RECORDED)
        self.assertEqual((action.step, action.method), ("claim", "claim_refund"))
        self.assertEqual((action.number, action.block), (30, ANCHOR))
        self.waits(step(MAIN[:114], vault(momentum=359), CLAIMED), "delivery delay", 360)
        action = step(MAIN[:114], vault(momentum=360), CLAIMED)
        self.assertEqual((action.step, action.method, action.number), ("approve", "approve_refund_delivery", 31))
        self.assertEqual(action.evidence, evidence(heights("main_headers", 49, 114), argument("refund_proof")))
        self.assertEqual(step(MAIN[:114], vault(momentum=420), CLAIMED).step, "claim")
        self.assertEqual(step(MAIN[:114], vault(), replace(CLAIMED, delivered=True)).step, "delivered")

    def test_waits_for_what_the_vault_waits_for(self):
        self.waits(step(MAIN[:114], replace(vault(), moved=383), CLAIMED), "just moved", 401)
        self.assertEqual(step(MAIN[:114], replace(vault(), moved=382), CLAIMED).step, "approve")
        self.waits(step(MAIN[:114], replace(vault(), reorganized=341), CLAIMED), "reorganized", 401)
        self.assertEqual(step(MAIN[:114], replace(vault(), reorganized=340), CLAIMED).step, "approve")
        self.waits(step(MAIN[:114], vault(best=tip(FORK, 113)), CLAIMED), "does not hold the vault's best tip")

    def test_follows_a_refund_that_a_heavier_chain_has_moved(self):
        action = step(FORK[:115], vault(), CLAIMED)
        self.assertEqual((action.step, action.method, action.number), ("hold", "hold_bitcoin_refund", 30))
        self.assertEqual(action.evidence, evidence(heights("fork_headers", 49, 115)))
        # An equal chain, or one below what the record's chain carried, drops nothing.
        self.waits(step(FORK[:114], vault(best=tip(MAIN, 113)), CLAIMED), "no heavier")
        self.waits(step(FORK[:115], vault(best=(OTHER, work(116))), CLAIMED), "no heavier")
        held = replace(RECORDED, anchor=HELD, revision=32)
        action = step(FORK[:116], vault(best=tip(FORK, 115)), held)
        self.assertEqual((action.step, action.method, action.number), ("reanchor", "reanchor_bitcoin_refund", 32))
        self.assertEqual(action.evidence, evidence(heights("fork_headers", 49, 116), argument("reconfirmed_proof")))
        action = step(FORK[:116], vault(best=tip(FORK, 115)), replace(held, recorded=OTHER))
        self.assertEqual((action.step, action.method), ("replace", "replace_bitcoin_refund"))
        self.assertEqual(action.evidence, evidence(heights("fork_headers", 49, 116), argument("reconfirmed_witness")))
        self.waits(step(FORK[:114], vault(best=tip(FORK, 113)), held), "7 confirmations")

    def test_proves_what_the_checkpoint_has_passed_by_links(self):
        # Neither another chain nor a recent move or reorganization matters there.
        after = replace(vault(110, best=tip(FORK, 120)), moved=399, reorganized=399)
        links = heights("main_headers", 108, 110)
        action = step(MAIN[:114], after, Deposit(funded=102))
        self.assertEqual((action.step, action.method), ("record", "record_final_bitcoin_refund"))
        self.assertEqual(action.evidence, final_evidence(110, links, argument("refund_witness")))
        action = step(MAIN[:114], after, CLAIMED)
        self.assertEqual((action.step, action.method), ("approve", "approve_final_refund_delivery"))
        self.assertEqual(action.evidence, final_evidence(110, links, argument("refund_proof")))
        on_fork = Vault(113, FORK[112].hash, 400, *tip(FORK, 120), moved=399, reorganized=399)
        action = step(FORK, on_fork, CLAIMED)
        self.assertEqual((action.step, action.method), ("hold", "hold_final_bitcoin_refund"))
        self.assertEqual(action.evidence, final_evidence(113, heights("fork_headers", 108, 113)))

    def test_stays_within_what_a_call_carries(self):
        # Sixty headers above block 48 end at the refund's block, and 66 at the tip. A delivery leaves out the last one.
        short = vault(parameters=Parameters(most=60))
        self.waits(step(MAIN[:114], short, Deposit(funded=102)), "7 confirmations")
        self.waits(step(MAIN[:114], short, RECORDED), "no call can deliver")
        tight = vault(parameters=Parameters(most=66))
        self.assertEqual(step(MAIN[:114], tight, Deposit(funded=102)).step, "record")
        self.waits(step(MAIN[:114], tight, CLAIMED), "7 confirmations")
        self.assertEqual(step(MAIN[:114], vault(parameters=Parameters(most=67)), CLAIMED).step, "approve")
        # Once the checkpoint has passed the refund, no call has to reach the tip.
        passed = replace(tight, checkpoint=108, checkpoint_hash=ANCHOR)
        self.assertEqual(step(MAIN[:114], passed, CLAIMED).step, "approve")

    def test_finds_the_refund_by_its_output_an_index_or_its_blocks(self):
        whole = lambda rpc, verbosity: len(rpc.read(verbosity))
        for index, unspent, scanned in ((False, True, 0), (True, False, 0), (False, False, 7)):
            rpc = Node(MAIN[:114], index, unspent)
            view = read_view(rpc, vault(), Deposit(funded=102), [REFUND])
            self.assertEqual((view.refund, whole(rpc, 0), whole(rpc, 1)), ((REFUND, 108), 1, scanned))
        # A recorded refund whose block is still there needs no search.
        rpc = Node(MAIN[:114], False)
        self.assertEqual(read_view(rpc, vault(), RECORDED, [OTHER]).refund, (REFUND, 108))
        self.assertEqual(whole(rpc, 1), 0)
        # A block that came after the tip was read shows the refund to the next round.
        late = Node(MAIN[:108], unspent=True)
        with mock.patch.object(late, "call", side_effect=lambda method, *params, **more:
                               107 if method == "getblockcount" else Node.call(late, method, *params, **more)):
            self.assertIsNone(read_view(late, vault(), Deposit(funded=102), [REFUND]).refund)

    def test_waits_while_the_node_does_not_follow_the_vault(self):
        self.waits(step(MAIN[:100], vault(110), RECORDED), "below the vault's checkpoint")
        elsewhere = replace(vault(110), checkpoint_hash=FORK[109].hash)
        self.waits(step(MAIN[:114], elsewhere, RECORDED), "does not hold the vault's checkpoint")
        self.waits(step(MAIN[:114], vault(), Deposit(registered=False)), "no deposit")

    def test_reads_the_state_from_json(self):
        shown = lambda value: value.hex()
        state = {
            "vault": {"checkpoint": 48, "checkpointHash": shown(MAIN[47].hash), "momentum": "400", "moved": "100",
                      "bestHash": shown(MAIN[113].hash), "bestWork": f"{work(114):064x}", "reorganized": "0"},
            "deposit": {"registered": True, "funded": 102, "recorded": shown(REFUND), "anchor": shown(ANCHOR),
                        "anchorHeight": 108, "anchorWork": f"{work(114):064x}", "revision": "30", "claim": "31",
                        "claimed": "300", "delivered": False},
            "refunds": [shown(REFUND[::-1])],
        }

        def run(rpc=Node(MAIN[:114]), **changes):
            argv = ["spv_refund", "--rpc-port", "1", "--cookie", "-", json.dumps({**state, **changes})]
            with mock.patch.object(sys, "argv", argv), mock.patch.object(spv_refund, "BitcoinRPC", lambda *_: rpc), \
                    redirect_stdout(io.StringIO()) as output:
                spv_refund.main()
            return json.loads(output.getvalue())

        self.assertEqual(run(), {
            "step": "approve", "reason": "The claim has waited long enough", "method": "approve_refund_delivery",
            "number": "31", "block": None, "wakeAt": None,
            "evidence": evidence(heights("main_headers", 49, 114), argument("refund_proof")).hex(),
        })
        named = {"maxHeaders": 1_700, "depth": 576, "confirmations": 7, "deliveryDelay": 360, "claimLife": 720,
                 "moveDelay": 60}
        self.assertEqual(run(parameters=named)["wakeAt"], "660")
        self.assertEqual(run(deposit={**state["deposit"], "claim": None, "claimed": None})["block"], ANCHOR.hex())
        with self.assertRaisesRegex(RegtestError, "cannot have these parameters"):
            run(parameters={**named, "claimLife": 360})
        with self.assertRaisesRegex(RegtestError, "at least one refund"):
            run(refunds=[])
        with self.assertRaisesRegex(RegtestError, "did not answer"):
            run(rpc=FailingRPC())


if __name__ == "__main__":
    unittest.main()
