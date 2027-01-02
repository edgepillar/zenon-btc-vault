from dataclasses import replace
import json
import time
import unittest
from unittest.mock import Mock, call, patch

from lane_a.depositor import Depositor
from lane_a.swap import LARGEST_CHILD_VSIZE, NO_BLOCK, PAYOUT_VSIZE, Vault, WalletClosed, ZenonRefusal
from regtest import RegtestError
from regtest_taproot import current_funding_tip
from tests.lane_a_fakes import (
    BASE_POINT, COUNTERPARTY_KEY, OUTPOINT, PAYOUT_SCRIPT, PAYOUT_TXID, POINT, PTLC_ID, REFUND_KEY, TERMS,
    VAULT_SCRIPT, ProgramTestCase,
)

HELLO = {"counterparty_key": COUNTERPARTY_KEY, "base_point": BASE_POINT, "payout_script": PAYOUT_SCRIPT}
YOUNG = "The Zenon lock is not buried deeply enough to sign"
FIRST_FEE = 2 * 129 * TERMS.feerate


def refund(fee):
    return f"refund-{TERMS.vault_sats - fee}"


class DepositorTestCase(ProgramTestCase):
    module = "lane_a.depositor"

    def setUp(self):
        super().setUp()
        self.replace(request_peer=self.peer, sign_refund=lambda _, outpoint, address, sats: f"raw-refund-{sats}")
        self.asked = []
        self.answers = {"funded": {"noted": True}, "lock": {"ptlc_id": PTLC_ID}, "complete": {"signed": True},
                        "round": {"pubnonce": "b0" * 66, "partial_adaptor_sig": "b1" * 32}}
        # The counterparty's lock is as deep as it has to be.
        self.zenon.open = True
        self.zenon.advance(30)

    def peer(self, address, line, tls):
        """What the counterparty answers: a result, raw bytes, an error or, from a function, any of them."""
        op = json.loads(line)["op"]
        self.asked.append(op)
        answer = self.answers[op]
        answer = answer() if callable(answer) else answer
        if isinstance(answer, Exception):
            raise answer
        return answer if isinstance(answer, bytes) else (json.dumps({"result": answer}) + "\n").encode()

    def program(self, *, lag=None, buried=True, terms=TERMS, **values):
        """A depositor that has met the counterparty and funded the vault, which is as deep as it has to be."""
        if buried and self.bitcoin.getblockcount() == 101:
            self.bitcoin.mine()
        return self.start(self.record(
            **HELLO, point=POINT, refund_key=REFUND_KEY, vault_address="the-vault", vault_script=VAULT_SCRIPT,
            outpoint=OUTPOINT, funding_tx="raw-funding", funded_at=101, **values), lag=lag, terms=terms)

    def start(self, record, *, lag=None, terms=TERMS, **options):
        config = {"state": str(self.state), "signer": "signer", "peer": ["host", 1], "zenon_lag_seconds": lag,
                  "bitcoin_peers": 1, "poll_seconds": 0, "tls": {"certificate": "", "key": "", "peer": ""}, **options}
        return Depositor(config, terms, self.zenon, record)

    def pay_out(self):
        self.bitcoin.mempool.append(PAYOUT_TXID)

    def mature(self):
        self.bitcoin.mine_empty(106 - self.bitcoin.getblockcount())

    def refund_steps(self):
        return [self.mature, lambda: self.bitcoin.mine(refund(FIRST_FEE))]


class DepositorTests(DepositorTestCase):
    def test_it_claims_the_znn_when_the_payout_reaches_its_mempool(self):
        self.steps = [self.pay_out, lambda: self.zenon.advance(30)]
        self.assertEqual(self.program().run(), {"status": "claimed", "txid": PAYOUT_TXID, "seen": "mempool",
                                                "zenon_unlock": "unlock-1"})
        self.assertEqual((self.asked, self.bitcoin.sent), (["funded", "lock", "round", "complete"], []))

    def test_it_tells_its_operator_of_a_node_without_peers(self):
        self.enter(patch("lane_a.swap.LONELY_SECONDS", 0))
        self.answers["complete"] = lambda: (self.bitcoin.peers.clear(), {"signed": True})[1]
        self.steps = [self.pay_out, lambda: self.zenon.advance(30)]
        self.assertEqual(self.program().run()["status"], "claimed")
        self.assertEqual(self.reasons("NODES_ALONE"), ["Too few peers confirm the Bitcoin node's chain"])

    def test_no_answer_of_the_counterparty_keeps_it_from_its_refund(self):
        broken = (b"", b"not json\n", b"5\n", b"[1]\n", b'{"result": 5}\n', b'{"result": {}}\n', b'{"result": null}\n',
                  b'{"error": "swap_closed"}\n', b'{"error": {"a": 1}}\n')
        zero = {"round": ({"pubnonce": "00" * 66, "partial_adaptor_sig": "b1" * 32},
                          {"pubnonce": "b0" * 66, "partial_adaptor_sig": "00" * 32})}
        for op in ("funded", "lock", "round", "complete"):
            for answer in (*broken, *zero.get(op, ())):
                with self.subTest(op=op, answer=answer):
                    self.again()
                    self.answers[op] = answer
                    self.steps = self.refund_steps()
                    outcome = self.program().run()
                    self.assertEqual((outcome["status"], outcome["txid"]), ("refunded", refund(FIRST_FEE)))
                    # The result of an acknowledgement says nothing, so there any result will do.
                    self.assertTrue(self.reasons("SIGNING_STOPPED") or op in ("funded", "complete"))

    def test_it_signs_only_under_a_lock_that_the_chain_can_no_longer_drop(self):
        self.zenon.lock_height = self.zenon.height
        self.steps = [lambda: self.zenon.advance(29), lambda: self.zenon.advance(1), self.pay_out,
                      lambda: self.zenon.advance(30)]
        rounds_before = []
        self.answers["round"] = lambda: rounds_before.append(self.zenon.height) or {
            "pubnonce": "b0" * 66, "partial_adaptor_sig": "b1" * 32}
        self.assertEqual(self.program().run()["status"], "claimed")
        self.assertEqual((rounds_before, self.reasons("WAITING")), ([self.zenon.lock_height + 30], [YOUNG]))

    def test_a_lock_on_other_terms_gets_no_signature(self):
        for changes in ({"point": "7b" * 32}, {"amount": "12344"}, {"recipient": "z1" + "p" * 38},
                        {"token": "zts1qsr"}):
            with self.subTest(changes=changes):
                self.again()
                self.zenon.changes = changes
                self.steps = self.refund_steps()
                self.assertEqual(self.program().run()["status"], "refunded")
                self.assertNotIn("round", self.asked)

    def test_a_wallet_on_another_chain_gets_no_signature(self):
        self.steps = self.refund_steps()
        self.assertEqual(self.program(terms=replace(TERMS, zenon_chain_id=1778)).run()["status"], "refunded")
        self.assertEqual((self.asked, self.reasons("SIGNING_STOPPED")),
                         (["funded", "lock"], ["The Zenon wallet follows another chain"]))

    def test_it_can_sign_up_to_the_last_block_before_the_refund(self):
        for blocks, status in ((3, "claimed"), (4, "refunded")):
            with self.subTest(blocks=blocks):
                self.again()
                self.zenon.lock_height = self.zenon.height
                self.steps = [lambda: (self.bitcoin.mine_empty(blocks), self.zenon.advance(30)),
                              *([self.pay_out, lambda: self.zenon.advance(30)] if status == "claimed" else
                                [lambda: self.bitcoin.mine(refund(FIRST_FEE))])]
                self.assertEqual(self.program().run()["status"], status)

    def test_a_block_during_the_look_at_the_lock_does_not_end_the_signing(self):
        def unlucky(*_):
            self.enter(patch("lane_a.timing.current_funding_tip", current_funding_tip))
            self.bitcoin.mine()
            raise RegtestError("The confirmed vault block changed")
        self.enter(patch("lane_a.timing.current_funding_tip", unlucky))
        self.steps = [None, self.pay_out, lambda: self.zenon.advance(30)]
        self.assertEqual(self.program().run()["status"], "claimed")
        self.assertEqual(self.reasons("WAITING"), ["The Bitcoin tip moved during the check"])

    def test_with_a_late_clock_it_does_not_sign(self):
        """It would miss the last hour before the lock expires."""
        self.zenon.start += 1_000
        self.steps = self.refund_steps()
        self.assertEqual(self.program(lag=120).run()["status"], "refunded")
        self.assertEqual((self.asked, self.reasons("WAITING")),
                         (["funded", "lock"], ["This machine's clock is behind the Zenon chain"]))

    def test_the_lock_is_checked_again_before_the_signature_leaves(self):
        def stall():
            # The counterparty answers the round only when the lock can no longer outlast the refund.
            self.zenon.advance(1_200)
            return {"pubnonce": "b0" * 66, "partial_adaptor_sig": "b1" * 32}
        self.answers["round"] = stall
        self.steps = self.refund_steps()
        self.assertEqual(self.program().run()["status"], "refunded")
        self.assertEqual((self.asked, self.reasons("SIGNING_STOPPED")), (
            ["funded", "lock", "round"], ["The Zenon lock could expire before the depositor's refund confirms"]))

    def test_a_lock_that_is_gone_or_cannot_be_seen_gets_no_signature(self):
        for problem, reason in (
            (lambda: setattr(self.zenon, "open", False), "The Zenon node does not hold the lock"),
            (lambda: setattr(self.bitcoin, "peers", []), "Too few peers confirm the Bitcoin node's chain"),
        ):
            with self.subTest(reason=reason):
                self.again()
                self.answers["round"] = lambda: problem() or {
                    "pubnonce": "b0" * 66, "partial_adaptor_sig": "b1" * 32}
                self.steps = [None, *self.refund_steps()]
                self.assertEqual(self.program().run()["status"], "refunded")
                self.assertNotIn("complete", self.asked)
                self.assertEqual((self.reasons("WAITING"), self.reasons("SIGNING_STOPPED")),
                                 ([reason], ["The refund can be sent"]))

    def test_it_signs_only_for_a_vault_that_the_chain_does_not_drop_with_its_last_block(self):
        self.steps = [None, lambda: self.assertNotIn("round", self.asked), self.bitcoin.mine, self.pay_out,
                      lambda: self.zenon.advance(30)]
        self.assertEqual(self.program(buried=False).run()["status"], "claimed")
        self.assertEqual(self.reasons("WAITING"), ["The vault's funding is not buried deeply enough to sign"])

    def test_after_days_away_it_takes_the_refund_of_a_swap_that_it_has_not_signed(self):
        """Its node has pruned the block that holds the funding."""
        self.bitcoin.mine_empty(600)
        self.bitcoin.pruned = 400
        self.steps = [lambda: self.bitcoin.mine(refund(FIRST_FEE))]
        self.assertEqual(self.program().run()["txid"], refund(FIRST_FEE))
        self.assertEqual((self.asked, self.reasons("SIGNING_STOPPED")), ([], ["The refund can be sent"]))

    def test_a_zenon_node_that_is_behind_is_not_believed(self):
        self.zenon.start -= 1_000
        self.steps = self.refund_steps()
        self.assertEqual(self.program(lag=120).run()["status"], "refunded")
        self.assertEqual((self.asked, self.reasons("WAITING")),
                         (["funded", "lock"], ["The Zenon node is behind its chain, or this machine's clock is ahead"]))

    def test_the_payout_shows_that_a_signature_arrived_whose_answer_was_lost(self):
        for appear, seen in ((self.pay_out, "mempool"), (lambda: self.bitcoin.mine(PAYOUT_TXID), "block 103")):
            with self.subTest(seen=seen):
                self.again()
                self.answers["complete"] = OSError("reset")
                self.steps = [None, appear, lambda: self.zenon.advance(30)]
                self.assertEqual(self.program().run()["seen"], seen)
                self.assertEqual((self.asked.count("complete"), self.reasons("SIGNING_STOPPED")),
                                 (2, ["The payout is out"]))

    def test_a_wallet_that_fails_for_a_moment_is_asked_again(self):
        unlock, failures = self.zenon.unlock, [ZenonRefusal("The node is busy"), ZenonRefusal("The node is busy")]

        def busy(*request):
            if failures:
                raise failures.pop()
            return unlock(*request)
        self.zenon.unlock = busy
        self.steps = [lambda: self.bitcoin.mine(PAYOUT_TXID), None, None, lambda: self.zenon.advance(30)]
        self.assertEqual((self.program().run()["status"], self.reasons("WAITING")), ("claimed", ["The node is busy"]))

    def test_after_a_crash_it_goes_on_from_the_signature(self):
        self.signer.combine("0a" * 66, "b1" * 32)
        self.bitcoin.mine(PAYOUT_TXID)
        self.zenon.unlock(PTLC_ID, "5e")
        self.steps = [lambda: self.zenon.advance(30)]
        outcome = self.program(round="0a" * 66, ptlc_id=PTLC_ID).run()
        # The wallet had opened the lock before the crash. It answers with the same block and sends no second one.
        self.assertEqual((outcome["zenon_unlock"], self.zenon.closings, self.asked), ("unlock-1", 1, []))

    def test_a_refund_pays_more_with_each_block_that_leaves_it_out(self):
        self.answers["lock"] = OSError("gone")
        # The program was away until long after maturity, which is no reason to start with a higher fee.
        self.bitcoin.mine_empty(20)
        self.steps = [None, lambda: self.assertEqual(len(self.bitcoin.sent), 1), *[self.bitcoin.mine] * 8, None,
                      lambda: self.bitcoin.mine(refund(50_000))]
        self.assertEqual(self.program().run()["txid"], refund(50_000))
        fees = [FIRST_FEE * 2 ** step for step in range(6)] + [50_000]
        self.assertEqual(self.bitcoin.sent, [f"raw-{refund(fee)}" for fee in fees])
        # At the limit there is nothing left to sign.
        self.assertEqual([version["fee"] for version in self.reopened()["refunds"]], fees)

    def test_the_refund_starts_at_the_rate_that_the_next_blocks_ask_for(self):
        for rate, fee in (("0.0001", FIRST_FEE), ("0.00010001", FIRST_FEE + 1), ("0.001", 12_900), ("0.01", 50_000)):
            with self.subTest(rate=rate):
                self.again()
                self.answers["lock"] = OSError("gone")
                self.bitcoin.feerates = {TERMS.refund.refund_inclusion_blocks: rate}
                self.steps = [self.mature, lambda: self.bitcoin.mine(refund(fee))]
                self.assertEqual(self.program().run()["txid"], refund(fee))

    def test_while_a_payout_with_a_large_child_could_shut_its_refund_out_it_does_not_sign(self):
        self.assertEqual(PAYOUT_VSIZE + LARGEST_CHILD_VSIZE, 1_111)
        for falls in (True, False):
            with self.subTest(falls=falls):
                self.again()
                # 1,111 vB at this rate cost one sat more than a quarter of the vault.
                self.bitcoin.feerates = {TERMS.refund.refund_inclusion_blocks: "0.00022503"}
                if falls:
                    self.steps = [None, lambda: self.bitcoin.feerates.update({3: "0.00022502"}), self.pay_out,
                                  lambda: self.zenon.advance(30)]
                else:
                    self.steps = [None, self.mature, lambda: self.bitcoin.mine(refund(2_903))]
                self.assertEqual((self.program().run()["status"], "round" in self.asked),
                                 ("claimed", True) if falls else ("refunded", False))
                self.assertEqual(self.reasons("WAITING"), ["A place in the next blocks costs too much for this vault"])

    def test_without_the_plasma_for_its_claim_it_does_not_sign(self):
        """On a network with Dynamic Plasma the price can rise at any time."""
        for falls in (True, False):
            with self.subTest(falls=falls):
                self.again()
                # Twice this is a little more than the account has.
                self.zenon.price = 110_251
                if falls:
                    self.steps = [None, lambda: setattr(self.zenon, "price", 110_250), self.pay_out,
                                  lambda: self.zenon.advance(30)]
                else:
                    self.steps = [None, *self.refund_steps()]
                self.assertEqual((self.program().run()["status"], "round" in self.asked),
                                 ("claimed", True) if falls else ("refunded", False))
                self.assertEqual(self.reasons("WAITING"), ["The Zenon account has too little plasma for the claim"])

    def test_before_the_lock_expires_the_refund_offers_all_but_the_least_output(self):
        """The counterparty has both signatures and shuts the refund out until it can have its ZNN back."""
        now = [time.time()]
        self.enter(patch("lane_a.depositor.time.time", side_effect=lambda: now[0]))

        def block_at(seconds_before_expiry):
            now[0] = self.zenon.expiry - seconds_before_expiry
            self.bitcoin.mine()
        blocks = [lambda hour=hour: block_at(3_600 * hour) for hour in range(9, 1, -1)]
        self.steps = [self.mature, *blocks, lambda: block_at(3_601),
                      lambda: self.assertEqual(self.bitcoin.sent[-1], f"raw-{refund(50_000)}"), lambda: block_at(3_600),
                      None, lambda: self.bitcoin.mine(refund(TERMS.vault_sats - 330))]
        self.assertEqual(self.program().run()["txid"], refund(TERMS.vault_sats - 330))
        fees = [FIRST_FEE * 2 ** step for step in range(6)] + [50_000, TERMS.vault_sats - 330]
        self.assertEqual(self.bitcoin.sent, [f"raw-{refund(fee)}" for fee in fees])

    def test_a_clock_that_falls_behind_later_does_not_hide_the_last_hour(self):
        """The machine starts again with a late clock, and its Zenon node still knows the time."""
        for down in (False, True):
            with self.subTest(down=down):
                self.again()
                blocks = [self.bitcoin.mine] * 7

                def last_hour():
                    self.zenon.advance((self.zenon.expiry - self.zenon.timestamp() - 3_000) // 10)
                    self.bitcoin.mine()
                    if down:
                        self.zenon.go_down()
                last = 50_000 if down else TERMS.last_fee
                self.steps = [self.mature, *blocks, last_hour, None, lambda: self.bitcoin.mine(refund(last))]
                self.assertEqual(self.program().run()["txid"], refund(last))
                self.assertEqual(self.bitcoin.sent[-1], f"raw-{refund(last)}")

    def test_a_depositor_that_comes_back_late_keeps_its_btc(self):
        """Nothing shows that the counterparty is to blame when a block or two leave its refund out."""
        for seconds in (3_599, 2_700, 700, 0, -86_400):
            with self.subTest(seconds_before_the_expiry=seconds):
                self.again()
                self.signer.combine("0a" * 66, "b1" * 32)
                self.bitcoin.mine_empty(40)
                now = [self.zenon.expiry - seconds]
                self.enter(patch("lane_a.depositor.time.time", side_effect=lambda: now[0]))

                def block():
                    now[0] += 300
                    self.bitcoin.mine(at=now[0])
                self.steps = [block, block, lambda: self.bitcoin.mine(refund(4 * FIRST_FEE))]
                outcome = self.program(round="0a" * 66, ptlc_id=PTLC_ID, expiry=self.zenon.expiry).run()
                self.assertEqual(outcome["txid"], refund(4 * FIRST_FEE))
                self.assertEqual(self.bitcoin.sent, [f"raw-{refund(fee)}" for fee in (FIRST_FEE, 2 * FIRST_FEE,
                                                                                      4 * FIRST_FEE)])

    def test_once_the_lock_has_expired_the_refund_offers_half_the_vault_at_most(self):
        """The counterparty can have its ZNN back by then, so the depositor would gain nothing from more."""
        now = [time.time()]
        self.enter(patch("lane_a.depositor.time.time", side_effect=lambda: now[0]))

        def block_at(seconds_before_expiry):
            now[0] = self.zenon.expiry - seconds_before_expiry
            self.bitcoin.mine()
        blocks = [lambda hour=hour: block_at(3_600 * hour) for hour in range(9, 1, -1)]
        self.steps = [self.mature, *blocks, lambda: block_at(0), None, lambda: block_at(-600), None,
                      lambda: self.bitcoin.mine(refund(50_000))]
        self.assertEqual(self.program().run()["txid"], refund(50_000))
        self.assertEqual(self.bitcoin.sent[-1], f"raw-{refund(50_000)}")

    def test_the_price_alone_does_not_make_the_refund_offer_all_but_the_least_output(self):
        """A place costs more than half the vault, so nobody has to have shut the refund out."""
        now = [time.time()]
        self.enter(patch("lane_a.depositor.time.time", side_effect=lambda: now[0]))

        def block_at(seconds_before_expiry):
            now[0] = self.zenon.expiry - seconds_before_expiry
            self.bitcoin.mine()
        # 129 vB at the first rate cost 50,001 sats, and at the second one sat less.
        self.steps = [self.mature, lambda: self.bitcoin.feerates.update({3: "0.00387598"}), lambda: block_at(3_600),
                      lambda: block_at(3_000), None,
                      lambda: self.assertEqual(self.bitcoin.sent[-1], f"raw-{refund(50_000)}"),
                      lambda: self.bitcoin.feerates.update({3: "0.00387596"}), lambda: block_at(2_400), None,
                      lambda: self.bitcoin.mine(refund(TERMS.last_fee))]
        self.assertEqual(self.program().run()["txid"], refund(TERMS.last_fee))
        self.assertEqual(self.bitcoin.sent, [f"raw-{refund(fee)}" for fee in (FIRST_FEE, 50_000, TERMS.last_fee)])

    def test_a_raise_follows_what_the_node_expects(self):
        self.answers["lock"] = OSError("gone")

        def surge():
            self.bitcoin.feerates = {TERMS.refund.refund_inclusion_blocks: "0.001"}
            self.bitcoin.mine()
        self.steps = [self.mature, surge, lambda: self.bitcoin.mine(refund(12_900))]
        self.assertEqual(self.program().run()["txid"], refund(12_900))
        self.assertEqual(self.bitcoin.sent, [f"raw-{refund(fee)}" for fee in (FIRST_FEE, 12_900)])

    def test_its_own_refund_does_not_hide_the_payout_from_it(self):
        """The counterparty gives the payout to others just after the refund has reached the depositor's node."""
        def lose_the_mempool():
            self.bitcoin.mempool.clear()
        for between in ((), (self.bitcoin.mine,), (lambda: self.bitcoin.crash()(), None), (lose_the_mempool, None)):
            with self.subTest(between=between):
                self.again()
                self.steps = [self.mature, *between, self.bitcoin.offer_payout, lambda: self.zenon.advance(30)]
                self.assertEqual(self.program().run()["status"], "claimed")
                self.assertTrue(self.bitcoin.sent)

    def test_a_payout_that_comes_while_it_makes_its_refund_is_not_lost(self):
        """The refund would drive it out of the node, and no peer tells a node of a payment twice."""
        def sign(_, outpoint, address, sats):
            return f"raw-refund-{sats}"

        def arrives(original):
            def call(*arguments):
                if not self.bitcoin.sent:
                    self.bitcoin.offer_payout()
                return original(*arguments)
            return call
        # It comes before the last look at the mempool, and the refund stays at home.
        self.replace(sign_refund=arrives(sign))
        self.steps = [self.mature, None, lambda: self.zenon.advance(30)]
        outcome = self.program().run()
        self.assertEqual((outcome["status"], self.bitcoin.sent), ("claimed", []))
        self.assertEqual(self.reasons("WAITING"), ["The payout has just come"])
        # It comes after that look, and the same request that sends the refund has copied it.
        self.again()
        self.bitcoin.batch = arrives(self.bitcoin.batch)
        self.steps = [self.mature, None, lambda: self.zenon.advance(30)]
        outcome = self.program().run()
        self.assertEqual((outcome["status"], outcome["refund"]), ("claimed", refund(FIRST_FEE)))
        self.assertNotIn(PAYOUT_TXID, self.bitcoin.mempool)

    def test_with_the_znn_in_its_account_it_leaves_the_btc_alone(self):
        # The refund can be sent when the Zenon node goes down, just after the claim.
        self.steps = [lambda: (self.pay_out(), self.mature()), self.zenon.go_down, None, self.zenon.come_back,
                      lambda: self.zenon.advance(30)]
        self.assertEqual((self.program().run()["status"], self.bitcoin.sent), ("claimed", []))
        # The program and both nodes lose their power there. No mempool has the payout afterwards.
        self.again()
        self.steps = [lambda: (self.pay_out(), self.mature()), Mock(side_effect=KeyboardInterrupt)]
        with self.assertRaises(KeyboardInterrupt):
            self.program().run()
        self.bitcoin.mempool.clear()
        self.steps = [None, lambda: self.zenon.advance(30)]
        self.assertEqual((self.start(self.reopened()).run()["status"], self.bitcoin.sent), ("claimed", []))

    def test_a_full_disk_does_not_keep_it_from_its_claim(self):
        self.steps = [lambda: (self.fill_the_disk(), self.pay_out()), lambda: self.zenon.advance(30)]
        self.assertEqual((self.program().run()["status"], self.bitcoin.sent), ("claimed", []))
        # A refund that a restarted program would not know is not sent.
        self.again()
        self.steps = [lambda: (self.fill_the_disk(), self.mature()), lambda: self.assertEqual(self.bitcoin.sent, []),
                      self.empty_the_disk, lambda: self.bitcoin.mine(refund(FIRST_FEE))]
        self.assertEqual(self.program().run()["txid"], refund(FIRST_FEE))

    def test_a_claim_whose_notes_a_full_disk_lost_keeps_the_refund_back(self):
        """The program claims while its disk is full, so its notes of that stay in memory. Then the machine stops, and
        the node loses the payout from its mempool."""
        self.steps = [lambda: (self.pay_out(), self.mature(), self.fill_the_disk()),
                      Mock(side_effect=KeyboardInterrupt)]
        with self.assertRaises(KeyboardInterrupt):
            self.program().run()
        self.assertFalse(self.zenon.open)
        self.empty_the_disk()
        self.bitcoin.mempool.clear()
        record = self.reopened()
        self.assertEqual((record.get("claimed"), record.get("revealed")), (None, None))
        # The lock is gone before its expiry, so the ZNN are here already. The payout's block shows that.
        self.steps = [None, None, lambda: self.bitcoin.mine(PAYOUT_TXID), lambda: self.zenon.advance(30)]
        outcome = self.start(record).run()
        self.assertEqual((outcome["status"], self.bitcoin.sent), ("claimed", []))
        self.assertIn("The lock has paid this party, so the vault is the counterparty's", self.reasons("WAITING"))

    def test_a_wallet_that_cannot_tell_whether_the_lock_has_paid_does_not_keep_the_refund_back(self):
        """A wallet from before that question refuses it. Waiting for it would leave the BTC to the counterparty once
        the lock has expired."""
        self.steps = self.refund_steps()
        refusal = ZenonRefusal("The Zenon wallet refused payment: unknown request")
        with patch.object(self.zenon, "payment", side_effect=refusal):
            outcome = self.program().run()
        self.assertEqual((outcome["status"], outcome["txid"]), ("refunded", refund(FIRST_FEE)))

    def test_it_does_not_go_on_with_a_node_that_lacks_its_refunds_key(self):
        """The refund could not be signed, and after the lock's expiry the counterparty would get the BTC."""
        self.bitcoin.lacks_keys = True
        with self.assertRaisesRegex(RegtestError, "lacks the key of this vault's refund"):
            self.program().run()
        self.assertEqual(self.asked, [])

    def test_it_makes_the_refunds_wallet_only_before_that_has_a_key(self):
        """An empty one would take the name that a copy of the lost one needs. The other one takes what comes back."""
        for known in ({}, {"vault_address": "the-vault"}):
            with self.subTest(known=known):
                self.again()
                opened = Mock()
                self.replace(open_wallet=opened)
                self.start(self.record(**known))
                self.assertEqual(opened.call_args_list, [
                    call(self.bitcoin, "depositor"),
                    call(self.bitcoin, "depositor-refund", blank=True, make=not known)])

    def test_once_it_has_signed_it_goes_on_without_its_refunds_key(self):
        """The ZNN do not depend on that key, and a copy of the wallet can come at any time."""
        def restore():
            self.assertEqual(self.bitcoin.sent, [])
            self.bitcoin.lacks_keys = False
        for steps, status in (([self.pay_out, lambda: self.zenon.advance(30)], "claimed"),
                              ([self.mature, None, restore, lambda: self.bitcoin.mine(refund(FIRST_FEE))], "refunded")):
            with self.subTest(status=status):
                self.again()
                self.signer.combine("0a" * 66, "b1" * 32)
                self.bitcoin.lacks_keys = True
                self.steps = steps
                self.assertEqual(self.program(round="0a" * 66, ptlc_id=PTLC_ID).run()["status"], status)
                self.assertEqual(self.reasons("KEY_MISSING"),
                                 ["The Bitcoin node's wallet depositor-refund lacks the key of this vault's refund"])

    def test_a_claim_that_the_chain_has_dropped_for_good_leaves_the_refund(self):
        self.steps = [lambda: (self.pay_out(), self.mature()), lambda: (self.zenon.drop_block(), self.zenon.expire()),
                      lambda: self.bitcoin.mine(refund(FIRST_FEE))]
        self.assertEqual(self.program().run()["txid"], refund(FIRST_FEE))
        record = self.reopened()
        self.assertEqual((record["claimed"], record["revealed"]), (None, None))

    def test_a_zenon_node_that_takes_no_call_does_not_keep_the_refund_back(self):
        self.zenon.unlock = Mock(side_effect=ZenonRefusal("The node takes no blocks"))
        self.steps = [lambda: (self.pay_out(), self.mature()), lambda: self.bitcoin.mine(refund(FIRST_FEE)),
                      self.zenon.expire]
        self.assertEqual((self.program().run()["status"], self.reasons("WAITING")),
                         ("refunded", ["The node takes no blocks", "An earlier claim can still bring the ZNN as well"]))

    def test_after_days_away_it_takes_its_refund_without_the_blocks_that_its_node_has_pruned(self):
        self.signer.combine("0a" * 66, "b1" * 32)
        self.bitcoin.mine_empty(600)
        self.bitcoin.pruned = 400
        self.steps = [lambda: self.bitcoin.mine(refund(FIRST_FEE))]
        self.assertEqual(self.program(round="0a" * 66, ptlc_id=PTLC_ID).run()["txid"], refund(FIRST_FEE))
        # If the vault is spent, the pruned blocks could say by what.
        self.again()
        self.signer.combine("0a" * 66, "b1" * 32)
        self.bitcoin.mine(PAYOUT_TXID)
        self.bitcoin.mine_empty(600)
        self.bitcoin.pruned = 400
        self.steps = [None, None]
        with self.assertRaisesRegex(AssertionError, "still waits"):
            self.program(round="0a" * 66, ptlc_id=PTLC_ID).run()
        self.assertEqual((self.reasons("WAITING"), self.bitcoin.sent),
                         (["The Bitcoin node has pruned the blocks that show what became of the vault"], []))

    def test_a_node_that_does_not_estimate_fees_does_not_keep_the_refund_back(self):
        """With -blocksonly it refuses the question."""
        self.bitcoin.estimatesmartfee = Mock(side_effect=RegtestError("estimatesmartfee: RPC error -32603"))
        self.steps = self.refund_steps()
        self.assertEqual((self.program().run()["txid"], self.asked[-1]), (refund(FIRST_FEE), "complete"))

    def test_blocks_from_before_the_refund_do_not_raise_its_fee(self):
        """The node was away for half a day, and reads the blocks of that time one after the other."""
        self.answers["lock"] = OSError("gone")

        def catch_up():
            self.bitcoin.mine(at=1_800_000_000)
        now = 1_800_040_000
        self.enter(patch("lane_a.depositor.time.time", side_effect=lambda: now))
        self.steps = [lambda: [self.bitcoin.mine(at=1_800_000_000) for _ in range(5)], *[catch_up] * 60,
                      lambda: self.bitcoin.mine(at=now + 1), lambda: self.bitcoin.mine(refund(2 * FIRST_FEE))]
        self.assertEqual(self.program().run()["txid"], refund(2 * FIRST_FEE))
        self.assertEqual(self.bitcoin.sent, [f"raw-{refund(fee)}" for fee in (FIRST_FEE, 2 * FIRST_FEE)])

    def test_a_block_from_the_future_does_not_raise_the_fee_again_and_again(self):
        """The clock of its miner runs ahead, as the rules of Bitcoin allow."""
        self.answers["lock"] = OSError("gone")

        def mine_ahead(*txids):
            self.bitcoin.mine(*txids, at=time.time() + 3_600)
        self.steps = [lambda: [mine_ahead() for _ in range(5)], None, None, mine_ahead, None, None,
                      lambda: mine_ahead(refund(2 * FIRST_FEE))]
        self.assertEqual(self.program().run()["txid"], refund(2 * FIRST_FEE))
        self.assertEqual(self.bitcoin.sent, [f"raw-{refund(fee)}" for fee in (FIRST_FEE, 2 * FIRST_FEE)])

    def test_after_a_crash_of_its_node_the_peers_hear_of_the_refund_again(self):
        self.answers["lock"] = OSError("gone")
        self.steps = [self.mature, self.bitcoin.announced.clear,
                      lambda: self.assertEqual(self.bitcoin.announced, [refund(FIRST_FEE)]),
                      lambda: self.bitcoin.mine(refund(FIRST_FEE))]
        self.assertEqual((self.program().run()["txid"], len(self.reasons("REFUND_SENT"))), (refund(FIRST_FEE), 1))

    def test_a_refund_that_its_node_has_lost_goes_out_again(self):
        """The node may still count it as one that pays nothing, and would not take it like that."""
        self.answers["lock"] = OSError("gone")

        def lose_it():
            self.bitcoin.mempool.clear()
            self.bitcoin.announced.clear()
        def is_back():
            self.assertEqual((self.bitcoin.announced, self.bitcoin.deltas),
                             ([refund(FIRST_FEE)], {refund(FIRST_FEE): -FIRST_FEE}))
        self.steps = [self.mature, lose_it, is_back, lose_it, lambda: self.bitcoin.mine(refund(FIRST_FEE))]
        self.assertEqual((self.program().run()["txid"], self.reasons("WAITING")), (refund(FIRST_FEE), ["gone"]))
        self.assertEqual(len(self.reasons("REFUND_SENT")), 1)

    def test_a_refund_that_its_node_refuses_is_not_called_sent(self):
        self.answers["lock"] = OSError("gone")
        refusal = "sendrawtransaction: RPC error -26"
        self.bitcoin.refusals = [True]
        self.steps = [self.mature, lambda: self.assertEqual(
            (self.reasons("WAITING"), self.reasons("REFUND_SENT")), (["gone", refusal], [])),
                      lambda: self.bitcoin.mine(refund(FIRST_FEE))]
        self.assertEqual((self.program().run()["txid"], len(self.reasons("REFUND_SENT"))), (refund(FIRST_FEE), 1))

    def test_a_crash_of_its_node_does_not_end_the_signing(self):
        def crash():
            self.steps.insert(0, self.bitcoin.crash())
            return {"pubnonce": "b0" * 66, "partial_adaptor_sig": "b1" * 32}
        self.answers["round"] = crash
        self.steps = [self.pay_out, lambda: self.zenon.advance(30)]
        self.assertEqual(self.program().run()["status"], "claimed")
        self.assertEqual((self.reasons("WAITING"), self.reasons("SIGNING_STOPPED")),
                         (["The vault's funding is not buried deeply enough to sign"], []))

    def test_a_funding_whose_block_has_left_the_chain_is_sent_again(self):
        """The node has lost it, or keeps it to itself. Then the refund opens six blocks after the new block."""
        def reorganize():
            self.bitcoin.reorganize(2, (), (), ())
            self.bitcoin.mempool.clear()
            self.bitcoin.announced.clear()

        def sent_again():
            self.assertEqual(self.bitcoin.announced, ["funding"])
            self.bitcoin.mine(OUTPOINT["txid"])
        for signed, refusals in ((True, []), (False, []), (True, [True]), (False, [True])):
            with self.subTest(signed=signed, refusals=refusals):
                self.again()
                if not signed:
                    self.answers["lock"] = {"ptlc_id": None}

                def lose_the_block():
                    reorganize()
                    self.bitcoin.refusals = list(refusals)
                self.steps = [lose_the_block, *[None] * len(refusals), sent_again, lambda: self.bitcoin.mine_empty(5),
                              lambda: self.bitcoin.mine(refund(FIRST_FEE))]
                self.assertEqual((self.program().run()["txid"], "complete" in self.asked), (refund(FIRST_FEE), signed))
                self.assertEqual(self.reasons("SIGNING_STOPPED"), [] if signed else ["The refund can be sent"])
                lost, waits = "The funding is in no block any more", self.reasons("WAITING")
                refused = f"{lost}, and the node refuses it: sendrawtransaction: RPC error -26"
                self.assertEqual([reason for reason in waits if reason.startswith(lost)],
                                 [refused] * len(refusals) + [lost])

    def test_after_a_restart_it_goes_on_with_the_same_terms_and_account_only(self):
        """The operator has put the next swap's terms into the file, or that swap's wallet."""
        self.signer.combine("0a" * 66, "b1" * 32)
        self.program(round="0a" * 66).record.update(ptlc_id=PTLC_ID, expiry=self.zenon.expiry)
        for change, reason in (({"vault_sats": 60_000}, "The terms have changed since this swap began"),
                               ({"feerate": 4}, "The terms have changed since this swap began"),
                               (None, "The Zenon wallet had another account when this swap began")):
            with self.subTest(change=change), self.assertRaisesRegex(RegtestError, reason):
                if change is None:
                    with patch.object(self.zenon, "address", "z1" + "p" * 38):
                        self.start(self.reopened())
                self.start(self.reopened(), terms=replace(TERMS, **(change or {})))
        self.steps = [self.mature, lambda: self.bitcoin.mine(refund(FIRST_FEE))]
        self.assertEqual(self.start(self.reopened()).run()["txid"], refund(FIRST_FEE))

    def test_a_refund_that_came_through_while_the_program_was_down_ends_the_swap(self):
        self.answers["lock"] = OSError("gone")
        self.steps = [self.mature, Mock(side_effect=KeyboardInterrupt)]
        with self.assertRaises(KeyboardInterrupt):
            self.program().run()
        self.bitcoin.mine(refund(FIRST_FEE))
        self.assertEqual(self.start(self.reopened()).run()["txid"], refund(FIRST_FEE))
        # It does not wait for the vault any more.
        self.assertEqual(self.reasons("WAITING"), ["gone"])

    def test_a_refund_counts_once_the_agreed_blocks_hold_it(self):
        self.answers["lock"] = OSError("gone")
        self.steps = [*self.refund_steps(), None, self.bitcoin.mine, None, self.bitcoin.mine]
        deep = replace(TERMS, refund=replace(TERMS.refund, refund_confirmations=3))
        self.assertEqual((self.program(terms=deep).run()["height"], self.steps), (107, []))

    def test_an_earlier_refund_counts_too(self):
        self.answers["lock"] = OSError("gone")
        self.steps = [self.mature, self.bitcoin.mine, lambda: self.bitcoin.mine(refund(FIRST_FEE))]
        self.assertEqual((self.program().run()["txid"], len(self.bitcoin.sent)), (refund(FIRST_FEE), 2))

    def test_a_moved_funding_moves_the_refund(self):
        self.answers["funded"] = lambda: self.bitcoin.reorganize(1, (), (OUTPOINT["txid"],)) or {"noted": True}
        self.steps = [self.mature, self.bitcoin.mine, lambda: self.bitcoin.mine(refund(FIRST_FEE))]
        outcome = self.program().run()
        self.assertEqual((outcome["height"], self.asked[-1]), (108, "complete"))

    def test_a_payout_after_the_lock_expired_leaves_the_refund(self):
        """The counterparty holds the signature back until the lock has expired. The depositor's budget makes that
        unlikely, and the BTC is still the depositor's until a block holds the payout."""
        for last, status, attempts in ((lambda: self.bitcoin.mine(refund(2 * FIRST_FEE)), "refunded", 2),
                                       (lambda: self.bitcoin.mine(PAYOUT_TXID), "lost", 3)):
            with self.subTest(status=status):
                self.again()
                self.zenon.unlock = Mock(side_effect=self.zenon.unlock)
                self.steps = [lambda: (self.zenon.expire(), self.mature(), self.pay_out()), self.bitcoin.mine,
                              self.bitcoin.offer_payout, last]
                self.assertEqual(self.program().run()["status"], status)
                # The refund takes the payout's place in the party's own mempool, whatever that pays, and each time.
                self.assertEqual((self.reasons("WAITING"), self.bitcoin.sent), (
                    [], [f"raw-{refund(fee)}" for fee in (FIRST_FEE, 2 * FIRST_FEE, 2 * FIRST_FEE)]))
                # Each call to the contract costs plasma, so there is one for each time that the payout shows up.
                self.assertEqual(self.zenon.unlock.call_count, attempts)

    def test_a_payout_that_it_missed_counts_once_the_agreed_blocks_hold_it(self):
        """A longer chain can drop the block, and the refund can then come first."""
        deep = replace(TERMS, refund=replace(TERMS.refund, refund_confirmations=3))

        def block(*txids):
            self.bitcoin.mine(*txids)

        def longer_chain():
            self.bitcoin.reorganize(1, (), ())
        for after, outcome, attempts in (
                ([block, block], ("lost", PAYOUT_TXID), 2),
                ([longer_chain, self.mature, lambda: block(refund(FIRST_FEE)), block, block],
                 ("refunded", refund(FIRST_FEE)), 1)):
            with self.subTest(outcome=outcome):
                self.again()
                self.zenon.unlock = Mock(side_effect=self.zenon.unlock)
                self.steps = [lambda: (self.zenon.expire(), block(PAYOUT_TXID)), None, *after]
                result = self.program(terms=deep).run()
                self.assertEqual((result["status"], result["txid"], self.steps), (*outcome, []))
                self.assertEqual(self.reasons("WAITING"), ["The payout that has taken the vault is not buried yet"])
                self.assertEqual(self.zenon.unlock.call_count, attempts)

    def test_it_waits_for_its_zenon_node_with_the_claim_but_not_with_the_refund(self):
        # A block holds the payout, so only the ZNN is left to get.
        self.steps = [lambda: (self.bitcoin.mine(PAYOUT_TXID), self.zenon.go_down()), self.mature,
                      self.zenon.come_back, lambda: self.zenon.advance(30)]
        self.assertEqual((self.program().run()["status"], self.bitcoin.sent), ("claimed", []))
        # The payout stays in the mempool until the refund can be sent. That takes the payout's place there, but the
        # secret is known, and nobody can say which of the two a block will take.
        # Only the outcome waits for the Zenon node, since an earlier claim can have come through.
        for last, status in (([lambda: self.bitcoin.mine(refund(FIRST_FEE)), None,
                               lambda: (self.zenon.expire(), self.zenon.come_back())], "refunded"),
                             ([lambda: self.zenon.come_back(), lambda: self.zenon.advance(30)], "claimed")):
            with self.subTest(status=status):
                self.again()
                self.steps = [lambda: (self.pay_out(), self.zenon.go_down()), self.mature,
                              lambda: self.assertEqual(self.bitcoin.mempool, [refund(FIRST_FEE)]), *last]
                self.assertEqual((self.program().run()["status"], self.reasons("WAITING")),
                                 (status, ["The Zenon node is down"]))
                self.assertEqual(self.bitcoin.sent, [f"raw-{refund(FIRST_FEE)}"])

    def test_with_the_btc_back_it_leaves_the_znn_alone(self):
        """It knows the secret, and its Zenon node comes back at the same time as the refund's block."""
        self.steps = [lambda: (self.pay_out(), self.zenon.go_down()), self.mature,
                      lambda: (self.bitcoin.mine(refund(FIRST_FEE)), self.zenon.come_back()), self.zenon.expire]
        self.assertEqual((self.program().run()["status"], self.zenon.closings), ("refunded", 0))
        # The same while the refund still lacks confirmations.
        self.again()
        terms = replace(TERMS, refund=replace(TERMS.refund, refund_confirmations=2))
        self.signer.combine("0a" * 66, "b1" * 32)
        record = self.record(**HELLO, point=POINT, refund_key=REFUND_KEY, vault_address="the-vault",
                             vault_script=VAULT_SCRIPT, outpoint=OUTPOINT, funding_tx="raw-funding", funded_at=101,
                             round="0a" * 66, ptlc_id=PTLC_ID)
        self.pay_out()
        self.zenon.go_down()
        self.mature()
        self.steps = [lambda: (self.bitcoin.mine(refund(FIRST_FEE)), self.zenon.come_back()), None, self.bitcoin.mine,
                      self.zenon.expire]
        self.assertEqual((self.start(record, terms=terms).run()["status"], self.zenon.closings), ("refunded", 0))
        self.assertEqual(self.steps, [])

    def test_a_claim_whose_answer_got_lost_is_found_after_the_refund(self):
        """Its wallet's call went out just before the Zenon node failed, and so did the refund before that."""
        self.steps = [lambda: (self.pay_out(), self.zenon.go_down()), self.mature,
                      lambda: (self.zenon.come_back(), self.zenon.go_down_after_the_next_call()),
                      lambda: self.bitcoin.mine(refund(FIRST_FEE)), None, self.zenon.come_back,
                      lambda: self.zenon.advance(30)]
        outcome = self.program().run()
        self.assertEqual((outcome["status"], outcome["zenon_unlock"], outcome["refund"], self.zenon.closings),
                         ("claimed", "unlock-1", refund(FIRST_FEE), 1))

    def test_a_lock_that_the_other_party_has_taken_back_leaves_the_refund(self):
        self.steps = [lambda: (self.pay_out(), self.zenon.go_down()), self.mature,
                      lambda: self.bitcoin.mine(refund(FIRST_FEE)), None,
                      lambda: (self.zenon.expire(), self.zenon.vanish(), self.zenon.come_back())]
        self.assertEqual((self.program().run()["status"], self.zenon.closings), ("refunded", 0))

    def test_a_refund_that_can_still_win_after_the_claim_is_named(self):
        # A longer chain can drop a block that holds the payout, until enough others have followed it.
        for confirmed, needed in ((False, 1), (True, 1), (True, 2)):
            with self.subTest(confirmed=confirmed, needed=needed):
                self.again()
                self.steps = [lambda: (self.pay_out(), self.zenon.go_down()), self.mature, self.zenon.come_back,
                              lambda: confirmed and self.bitcoin.mine(PAYOUT_TXID), lambda: self.zenon.advance(30)]
                terms = replace(TERMS, refund=replace(TERMS.refund, refund_confirmations=needed))
                outcome = self.program(terms=terms).run()
                self.assertEqual((outcome["status"], outcome.get("refund")),
                                 ("claimed", None if confirmed and needed == 1 else refund(FIRST_FEE)))

    def test_a_refund_that_wins_after_the_claim_is_named(self):
        """It was on its way when the Zenon node came back."""
        self.steps = [lambda: (self.pay_out(), self.zenon.go_down()), self.mature, self.zenon.come_back,
                      lambda: (self.zenon.go_down(), self.bitcoin.mine(refund(FIRST_FEE))), None, self.zenon.come_back,
                      lambda: self.zenon.advance(30)]
        outcome = self.program().run()
        self.assertEqual((outcome["status"], outcome["refund"], self.bitcoin.sent),
                         ("claimed", refund(FIRST_FEE), [f"raw-{refund(FIRST_FEE)}"]))

    def test_without_its_zenon_wallet_it_stops(self):
        with patch.object(self.zenon, "observe", side_effect=WalletClosed), self.assertRaises(WalletClosed):
            self.program().run()


class FundingTests(DepositorTestCase):
    """The steps before the signature, from an empty directory."""

    def setUp(self):
        super().setUp()
        self.imported = []
        self.replace(public_key=lambda *_: REFUND_KEY, vault_descriptor=lambda *_: "descriptor",
                     import_vault_descriptor=lambda *fields: self.imported.append(fields[1:]))
        self.enter(patch("lane_a.depositor.Vault.derive", return_value=Vault("the-vault", VAULT_SCRIPT)))
        self.answers["hello"] = HELLO
        funding = {"txid": OUTPOINT["txid"], "vout": [
            {"n": 0, "value": 7, "scriptPubKey": {"address": "change"}},
            {"n": 1, "value": TERMS.vault_sats / 100_000_000, "scriptPubKey": {"address": "the-vault"}}]}
        decode = self.bitcoin.decoderawtransaction
        self.bitcoin.walletcreatefundedpsbt = lambda *_: {"psbt": "psbt"}
        self.bitcoin.walletprocesspsbt = lambda *_: {"complete": True, "hex": "raw-funding"}
        self.bitcoin.decoderawtransaction = lambda raw: funding if raw == "raw-funding" else decode(raw)
        # The vault's funding is not there yet.
        self.bitcoin.reorganize(1)
        # The block that holds the funding, and the one that it needs on top.
        self.confirm = lambda: (self.bitcoin.mine(OUTPOINT["txid"]), self.bitcoin.mine())

    def test_the_refund_key_is_kept_before_the_vault_is_funded(self):
        self.bitcoin.refusals = [True]
        with self.assertRaisesRegex(RegtestError, "-26"):
            self.start(self.record()).run()
        self.assertEqual((self.imported, self.reopened()["outpoint"]),
                         ([("depositor-refund", "descriptor", "the-vault")], OUTPOINT))

    def test_it_pays_nothing_but_the_agreed_vault(self):
        funding = self.bitcoin.decoderawtransaction("raw-funding")
        for wallet, reason in (({"complete": False}, "could not sign the funding"),
                               ({"hex": "other"}, "the vault's amount")):
            with self.subTest(reason=reason):
                self.bitcoin.walletprocesspsbt = lambda *_: {"complete": True, "hex": "raw-funding", **wallet}
                self.bitcoin.decoderawtransaction = lambda raw: funding if raw == "raw-funding" else {
                    **funding, "vout": [{**output, "value": 7} for output in funding["vout"]]}
                record = self.record()
                with self.assertRaisesRegex(RegtestError, reason):
                    self.start(record).run()
                self.assertEqual((record.get("outpoint"), self.bitcoin.sent), (None, []))
                record.close()
                (self.state / "swap.json").unlink()

    def test_the_funding_pays_what_a_place_in_the_next_blocks_costs(self):
        for feerates, rate in (({}, 10), ({3: "0.00009"}, 10), ({3: "0.00012345"}, 12.345)):
            with self.subTest(feerates=feerates):
                self.again()
                self.bitcoin.feerates = feerates
                create = self.bitcoin.walletcreatefundedpsbt = Mock(return_value={"psbt": "psbt"})
                self.steps = [self.confirm, self.pay_out, lambda: self.zenon.advance(30)]
                self.assertEqual(self.start(self.record()).run()["status"], "claimed")
                self.assertEqual(create.call_args.args[3], {"fee_rate": rate})

    def test_a_node_that_is_away_for_a_moment_only_holds_the_swap_up(self):
        def play():
            # After an outage at the end it counts the lock's Momentums anew.
            self.steps = [self.confirm, self.pay_out, *[lambda: self.zenon.advance(30)] * 2]
            self.assertEqual(self.start(self.record()).run()["status"], "claimed")
            self.assertEqual(self.bitcoin.sent.count("raw-funding"), 1)
        self.with_each_call_lost(play)

    def test_a_crash_before_the_funding_is_sent_does_not_fund_a_second_vault(self):
        with patch.object(self.bitcoin, "sendrawtransaction", side_effect=KeyboardInterrupt), \
                self.assertRaises(KeyboardInterrupt):
            self.start(self.record()).run()
        self.bitcoin.walletcreatefundedpsbt = self.fail
        self.steps = [self.confirm, self.pay_out, lambda: self.zenon.advance(30)]
        self.assertEqual(self.start(self.reopened()).run()["status"], "claimed")
        self.assertEqual((self.bitcoin.sent, self.asked.count("hello")), (["raw-funding"], 1))

    def test_after_a_crash_of_its_node_the_peers_hear_of_the_funding_again(self):
        # While the node still lacks its last blocks, it refuses the funding.
        self.bitcoin.refusals = [False, True]
        self.steps = [self.bitcoin.announced.clear, None,
                      lambda: self.assertEqual(self.bitcoin.announced, ["funding"]), self.confirm, self.pay_out,
                      lambda: self.zenon.advance(30)]
        self.assertEqual((self.start(self.record()).run()["status"], self.bitcoin.sent), ("claimed", ["raw-funding"]))

    def test_without_a_view_of_the_zenon_chain_it_does_not_begin(self):
        self.zenon.go_down()
        self.zenon.start -= 1_000
        self.steps = [self.zenon.come_back, lambda: self.assertEqual(self.asked, []),
                      lambda: self.zenon.advance(70), self.confirm, self.pay_out, lambda: self.zenon.advance(30)]
        self.assertEqual(self.start(self.record(), lag=120).run()["status"], "claimed")
        self.assertEqual(self.reasons("WAITING"),
                         ["The Zenon node is down",
                          "The Zenon node is behind its chain, or this machine's clock is ahead", NO_BLOCK])

    def test_while_it_would_not_sign_it_does_not_fund_a_vault(self):
        self.bitcoin.feerates = {TERMS.refund.refund_inclusion_blocks: "0.001"}
        self.steps = [None, self.bitcoin.feerates.clear, self.confirm, self.pay_out, lambda: self.zenon.advance(30)]
        self.answers["hello"] = lambda: self.assertEqual(self.bitcoin.feerates, {}) or HELLO
        self.assertEqual(self.start(self.record()).run()["status"], "claimed")
        self.assertEqual(self.reasons("WAITING"),
                         ["A place in the next blocks costs too much for this vault", NO_BLOCK])

    def test_an_operator_can_ask_for_more_plasma_than_a_claim_costs_now(self):
        """The account has the plasma of three claims."""
        def fuse():
            self.assertEqual(self.asked, [])
            self.zenon.available = 4 * self.zenon.price
        for margin, waits in ((0, 0), (3, 0), (4, 1)):
            with self.subTest(margin=margin):
                self.again()
                self.steps = [*[fuse] * waits, self.confirm, self.pay_out, lambda: self.zenon.advance(30)]
                self.assertEqual(self.start(self.record(), plasma_margin=margin).run()["status"], "claimed")
                self.assertEqual(self.reasons("WAITING"),
                                 [*["The Zenon account has too little plasma for the claim"] * waits, NO_BLOCK])

    def test_an_invalid_introduction_costs_nothing(self):
        for name, value, reason in (
            ("counterparty_key", "04" + "c0" * 32, "Invalid"), ("base_point", "7a" * 32, "Invalid"),
            ("base_point", "02" + "7b" * 32, "odd_adaptor_point"), ("payout_script", "0014" + "bb" * 20, "Invalid"),
        ):
            with self.subTest(name=name):
                self.again()
                self.answers["hello"] = {**HELLO, name: value}
                with self.assertRaisesRegex(RegtestError, reason):
                    self.start(self.record()).run()
                self.assertEqual((self.bitcoin.sent, self.imported), ([], []))

    def test_it_waits_a_while_for_the_counterparty(self):
        self.answers["hello"] = OSError("refused")
        self.steps = [None, None, None]
        with patch("lane_a.depositor.time.monotonic", side_effect=[0, 100, 200, 301]), \
                self.assertRaisesRegex(RegtestError, "did not answer"):
            self.start(self.record()).run()
        self.assertEqual((self.asked, self.reasons("WAITING")), (["hello"] * 3, ["refused"]))


if __name__ == "__main__":
    unittest.main()
