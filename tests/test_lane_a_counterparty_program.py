from dataclasses import replace
import json
import time
import unittest
from unittest.mock import Mock, patch

from lane_a.counterparty import Counterparty
from lane_a.swap import FEE_CHILD_VSIZE, NO_BLOCK, PAYOUT_VSIZE, Vault, WalletUnavailable
from lane_a.timing import NotYet
from regtest import RegtestError
from regtest_taproot import REFUND_DELAY
from tests.lane_a_fakes import (
    BASE_POINT, COUNTERPARTY_KEY, DEPOSITOR_KEY, OUTPOINT, PAYOUT_SCRIPT, PAYOUT_TXID, POINT, PTLC_ID, REFUND_KEY,
    TERMS, VAULT_SCRIPT, ZENON_ADDRESS, ProgramTestCase,
)

DEPOSITOR = {"depositor_key": DEPOSITOR_KEY, "refund_key": REFUND_KEY, "zenon_address": ZENON_ADDRESS}
# The payout and its fee child have 222 vB. While the refund is some blocks away, they pay at most half the vault. With
# four, three and two blocks left the share of this vault is more than the agreed rate asks for, and more than twice the
# share before.
FEE_LIMIT, SHARE = TERMS.vault_sats // 2, TERMS.payout_floor
FIRST_FEE, SECOND_FEE, THIRD_FEE = SHARE(4), SHARE(3), SHARE(2)
REFUSAL = RegtestError("Bitcoin Core rejected the release package")
TOO_LATE = "Bitcoin payout confirmation budget reaches CSV maturity"
REFUNDED, YOUNG_REFUND = "The depositor's refund has taken the vault", "The depositor's refund is not buried yet"


class CounterpartyTestCase(ProgramTestCase):
    module = "lane_a.counterparty"

    def setUp(self):
        super().setUp()
        self.replace(submit_release_package=self.submit,
                     sign_fee_child=lambda rpc, payout, address, fee, **_: f"raw-child-{fee}")
        self.enter(patch("lane_a.counterparty.Vault.derive", return_value=Vault("the-vault", VAULT_SCRIPT)))
        # What the node answers to the next attempts, and the fees of all that it was given.
        self.submissions, self.offered = [], []

    def submit(self, rpc, payout, child, fee):
        """The node takes the payout with its fee child, also again. A new child takes the last one's place."""
        self.offered.append(fee)
        if self.submissions:
            answer = self.submissions.pop(0)
            if answer is not None:
                raise answer
        self.assertEqual((payout, child), (f"raw-{PAYOUT_TXID}", f"raw-child-{fee}"))
        self.bitcoin.mempool = [txid for txid in self.bitcoin.mempool if txid in (PAYOUT_TXID, f"child-{fee}")]
        for raw in (payout, child):
            self.bitcoin.sendrawtransaction(raw)

    def fees(self):
        """The fees with which the node took the payout, one after the other."""
        return [int(raw[len("raw-child-"):]) for raw in self.bitcoin.sent if raw.startswith("raw-child-")]

    def program(self, lag=None, **values):
        return self.with_record(self.record(**values), lag=lag)

    def with_record(self, record, terms=TERMS, lag=None):
        config = {"state": str(self.state), "signer": "signer", "listen": ["host", 1], "poll_seconds": 0,
                  "bitcoin_peers": 1, "zenon_lag_seconds": lag, "tls": {"certificate": "", "key": "", "peer": ""}}
        return Counterparty(config, terms, self.zenon, record)


class PayoutFeeTests(unittest.TestCase):
    """What the payout offers for each of the blocks that are left before one can hold the refund, if none takes it."""

    def offers(self, vault_sats, feerate, blocks):
        program = Counterparty.__new__(Counterparty)
        program.terms = replace(TERMS, vault_sats=vault_sats, feerate=feerate)
        program.rpc, fees = Mock(call=Mock(return_value={"feerate": 0})), [0]
        for left in range(blocks, 0, -1):
            program.watch = Mock(tip=100 + REFUND_DELAY - left)
            fees.append(program.next_fee(Mock(height=101), fees[-1]))
        return fees[1:]

    def test_a_depositor_that_buys_the_blocks_pays_more_than_it_gains(self):
        """It has the ZNN as soon as it sees the payout, and then only needs the refund to come first."""
        for vault_sats in (100_000, 1_000_000, 10_000_000, 100_000_000):
            for feerate in (0.1, 1, 20):
                # It can give its signature so late that three blocks are left.
                for blocks in (3, 4):
                    with self.subTest(vault_sats=vault_sats, feerate=feerate, blocks=blocks):
                        fees = self.offers(vault_sats, feerate, blocks)
                        # A block has room for a million virtual bytes.
                        self.assertGreater(1_000_000 * sum(fees) / (PAYOUT_VSIZE + FEE_CHILD_VSIZE), 2_160 * vault_sats)
                        # A miner that leaves the payout out of the last block gives up a third of the vault.
                        self.assertGreaterEqual(3 * fees[-1] + 2, vault_sats)

    def test_a_miner_gains_by_leaving_the_payout_out_only_above_a_third_of_the_hash_rate(self):
        """It gives up the offer of its block, and gets the next one only if it finds that block as well. While offers
        rose fourfold, a pool with a quarter of the hash rate gained by waiting, as the largest one had in December
        2026. `research/lane-a-fees/waiting.py` finds what that would cost."""
        for vault_sats in (100_000, 1_000_000, 10_000_000, 100_000_000):
            for feerate in (0.1, 1, 5, 20):
                for blocks in (3, 4):
                    with self.subTest(vault_sats=vault_sats, feerate=feerate, blocks=blocks):
                        fees = self.offers(vault_sats, feerate, blocks)
                        for fee, later in zip(fees, fees[1:]):
                            # Whole sats round an offer down by less than one.
                            self.assertGreaterEqual(3 * fee + 2, later)

    def test_the_shares_of_the_tests_vault_are_what_it_offers_at_first(self):
        """The other tests expect that. A smaller vault, or a higher agreed rate, would only double its offers."""
        self.assertEqual(self.offers(TERMS.vault_sats, TERMS.feerate, 4), [FIRST_FEE, SECOND_FEE, THIRD_FEE, SHARE(1)])

    def test_while_a_place_is_cheap_it_pays_a_share_of_the_vault(self):
        self.assertEqual(self.offers(100_000_000, 1, 4), [1_234_567, 3_703_703, 11_111_111, 33_333_333])
        self.assertEqual(self.offers(100_000_000, 1, 3), [3_703_703, 11_111_111, 33_333_333])
        # The agreed rate can ask for more at first, and then each offer is twice the last one.
        self.assertEqual(self.offers(100_000, 20, 4), [4_440, 8_880, 17_760, 35_520])


class RequestTests(CounterpartyTestCase):
    """What the depositor can ask for, and what it gets."""

    def setUp(self):
        super().setUp()
        self.counterparty = self.program()

    def ask(self, op, **fields):
        response, going_on = self.counterparty.respond((json.dumps({"op": op, **fields}) + "\n").encode())
        self.assertTrue(going_on)
        response = json.loads(response)
        return response["result"] if "result" in response else response["error"]

    def hello(self, **changes):
        return self.ask("hello", **{"terms": TERMS.digest(), **DEPOSITOR, **changes})

    def lock(self):
        """The counterparty's own steps between the depositor's requests."""
        self.hello()
        self.ask("funded", **OUTPOINT)
        self.counterparty.prepare()
        self.counterparty.record.update(funded_at=101)
        self.counterparty.lock_znn()

    def test_one_depositor_with_the_same_terms(self):
        self.assertEqual(self.ask("funded", **OUTPOINT), "no_depositor")
        self.assertEqual(self.hello(terms="0" * 64), "other_terms")
        answer = {"counterparty_key": COUNTERPARTY_KEY, "base_point": BASE_POINT, "payout_script": PAYOUT_SCRIPT}
        # The first answer can get lost, so the same question has the same answer and no second secret.
        self.assertEqual((self.hello(), self.hello(), self.signer.requests.count("new_secret")), (answer, answer, 1))
        self.assertEqual((self.ask("funded", **OUTPOINT), self.ask("funded", **OUTPOINT)), ({"noted": True},) * 2)
        self.assertEqual(self.ask("funded", txid=OUTPOINT["txid"], vout=0), "another_vault")
        self.assertEqual(self.ask("lock"), {"ptlc_id": None})

    def test_a_depositor_that_starts_again_can_bring_a_new_refund_key_until_it_names_a_vault(self):
        first, other = self.hello(), "03" + "e1" * 32
        self.assertEqual((self.hello(refund_key=other), self.hello(refund_key=other)), (first, first))
        self.assertEqual(self.counterparty.record["depositor"], {**DEPOSITOR, "refund_key": other})
        # The secret is for this signing key, and the lock for this account.
        for name, value in (("depositor_key", "02" + "d1" * 32), ("zenon_address", "z1" + "p" * 38)):
            self.assertEqual(self.hello(**{"refund_key": other, name: value}), "another_depositor")
        self.ask("funded", **OUTPOINT)
        self.assertEqual((self.hello(), self.hello(refund_key=other)), ("another_depositor", first))
        self.assertEqual(self.counterparty.record["depositor"]["refund_key"], other)
        self.assertEqual(self.signer.requests.count("new_secret"), 1)

    def test_a_first_request_that_fails_half_way_can_be_made_again(self):
        self.fill_the_disk()
        with self.assertRaises(OSError):
            self.hello()
        self.assertIsNone(self.counterparty.record.get("depositor"))
        self.empty_the_disk()
        self.assertEqual(self.hello()["base_point"], BASE_POINT)

    def test_malformed_requests_are_refused_and_leave_no_trace(self):
        before = self.counterparty.record.get("depositor")
        hello = {"terms": TERMS.digest(), **DEPOSITOR}
        for op, fields, reason in (
            ("hello", {}, "invalid_request"), ("hello", {**hello, "more": 1}, "invalid_request"),
            ("hello", {**hello, "depositor_key": "04" + "d0" * 32}, "invalid_request"),
            ("hello", {**hello, "zenon_address": ["z1"]}, "invalid_request"),
            ("swap", {}, "unknown_request"), ("abort", {}, "unknown_request"), ("adapt", {}, "unknown_request"),
        ):
            with self.subTest(op=op, fields=fields):
                self.assertEqual(self.ask(op, **fields), reason)
        self.assertEqual((before, self.counterparty.record.get("depositor")), (None, None))
        self.assertEqual(self.counterparty.respond(b"half a line"), (b'{"error":"oversize_request"}\n', False))
        self.hello()
        for vout in (-1, 2**32, True, "0", None):
            with self.subTest(vout=vout):
                self.assertEqual(self.ask("funded", txid=OUTPOINT["txid"], vout=vout), "invalid_request")

    def test_a_round_can_be_asked_for_again_and_started_anew(self):
        def complete(answer, partial="9b" * 32):
            return self.ask("complete", pubnonce=answer["pubnonce"], partial_adaptor_sig=partial)
        self.hello()
        self.assertEqual(self.ask("round", pubnonce="d1" * 66), "nothing_locked")
        self.lock()
        first = self.ask("round", pubnonce="d1" * 66)
        self.assertEqual((self.ask("round", pubnonce="d1" * 66), self.signer.rounds), (first, 1))
        self.assertEqual(self.ask("round", pubnonce="00" * 66), "invalid_nonce_contribution")
        second = self.ask("round", pubnonce="d2" * 66)
        self.assertEqual(self.signer.requests.count("discard"), 2)
        self.assertEqual((complete(first), complete(second, "00" * 32)),
                         ("stale_nonce_session", "invalid_partial_signature"))
        self.assertIsNone(self.counterparty.record.get("payout"))
        self.assertEqual((complete(second), complete(second)), ({"signed": True},) * 2)
        self.assertEqual((self.signer.requests.count("adapt"), self.reopened()["payout"]), (1, f"raw-{PAYOUT_TXID}"))
        self.assertEqual(self.ask("round", pubnonce="d3" * 66), "already_signed")
        self.assertEqual(self.ask("round", pubnonce="d2" * 66), second)

    def test_a_swap_that_was_given_up_takes_no_signature(self):
        self.lock()
        answer = self.ask("round", pubnonce="d1" * 66)
        self.zenon.expire()
        self.steps = [lambda: self.zenon.advance(30)]
        self.assertEqual(self.counterparty.reclaim("too late")["status"], "reclaimed")
        self.assertEqual(self.ask("complete", pubnonce=answer["pubnonce"], partial_adaptor_sig="9b" * 32),
                         "swap_closed")
        self.assertFalse(self.signer.secret)


class SwapTests(CounterpartyTestCase):
    """The counterparty's own steps up to the depositor's signature."""

    def swap(self, **values):
        self.signer.secret = True
        return self.program(depositor=DEPOSITOR, own_key=COUNTERPARTY_KEY, base_point=BASE_POINT, point=POINT,
                            payout_script=PAYOUT_SCRIPT, outpoint=OUTPOINT, **values).swap()

    def test_only_the_agreed_vault_is_worth_a_lock(self):
        for prepare, reason in (
            (lambda: setattr(self.bitcoin, "gettxout", lambda *_: {
                **type(self.bitcoin).gettxout(self.bitcoin, *_), "value": 1}), "not the agreed vault"),
            (lambda: self.enter(patch("lane_a.counterparty.Vault.derive", return_value=Vault("v", "5120" + "ab" * 32))),
             "not the agreed vault"),
            (lambda: self.bitcoin.mine_empty(3), "could not confirm before the refund"),
        ):
            with self.subTest(reason=reason):
                self.again()
                prepare()
                with self.assertRaisesRegex(RegtestError, reason):
                    self.swap()
                self.assertFalse(self.zenon.open)

    def test_a_vault_is_worth_a_lock_while_its_next_block_can_hold_the_payout_in_time(self):
        for blocks, status in ((2, "reclaimed"), (3, None)):
            with self.subTest(confirmations=blocks + 1):
                self.again()
                self.bitcoin.mine_empty(blocks)
                # The depositor does not sign.
                self.steps = [self.bitcoin.mine, self.zenon.expire, lambda: self.zenon.advance(30)]
                if status is None:
                    self.assertRaises(RegtestError, self.swap)
                else:
                    self.assertEqual(self.swap()["status"], status)
                self.assertEqual(self.reasons("LOCKED"), [] if status is None else [None])

    def test_it_makes_its_wallet_only_before_that_has_a_key(self):
        """An empty one would take the name that a copy of the lost one needs."""
        for known in ({}, {"depositor": DEPOSITOR}):
            with self.subTest(known=known):
                self.again()
                opened = Mock()
                self.replace(open_wallet=opened)
                self.program(**known)
                opened.assert_called_once_with(self.bitcoin, "counterparty", make=not known)

    def test_without_the_depositors_signature_the_znn_comes_back(self):
        self.steps = [lambda: self.bitcoin.mine_empty(2), self.bitcoin.mine, self.zenon.expire,
                      lambda: self.zenon.advance(30)]
        outcome = self.swap()
        self.assertEqual((outcome["status"], outcome["reason"]), ("reclaimed", "The depositor did not sign in time"))
        self.assertEqual((outcome["zenon_reclaim"], self.bitcoin.sent), ("reclaim-1", []))

    def test_it_waits_for_the_signature_while_the_payout_can_still_come_first(self):
        def gave_up(times):
            reasons = ["The depositor did not sign in time"] * times
            return lambda: self.assertEqual(self.reasons("WAITING_TO_RECLAIM"), reasons)
        # The payout may have three blocks, and the refund opens after six.
        self.steps = [gave_up(0), lambda: self.bitcoin.mine_empty(2), gave_up(0), self.bitcoin.mine, gave_up(1),
                      self.zenon.expire, lambda: self.zenon.advance(30)]
        self.assertEqual((self.swap()["status"], self.steps), ("reclaimed", []))
        # Without any block the lock's expiry ends the wait.
        self.again()
        self.steps = [gave_up(0), self.zenon.expire, lambda: (gave_up(1)(), self.zenon.advance(30))]
        self.assertEqual((self.swap()["status"], self.steps), ("reclaimed", []))

    def test_with_the_signature_it_pays_out(self):
        self.steps = [None, lambda: self.opened.update(payout=f"raw-{PAYOUT_TXID}"), self.bitcoin.mine,
                      lambda: self.bitcoin.mine(PAYOUT_TXID)]
        self.assertEqual((self.swap()["status"], self.reasons("WAITING_TO_RECLAIM")), ("paid", []))

    def test_a_node_that_is_away_for_a_moment_only_holds_the_swap_up(self):
        def play():
            self.steps = [None, lambda: self.opened.update(payout=f"raw-{PAYOUT_TXID}"), self.bitcoin.mine,
                          lambda: self.bitcoin.mine(PAYOUT_TXID)]
            self.assertEqual((self.swap()["status"], self.reasons("WAITING_TO_RECLAIM")), ("paid", []))
        self.with_each_call_lost(play)

    def test_it_brings_the_agreed_znn_before_it_listens(self):
        program = self.program()
        self.zenon.go_down()
        self.steps = [None, self.zenon.come_back]
        program.check_znn()
        self.assertEqual((self.steps, self.reasons("WAITING")), ([], ["The Zenon node is down"]))
        self.zenon.znn -= 1
        with patch("lane_a.counterparty.open_listener") as listen, \
                self.assertRaisesRegex(RegtestError, "does not hold the agreed ZNN"):
            program.run(resume=False)
        listen.assert_not_called()

    def test_with_a_wrong_clock_it_neither_listens_nor_locks_nor_pays(self):
        """To a clock that is ahead each new block seems older than the last offer, and the payout never pays more."""
        for seconds, reason in ((200, "The Zenon node is behind its chain, or this machine's clock is ahead"),
                                (-200, "This machine's clock is behind the Zenon chain")):
            known = {"lag": 120, "outpoint": OUTPOINT, "point": POINT, "depositor": DEPOSITOR, "funded_at": 101}
            for step in ("check_znn", "lock_znn"):
                with self.subTest(seconds=seconds, step=step):
                    self.again()
                    right = self.zenon.start
                    self.zenon.start -= seconds
                    self.steps = [lambda: setattr(self.zenon, "start", right)]
                    getattr(self.program(**known), step)()
                    self.assertEqual((self.steps, self.reasons("WAITING")), ([], [reason]))
            with self.subTest(seconds=seconds, step="check_disclosure"):
                self.again()
                self.zenon.start, self.zenon.open = self.zenon.start - seconds, True
                with self.assertRaisesRegex(NotYet, reason):
                    self.program(ptlc_id=PTLC_ID, **known).check_disclosure()

    def test_an_outage_of_the_zenon_node_delays_the_lock_and_the_reclaim(self):
        lock, answers = self.zenon.lock, []

        def unheard(**fields):
            # The first answer gets lost, and the wallet has made the lock.
            answers.append((lock(**fields), fields["expiry"]))
            if len(answers) == 1:
                raise WalletUnavailable("no answer")
            return answers[-1][0]
        self.zenon.lock = unheard
        self.zenon.go_down()
        self.steps = [None, self.zenon.come_back, None, lambda: self.bitcoin.mine_empty(3), self.zenon.go_down,
                      lambda: (self.zenon.come_back(), self.zenon.expire(), self.zenon.go_down()),
                      self.zenon.come_back, self.zenon.go_down, self.zenon.come_back, lambda: self.zenon.advance(30)]
        self.assertEqual((self.swap()["status"], self.zenon.closings, self.steps), ("reclaimed", 1, []))
        # It asked for the same lock again.
        self.assertEqual((len(answers), len(set(answers))), (2, 1))

    def test_a_vault_that_got_too_old_during_an_outage_gets_no_lock(self):
        for blocks in (2, 3):
            with self.subTest(blocks=blocks):
                self.again()
                self.zenon.lock = Mock(side_effect=self.zenon.lock)
                self.zenon.go_down()
                self.steps = [None, lambda: (self.bitcoin.mine_empty(blocks), self.zenon.come_back()),
                              self.zenon.expire, lambda: self.zenon.advance(30)]
                if blocks == 2:
                    self.assertEqual((self.swap()["status"], self.zenon.lock.call_count), ("reclaimed", 1))
                else:
                    with self.assertRaisesRegex(RegtestError, "The payout could not confirm before the refund"):
                        self.swap()
                    self.assertEqual((self.zenon.lock.call_count, self.opened.get("expiry")), (0, None))

    def test_until_a_block_holds_the_funding_it_says_so(self):
        self.bitcoin.reorganize(1, ())
        self.steps = [None, None, lambda: self.bitcoin.mine(OUTPOINT["txid"]), self.zenon.expire,
                      lambda: self.zenon.advance(30)]
        self.assertEqual((self.swap()["status"], self.reasons("WAITING")[0]), ("reclaimed", NO_BLOCK))

    def test_a_funding_that_leaves_the_chain_does_not_hold_the_znn_for_ever(self):
        self.steps = [lambda: self.bitcoin.reorganize(1, ()), self.zenon.expire, lambda: self.zenon.advance(30)]
        self.assertEqual(self.swap()["status"], "reclaimed")


class PayoutTests(CounterpartyTestCase):
    """From the signed payout on, also after a crash: `run(resume=True)` starts here."""

    def resume(self, *, terms=TERMS, **values):
        self.zenon.open = True
        fields = {"depositor": DEPOSITOR, "own_key": COUNTERPARTY_KEY, "point": POINT, "payout_script": PAYOUT_SCRIPT,
                  "outpoint": OUTPOINT, "funded_at": 101, "expiry": self.zenon.expiry, "ptlc_id": PTLC_ID,
                  "payout": f"raw-{PAYOUT_TXID}", **values}
        return self.with_record(self.record(**fields), terms).run(resume=True)

    def confirm(self):
        self.bitcoin.mine(PAYOUT_TXID, *[txid for txid in self.bitcoin.mempool if txid.startswith("child-")])

    def reclaim_steps(self):
        return [self.zenon.expire, lambda: self.zenon.advance(30)]

    def test_it_waits_for_the_funding_and_raises_the_fee_with_each_block(self):
        self.steps = [None, self.bitcoin.mine, None, self.bitcoin.mine, None, *[self.bitcoin.mine] * 7, None,
                      self.confirm]
        outcome = self.resume()
        self.assertEqual((outcome["status"], outcome["fee"], outcome["height"]), ("paid", TERMS.last_fee, 111))
        # Its share of the vault is a third for the last block before the refund, and a third of that with each block
        # more. From the last one on it doubles.
        self.assertEqual(self.fees(), [FIRST_FEE, SECOND_FEE, THIRD_FEE, SHARE(1), 2 * SHARE(1), TERMS.last_fee])

    def test_it_tells_its_operator_of_a_node_without_peers(self):
        self.enter(patch("lane_a.swap.LONELY_SECONDS", 0))
        self.bitcoin.mine()
        self.bitcoin.peers.clear()
        self.steps = [lambda: self.bitcoin.peers.append({}), self.confirm]
        self.assertEqual(self.resume()["status"], "paid")
        self.assertEqual(self.reasons("NODES_ALONE"), ["Too few peers confirm the Bitcoin node's chain"])

    def test_a_node_that_is_away_for_a_moment_only_holds_the_payout_up(self):
        def play():
            self.steps = [self.bitcoin.mine, None, self.confirm]
            self.assertEqual(self.resume()["status"], "paid")
        self.with_each_call_lost(play)

    def test_a_payout_counts_once_the_agreed_blocks_hold_it(self):
        self.bitcoin.mine()
        self.steps = [self.confirm, None, self.bitcoin.mine, None, self.bitcoin.mine]
        deep = replace(TERMS, disclosure=replace(TERMS.disclosure, bitcoin_inclusion_blocks=2, payout_confirmations=3))
        self.assertEqual((self.resume(terms=deep)["height"], self.steps), (103, []))

    def test_the_payout_starts_at_the_rate_that_the_next_blocks_ask_for(self):
        for rate, fee in (("0.00004", FIRST_FEE), ("0.00005561", 1_235), ("0.0002", 4_440)):
            with self.subTest(rate=rate):
                self.again()
                self.bitcoin.feerates = {TERMS.disclosure.bitcoin_inclusion_blocks: rate}
                self.bitcoin.mine()
                self.steps = [self.bitcoin.mine, self.confirm]
                later = max(2 * fee, SECOND_FEE)
                self.assertEqual((self.resume()["fee"], self.fees()), (later, [fee, later]))

    def test_of_the_nodes_two_estimators_the_higher_one_counts(self):
        """After a jump of the price the one that looks at past blocks is late. Right after a block, the one that looks
        at the mempool finds that empty. The node itself answers with the lower one."""
        blocks = TERMS.disclosure.bitcoin_inclusion_blocks
        for past, now in (({blocks: "0.00002"}, {blocks: "0.0002"}), ({blocks: "0.0002"}, {blocks: "0.000001"}),
                          ({}, {blocks: "0.0002"}), ({blocks: "0.0002"}, {})):
            with self.subTest(past=past, now=now):
                self.again()
                self.bitcoin.past_feerates, self.bitcoin.feerates = past, now
                self.bitcoin.mine()
                self.steps = [self.confirm]
                self.assertEqual(self.resume()["fee"], 4_440)

    def test_a_raise_follows_what_the_node_expects_for_the_blocks_that_are_left(self):
        # 60 sats per vB with two blocks left, and 200 with one, are more than the shares of the vault.
        self.bitcoin.feerates = {2: "0.0006", 1: "0.002"}
        self.bitcoin.mine()
        self.steps = [*[self.bitcoin.mine] * 3, self.confirm]
        self.assertEqual((self.resume()["fee"], self.fees()), (44_400, [FIRST_FEE, SECOND_FEE, 13_320, 44_400]))

    def test_a_raise_does_not_wait_for_a_block_when_the_price_has_risen(self):
        def costs(rate):
            return lambda: self.bitcoin.feerates.update({TERMS.disclosure.bitcoin_inclusion_blocks: rate})
        self.bitcoin.mine()
        # Up to a quarter more than the last offer it waits. Less than twice as much is no raise that it makes.
        self.steps = [costs("0.0000694"), costs("0.0000695"), costs("0.0001"), costs("0.0004"), costs("0.0001"),
                      self.confirm]
        self.assertEqual((self.resume()["fee"], self.fees()), (8_880, [FIRST_FEE, 2 * FIRST_FEE, 8_880]))

    def test_the_last_block_before_the_refund_can_cost_all_but_the_least_output(self):
        # 222 vB at this rate cost 30,000 sats.
        self.bitcoin.feerates = {TERMS.disclosure.bitcoin_inclusion_blocks: "0.00135135"}
        self.bitcoin.mine()
        self.steps = [self.bitcoin.mine, self.bitcoin.mine,
                      lambda: self.assertEqual(self.offered, [30_000, FEE_LIMIT, FEE_LIMIT]), self.bitcoin.mine,
                      lambda: self.assertEqual((self.offered[-1], self.bitcoin.getblockcount()), (TERMS.last_fee, 105)),
                      self.confirm]
        self.assertEqual(self.resume()["fee"], TERMS.last_fee)

    def test_while_the_vault_cannot_pay_for_the_next_blocks_it_keeps_the_secret(self):
        for falls in (True, False):
            with self.subTest(falls=falls):
                self.again()
                # 222 vB at this rate cost one sat more than half the vault.
                self.bitcoin.feerates = {TERMS.disclosure.bitcoin_inclusion_blocks: "0.00225226"}
                self.bitcoin.mine()
                if falls:
                    self.steps = [None, lambda: self.bitcoin.feerates.update({3: "0.00225225"}), self.confirm]
                else:
                    self.steps = [None, lambda: self.bitcoin.mine_empty(2), *self.reclaim_steps()]
                outcome = self.resume()
                self.assertEqual((outcome["status"], outcome.get("reason"), self.fees()),
                                 ("paid", None, [FEE_LIMIT]) if falls else ("reclaimed", TOO_LATE, []))
                self.assertEqual(self.reasons("WAITING"), ["A payout in time would cost more than half the vault"])

    def test_the_outcome_names_the_fee_that_the_block_has_taken(self):
        """The miner had not heard of the higher fee yet."""
        self.bitcoin.mine()
        self.steps = [self.bitcoin.mine, lambda: self.bitcoin.mine(PAYOUT_TXID, f"child-{FIRST_FEE}")]
        self.assertEqual((self.resume()["fee"], self.fees()), (FIRST_FEE, [FIRST_FEE, SECOND_FEE]))

    def test_the_node_gets_the_payout_again_at_each_look(self):
        """After a crash it has both transactions back from its wallet, but does not tell its peers."""
        self.bitcoin.mine()
        self.steps = [self.bitcoin.announced.clear,
                      lambda: self.assertEqual(self.bitcoin.announced, [PAYOUT_TXID, f"child-{FIRST_FEE}"]),
                      self.confirm]
        self.assertEqual((self.resume()["status"], self.reasons("PAYOUT_SENT")), ("paid", [None]))

    def refund_comes(self):
        """It opens, and takes the payout's place in the node's mempool."""
        self.bitcoin.mine_empty(106 - self.bitcoin.getblockcount())
        self.bitcoin.mempool[:] = ["refund-1"]

    def test_a_full_disk_does_not_stop_the_raises(self):
        self.bitcoin.mine()
        self.steps = [self.fill_the_disk, self.bitcoin.mine, self.bitcoin.mine, self.confirm]
        self.assertEqual((self.resume()["fee"], self.fees()),
                         (THIRD_FEE, [FIRST_FEE, SECOND_FEE, THIRD_FEE]))
        # But without a note that the secret can be public it does not send the payout for the first time.
        self.again()
        self.steps = [lambda: (self.fill_the_disk(), self.bitcoin.mine()),
                      lambda: self.assertEqual(self.bitcoin.sent, []), self.empty_the_disk, self.confirm]
        self.assertEqual((self.resume()["status"], self.fees()), ("paid", [FIRST_FEE]))

    def test_against_the_refund_the_fee_rises_at_each_look(self):
        """The refund has taken the payout's place in the mempool, and the node refuses all that pays less."""
        self.bitcoin.mine()
        self.submissions = [None, *[REFUSAL] * 3]
        self.steps = [self.refund_comes, *[None] * 4, self.confirm]
        self.assertEqual(self.resume()["fee"], 16 * FIRST_FEE)
        self.assertEqual(self.offered, [*[FIRST_FEE * 2 ** step for step in range(5)], 16 * FIRST_FEE])

    def test_against_the_refund_it_offers_all_but_the_least_output(self):
        self.bitcoin.mine()
        self.submissions = [None, *[REFUSAL] * 8]
        self.steps = [self.refund_comes, *[None] * 8, self.confirm]
        self.assertEqual(self.resume()["fee"], TERMS.last_fee)
        self.assertEqual(self.offered, [FIRST_FEE * 2 ** step for step in range(7)] + [TERMS.last_fee] * 3)

    def test_a_payout_that_has_no_place_in_the_mempool_any_more_offers_more_at_each_look(self):
        """Others have filled the mempool at a higher price, and the secret is public."""
        self.bitcoin.mine()
        self.submissions = [None, *[REFUSAL] * 8]
        self.steps = [lambda: self.bitcoin.mempool.clear(), *[None] * 7, lambda: self.bitcoin.mine_empty(3),
                      self.confirm]
        self.assertEqual(self.resume()["fee"], TERMS.last_fee)
        # Up to half the vault, and more only for the last block before the refund.
        self.assertEqual(self.offered, [FIRST_FEE, *[FIRST_FEE * 2 ** step for step in range(6)], FEE_LIMIT, FEE_LIMIT,
                                        TERMS.last_fee])

    def test_it_does_not_bid_against_its_own_last_child(self):
        """The last raise before the limit can be too small for the node, which then keeps the child that it has."""
        # 222 vB at this rate cost 24,999 sats.
        self.bitcoin.feerates = {TERMS.disclosure.bitcoin_inclusion_blocks: "0.00112608"}
        self.bitcoin.mine()
        self.submissions = [None, None, *[REFUSAL] * 3]
        self.steps = [self.bitcoin.mine, self.bitcoin.mine, None, None, self.confirm]
        self.assertEqual((self.resume()["fee"], self.offered), (49_998, [24_999, 49_998, *[FEE_LIMIT] * 3]))

    def test_a_refusal_while_the_node_has_the_payout_does_not_raise_the_fee(self):
        self.bitcoin.mine()
        self.submissions = [None, REFUSAL, REFUSAL]
        self.steps = [None, None, None, self.confirm]
        self.assertEqual((self.resume()["fee"], self.offered), (FIRST_FEE, [FIRST_FEE] * 4))

    def test_a_block_with_a_wrong_time_does_not_keep_the_offers_back(self):
        """Its time lies before the offer that it has left out, as if the node had only caught up with it."""
        self.bitcoin.mine()
        self.steps = [*[lambda: self.bitcoin.mine(at=time.time() - 400)] * 3, self.confirm]
        shares = [TERMS.payout_floor(left) for left in (4, 3, 2, 1)]
        self.assertEqual((self.resume()["fee"], self.offered), (shares[-1], shares))

    def test_while_no_block_holds_the_vault_the_fee_stays(self):
        """Nodes take no payout then, and with each block it would double for nothing."""
        self.bitcoin.mine()
        self.steps = [lambda: self.bitcoin.reorganize(2, (), (), ()), *[self.bitcoin.mine] * 4,
                      lambda: self.bitcoin.mine(OUTPOINT["txid"]), self.bitcoin.mine, self.confirm]
        # The block after the one that brings the vault back is the first that leaves the payout out.
        self.assertEqual((self.resume()["fee"], self.offered), (2 * FIRST_FEE, [FIRST_FEE, FIRST_FEE, 2 * FIRST_FEE]))
        self.assertEqual(self.reasons("WAITING"), ["The vault is in no block any more"])

    def test_a_node_that_has_lost_the_vault_does_not_raise_the_fee(self):
        """It crashed and comes back without the last blocks, so it can take neither payout nor refund."""
        self.bitcoin.mine()
        lost = []

        def crash():
            self.bitcoin.mempool.clear()
            lost.extend(self.bitcoin.blocks[-2:])
            del self.bitcoin.blocks[-2:]
        self.steps = [crash, None, None, lambda: self.bitcoin.blocks.extend(lost), self.confirm]
        self.assertEqual((self.resume()["fee"], self.offered), (FIRST_FEE, [FIRST_FEE] * 2))

    def test_the_way_into_a_block_does_not_depend_on_the_zenon_node(self):
        """Without its Zenon node the program does not begin to pay out, and once it has begun, it does not stop."""
        self.bitcoin.mine()
        self.zenon.go_down()
        self.steps = [None, lambda: self.assertEqual(self.bitcoin.sent, []), self.zenon.come_back, self.zenon.go_down,
                      self.bitcoin.mine, lambda: self.bitcoin.mempool.clear(), self.confirm]
        self.assertEqual((self.resume()["status"], self.reasons("WAITING")), ("paid", ["The Zenon node is down"]))
        self.assertEqual(self.fees(), [FIRST_FEE, SECOND_FEE, SECOND_FEE])

    def test_too_late_it_keeps_the_secret(self):
        self.bitcoin.mine_empty(3)
        self.steps = self.reclaim_steps()
        outcome = self.resume()
        self.assertEqual((outcome["status"], outcome["reason"]), ("reclaimed", TOO_LATE))
        self.assertEqual(self.bitcoin.sent, [])
        # A later start of the program has no payout left that it could send.
        self.assertEqual((self.opened["payout"], self.opened["gave_up"]), (None, TOO_LATE))

    def test_after_an_outage_its_node_first_has_to_know_the_latest_blocks(self):
        """The power went before the payout was out. The node starts with the chain of that time, in which there still
        is time for the payout, but the refund is in a block by now."""
        def catch_up():
            self.bitcoin.peers = [{}]
            self.bitcoin.mine_empty(4)
            self.bitcoin.mine("refund-1")
        self.bitcoin.mine()
        self.bitcoin.peers = [{"synced_headers": -1}]
        self.steps = [None, catch_up, self.bitcoin.mine, *self.reclaim_steps()]
        self.assertEqual((self.resume()["reason"], self.bitcoin.sent, self.opened.get("sent")), (REFUNDED, [], None))
        self.assertEqual(self.reasons("WAITING"), ["Too few peers confirm the Bitcoin node's chain", YOUNG_REFUND])

    def test_a_node_that_refuses_the_payout_has_not_spread_the_secret(self):
        self.bitcoin.mine()
        self.submissions = [RegtestError("Bitcoin Core rejected the release package")] * 3
        self.steps = [None, None, lambda: self.bitcoin.mine_empty(2), *self.reclaim_steps()]
        self.assertEqual(self.resume()["reason"], TOO_LATE)
        # The program can still walk away, so it does not pay more to get in.
        self.assertEqual((self.bitcoin.sent, self.offered, self.opened["sent"]), ([], [FIRST_FEE] * 3, None))

    def test_a_crash_while_sending_is_taken_for_a_payout_that_went_out(self):
        """The record says that the program was about to send, and nothing says whether the node got it."""
        # The node did. The program goes on with the fee, whether or not it can see the lock.
        for down in (False, True):
            with self.subTest(down=down):
                self.again()
                self.bitcoin.mine()
                self.bitcoin.mempool.append(PAYOUT_TXID)
                self.zenon.down = down
                self.steps = [None, self.bitcoin.mine, self.confirm]
                self.assertEqual((self.resume(sent=True)["fee"], self.fees()),
                                 (SECOND_FEE, [FIRST_FEE, SECOND_FEE]))
        # It is not in the mempool, and it is too late to send it for the first time. But then the depositor opens the
        # lock, so it knows the secret, and the BTC is due.
        self.again()
        self.bitcoin.mine_empty(3)
        self.steps = [None, self.zenon.vanish, self.confirm]
        self.assertEqual((self.resume(sent=True)["status"], self.reasons("WAITING")), ("paid", [TOO_LATE]))
        self.assertEqual(self.fees(), [TERMS.payout_floor(2)])
        # The depositor never does.
        self.again()
        self.bitcoin.mine_empty(3)
        self.steps = [None, *self.reclaim_steps()]
        self.assertEqual((self.resume(sent=True)["status"], self.bitcoin.sent), ("reclaimed", []))

    def test_an_answer_that_never_came_counts_as_sent(self):
        self.bitcoin.mine()
        self.submissions = [OSError("timed out"), None]
        self.steps = [lambda: self.assertTrue(self.opened["sent"]), self.confirm]
        self.assertEqual(self.resume()["status"], "paid")

    def test_an_opened_lock_makes_the_payout_due_whatever_the_time(self):
        self.bitcoin.mine()
        self.zenon.lock_height -= 100
        self.steps = [lambda: (self.zenon.vanish(), self.zenon.expire(), self.bitcoin.mempool.clear()), None,
                      self.confirm]
        self.assertEqual(self.resume()["status"], "paid")
        self.assertEqual(self.fees(), [FIRST_FEE, FIRST_FEE])

    def test_a_payout_that_fell_out_of_the_mempool_goes_out_again(self):
        for blocks, fee in ((0, FIRST_FEE), (1, SECOND_FEE)):
            with self.subTest(blocks=blocks):
                self.again()
                self.bitcoin.mine()
                self.steps = [lambda: (self.bitcoin.mempool.clear(), self.bitcoin.mine_empty(blocks)), self.confirm]
                self.assertEqual(self.resume()["fee"], fee)
                self.assertEqual(self.fees(), [FIRST_FEE, fee])

    def test_a_refund_that_leaves_the_chain_does_not_end_the_payout(self):
        self.bitcoin.mine()
        # When the refund comes back, its depth counts anew.
        self.steps = [lambda: self.bitcoin.mine("refund-1"), lambda: self.bitcoin.reorganize(1, (), ()),
                      lambda: self.bitcoin.mine("refund-1"),
                      lambda: self.bitcoin.reorganize(1, (), (PAYOUT_TXID,))]
        self.assertEqual((self.resume()["status"], self.reasons("WAITING")), ("paid", [YOUNG_REFUND]))

    def test_a_block_during_the_check_does_not_look_like_a_refund(self):
        """The funding has left the chain, and a block brings it back between the program's two looks."""
        look = self.bitcoin.gettxout
        self.bitcoin.mine()

        def unlucky(*output):
            self.bitcoin.gettxout = look
            self.bitcoin.reorganize(2, ())
            result = look(*output)
            self.bitcoin.mine(OUTPOINT["txid"])
            return result
        self.steps = [lambda: setattr(self.bitcoin, "gettxout", unlucky), None, self.confirm]
        self.assertEqual((self.resume()["status"], self.reasons("WAITING")),
                         ("paid", ["The Bitcoin tip moved during the check"]))

    def test_when_the_refund_wins_the_lock_decides_the_rest(self):
        for opened, status in ((False, "reclaimed"), (True, "lost")):
            with self.subTest(opened=opened):
                self.again()
                self.bitcoin.mine()
                self.steps = [self.zenon.vanish if opened else None, lambda: self.bitcoin.mine("refund-1"),
                              self.bitcoin.mine, *self.reclaim_steps()[:1 if opened else 2]]
                self.assertEqual((self.resume()["status"], self.reasons("WAITING_TO_RECLAIM")), (status, [REFUNDED]))

    def test_a_lock_that_the_chain_dropped_ends_the_swap(self):
        self.steps = [self.zenon.drop_lock, self.zenon.expire]
        outcome = self.resume()
        self.assertEqual((outcome["status"], self.bitcoin.sent), ("never_locked", []))

    def test_it_reclaims_the_lock_that_a_reorganization_has_put_in_the_place_of_its_own(self):
        """The wallet had replaced its first block for the lock, and the longer chain holds that one."""
        self.steps = [lambda: setattr(self.zenon, "ptlc_id", "cf" * 32), self.zenon.expire, None,
                      lambda: self.zenon.advance(30)]
        outcome = self.resume_without("payout")
        self.assertEqual((outcome["status"], outcome["ptlc_id"], self.zenon.closings), ("reclaimed", "cf" * 32, 1))

    def test_an_expired_lock_is_reclaimed_and_the_payout_forgotten(self):
        self.bitcoin.mine()
        self.steps = [None, *self.reclaim_steps()]
        self.assertEqual((self.resume()["status"], self.opened["payout"]), ("reclaimed", None))

    def test_a_reclaim_names_a_payout_that_can_still_win(self):
        """No block has taken it before the lock expired, and the depositor is away."""
        def refund():
            self.bitcoin.mine_empty(3)
            self.bitcoin.mine("refund-1")

        def node_goes_down():
            self.enter(patch.object(self.bitcoin, "gettxout", side_effect=OSError("down")))

        def longer_chain():
            # It lacks the vault, which has no more been spent than before.
            self.bitcoin.reorganize(2, [], [], [])

        def young_refund():
            self.bitcoin.mine("refund-1")
        for before, during, payout in ((None, None, PAYOUT_TXID), (refund, None, None),
                                       (None, node_goes_down, PAYOUT_TXID), (longer_chain, None, PAYOUT_TXID),
                                       (None, young_refund, PAYOUT_TXID)):
            with self.subTest(before=before, during=during):
                self.again()
                self.bitcoin.mine()
                self.steps = [before, self.bitcoin.mine, self.zenon.expire, during, lambda: self.zenon.advance(30)]
                outcome = self.resume()
                self.assertEqual((outcome["status"], outcome.get("payout"), len(self.fees()) > 0),
                                 ("reclaimed", payout, True))

    def test_a_payout_is_named_too_when_the_depositor_opened_the_lock_in_the_last_moment(self):
        """This party had given up when a longer chain showed it that. The BTC can still come."""
        self.steps = [lambda: (self.zenon.expire(), self.zenon.vanish())]
        outcome = self.resume(sent=True, payout=None, gave_up="The payout did not confirm before the lock expired")
        self.assertEqual((outcome["status"], outcome["payout"]), ("lost", PAYOUT_TXID))

    def test_a_payout_that_comes_first_during_the_reclaim_is_named_too(self):
        self.bitcoin.mine()
        self.steps = [None, self.zenon.expire, self.confirm, lambda: self.zenon.advance(30)]
        outcome = self.resume()
        self.assertEqual((outcome["status"], outcome["payout"]), ("reclaimed", PAYOUT_TXID))

    def test_a_lock_that_nobody_opened_in_time_comes_back_beside_the_btc(self):
        """The depositor was away. Only this party can take the ZNN now, and an honest one then owes them. That is so
        when the payout comes late, and also when the operator starts the program again after it has ended."""
        self.bitcoin.mine(PAYOUT_TXID)
        self.assertEqual((self.resume(sent=True, fee=FIRST_FEE)["status"], self.zenon.closings), ("paid", 0))
        self.steps = [lambda: self.zenon.advance(30)]
        self.zenon.expire()
        outcome = self.with_record(self.reopened()).run(resume=True)
        self.assertEqual((outcome["status"], outcome["payout"], self.zenon.closings), ("reclaimed", PAYOUT_TXID, 1))

    def test_after_a_restart_it_goes_on_with_the_same_terms_and_account_only(self):
        self.program(depositor=DEPOSITOR).record.update(outpoint=OUTPOINT)
        config = {"state": str(self.state), "signer": "signer", "listen": ["host", 1],
                  "tls": {"certificate": "", "key": "", "peer": ""}}
        with self.assertRaisesRegex(RegtestError, "The terms have changed since this swap began"):
            Counterparty(config, replace(TERMS, vault_sats=60_000), self.zenon, self.reopened())
        with patch.object(self.zenon, "address", "z1" + "p" * 38), \
                self.assertRaisesRegex(RegtestError, "The Zenon wallet had another account"):
            Counterparty(config, TERMS, self.zenon, self.reopened())

    def test_after_days_away_it_reclaims_the_lock_without_the_blocks_that_its_node_has_pruned(self):
        for spent, reasons in ((False, [TOO_LATE]), (True, [
                "The Bitcoin node has pruned the blocks that show what became of the vault"])):
            with self.subTest(spent=spent):
                self.again()
                self.bitcoin.mine(*["refund-1"] * spent)
                self.bitcoin.mine_empty(600)
                self.bitcoin.pruned = 400
                self.steps = [None, *self.reclaim_steps()]
                outcome = self.resume(sent=True)
                # Nobody can tell what has spent the vault, so it could have been the payout.
                self.assertEqual((outcome["status"], outcome["payout"], self.bitcoin.sent),
                                 ("reclaimed", PAYOUT_TXID, []))
                self.assertEqual(self.reasons("WAITING"), reasons)

    def test_a_block_that_its_node_cannot_show_is_no_refund(self):
        """Nodes write blocks as they arrive, and prune whole files. The funding's block can stay longer."""
        self.bitcoin.mine()
        self.bitcoin.mine(PAYOUT_TXID)
        missing, getblock = self.bitcoin.getbestblockhash(), self.bitcoin.getblock

        def show(block, verbosity):
            if block == missing:
                raise RegtestError("getblock: RPC error -1")
            return getblock(block, verbosity)
        self.bitcoin.getblock = show
        self.zenon.vanish()
        self.steps = [self.bitcoin.mine, None, None]
        with self.assertRaisesRegex(AssertionError, "still waits"):
            self.resume(sent=True, fee=FIRST_FEE)
        self.assertEqual(self.reasons("WAITING"),
                         ["The Bitcoin node has pruned the blocks that show what became of the vault"])

    def test_after_a_crash_while_locking_the_wallet_knows_the_lock(self):
        for down in (False, True):
            with self.subTest(down=down):
                self.again()
                self.zenon.down = down
                self.steps = [*[None, self.zenon.come_back] * down, *self.reclaim_steps()]
                self.assertEqual(self.resume_without("ptlc_id", "payout")["reason"], "The secret was lost in a restart")

    def test_after_a_crash_before_the_lock_there_is_nothing_to_do(self):
        self.assertEqual(self.resume_without("ptlc_id", "payout", "expiry"), {"status": "nothing_locked"})
        # The program had asked for the lock, but the chain holds none.
        self.again()
        self.zenon.drop_lock()
        self.assertEqual(self.resume_without("ptlc_id", "payout"), {"status": "nothing_locked"})

    def test_without_the_payouts_key_it_tells_and_waits_for_a_copy(self):
        """The fee child could not be signed, and the payout would stay out of the blocks."""
        def restore():
            self.assertEqual(self.offered, [])
            self.bitcoin.lacks_keys = False
        self.bitcoin.mine()
        self.bitcoin.lacks_keys = True
        self.steps = [None, restore, self.confirm]
        self.assertEqual(self.resume()["status"], "paid")
        missing = ["The Bitcoin node's wallet counterparty lacks the key of the payout's output"]
        self.assertEqual((self.reasons("KEY_MISSING"), self.reasons("WAITING")), (missing, missing))

    def test_without_the_payouts_key_it_gets_its_znn_back(self):
        self.bitcoin.mine()
        self.bitcoin.lacks_keys = True
        self.steps = [None, *self.reclaim_steps()]
        self.assertEqual((self.resume()["status"], self.offered), ("reclaimed", []))

    def test_without_the_payouts_key_it_still_offers_what_it_has_signed(self):
        self.bitcoin.mine()
        self.bitcoin.lacks_keys = True
        self.steps = [self.bitcoin.mine, self.bitcoin.mine, self.confirm]
        child = {"txid": f"child-{FIRST_FEE}", "fee": FIRST_FEE, "raw": f"raw-child-{FIRST_FEE}", "sent_at": 101,
                 "time": 0}
        self.assertEqual(self.resume(sent=True, children=[child])["fee"], FIRST_FEE)
        self.assertEqual(set(self.offered), {FIRST_FEE})

    def resume_without(self, *names):
        self.zenon.open = True
        fields = {"point": POINT, "funded_at": 101, "expiry": self.zenon.expiry, "ptlc_id": PTLC_ID, "payout": "raw"}
        return self.program(**{name: value for name, value in fields.items() if name not in names}).run(resume=True)


if __name__ == "__main__":
    unittest.main()
