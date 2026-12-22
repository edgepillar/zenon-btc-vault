from dataclasses import replace
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from lane_a.swap import (
    ChainWatch, Patience, SwapRecord, Terms, WalletClosed, WalletUnavailable, ZenonRefusal, ZenonWallet, close_lock,
    compressed_key, hexadecimal, payout_transaction, taproot_script, transaction_id,
)
from regtest import RegtestError
from tests.lane_a_fakes import OUTPOINT, PTLC_ID, TERMS, FakeBitcoin, FakeZenon


class TermsTests(unittest.TestCase):
    def test_both_operators_see_whether_they_read_the_same_terms(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "terms.json"
            fields = {**vars(TERMS), "refund": vars(TERMS.refund), "disclosure": vars(TERMS.disclosure)}
            path.write_text(json.dumps(fields))
            self.assertEqual(Terms.load(path), TERMS)
        self.assertEqual(replace(TERMS).digest(), TERMS.digest())
        changed = [replace(TERMS, znn_amount="1234"), replace(TERMS, lock_seconds=TERMS.lock_seconds + 1),
                   replace(TERMS, refund=replace(TERMS.refund, tolerance=1e-7))]
        self.assertEqual(len({TERMS.digest(), *(terms.digest() for terms in changed)}), 4)

    def test_terms_that_one_party_could_never_accept_are_refused(self):
        # The depositor plans about ten hours for its refund, so a lock of nine hours can never do.
        for changes, reason in (
            ({"lock_seconds": 9 * 60 * 60}, "too short"), ({"lock_seconds": 0}, "positive"),
            ({"feerate": 0}, "positive number"), ({"feerate": float("nan")}, "positive number"),
            ({"feerate": float("inf")}, "positive number"), ({"feerate": "1"}, "positive number"),
            ({"disclosure": replace(TERMS.disclosure, funding_confirmations=4)}, "could not confirm before the refund"),
            ({"disclosure": replace(TERMS.disclosure, bitcoin_wait_seconds=43_000)}, "too short"),
            ({"vault_sats": 2_500}, "too small to pay for its refund"),
        ):
            with self.subTest(changes=changes), self.assertRaisesRegex(RegtestError, reason):
                replace(TERMS, **changes)

    def test_a_feerate_below_one_sat_still_pays_whole_sats(self):
        terms = replace(TERMS, feerate=0.3)
        # 277 and 258 vB at 0.3 sat/vB are 83.1 and 77.4 sats.
        self.assertEqual((terms.first_payout_fee, terms.first_refund_fee), (84, 78))
        self.assertEqual([type(fee) for fee in (terms.first_payout_fee, terms.first_refund_fee)], [int, int])


class PayoutTests(unittest.TestCase):
    def test_the_payout_is_the_one_that_bitcoin_core_builds(self):
        # From `createrawtransaction` of Bitcoin Core 32.1, and its `decoderawtransaction` for the txid.
        script = "512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        unsigned = payout_transaction({"txid": "0123456789abcdef" * 4, "vout": 258}, 1_234_567, script)
        self.assertEqual(unsigned, "0300000001" + "efcdab8967452301" * 4 + "0201000000fdffffff0287d612000000000022" +
                         script + "00000000000000000451024e7300000000")
        self.assertEqual(transaction_id(unsigned), "604fc94689fb357c4c128a11cf9e7a11a33f3754d7d865aede3c7a3fd98e438a")

    def test_a_peers_values_have_one_form(self):
        self.assertEqual(hexadecimal("0a" * 32, 32, "txid"), "0a" * 32)
        for value in ("0A" * 32, "0a" * 31, "0a" * 33, "zz" * 32, " " * 64, None, 5, ["0a" * 32]):
            with self.subTest(value=value), self.assertRaisesRegex(RegtestError, "Invalid txid"):
                hexadecimal(value, 32, "txid")
        for check, value in ((compressed_key, "04" + "0a" * 32), (taproot_script, "0020" + "0a" * 32)):
            with self.subTest(value=value), self.assertRaisesRegex(RegtestError, "Invalid name"):
                check(value, "name")


class SwapRecordTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.state = Path(directory.name)

    def test_a_record_outlives_its_process_and_belongs_to_one(self):
        (self.state / "swap.pid").write_text("a longer line of an earlier process\n")
        record = SwapRecord(self.state, resume=False)
        record.update(point="p", fee=1)
        record.update(fee=None)
        with self.assertRaisesRegex(RegtestError, "Another process"):
            SwapRecord(self.state, resume=True)
        self.assertEqual((self.state / "swap.pid").read_text(), f"{os.getpid()}\n")
        self.assertEqual((self.state / "swap.json").stat().st_mode & 0o777, 0o600)
        record.close()
        with self.assertRaisesRegex(RegtestError, "already holds a swap"):
            SwapRecord(self.state, resume=False)
        # The refused attempt must not keep the directory.
        resumed = SwapRecord(self.state, resume=True)
        self.addCleanup(resumed.close)
        self.assertEqual((resumed["point"], resumed.get("fee"), resumed.get("other")), ("p", None, None))
        self.assertTrue("fee" in resumed and "other" not in resumed)

    def test_a_crash_while_writing_leaves_the_old_record(self):
        record = SwapRecord(self.state, resume=False)
        self.addCleanup(record.close)
        record.update(point="p")
        with patch("lane_a.swap.os.replace", side_effect=OSError), self.assertRaises(OSError):
            record.update(point="q")
        self.assertEqual((record["point"], json.loads((self.state / "swap.json").read_text())), ("p", {"point": "p"}))


# A wallet that has its answers ready, writes each request to a file and ends with the last answer.
WALLET = """
import sys
name, *answers = sys.argv[1:]
print(answers.pop(0), end="", flush=True)
with open(name, "w") as requests:
    while answers:
        print(sys.stdin.readline(), end="", file=requests, flush=True)
        print(answers.pop(0), end="", flush=True)
"""
ACCOUNT = '{"chain_id": 1777, "address": "z1"}\n'


class ZenonWalletTests(unittest.TestCase):
    def wallet(self, *answers, account=ACCOUNT):
        requests = tempfile.NamedTemporaryFile("r")
        self.addCleanup(requests.close)
        self.requests = requests
        wallet = ZenonWallet([sys.executable, "-c", WALLET, requests.name, account, *answers], 1777)
        self.addCleanup(wallet.close)
        return wallet

    def test_one_line_each_way(self):
        wallet = self.wallet('{"timestamp": 7}\n', '{"block": "ab"}\n', '{"ptlc_id": null}\n', '{"amount": "9"}\n')
        self.assertEqual((wallet.address, wallet.timestamp(), wallet.unlock(PTLC_ID, "5e"), wallet.find_lock("7a"),
                          wallet.balance("zts1")), ("z1", 7, "ab", None, 9))
        self.assertEqual([json.loads(line)["op"] for line in self.requests], ["frontier", "unlock", "find_lock", "balance"])

    def test_a_refusal_or_an_outage_is_not_the_end_but_a_cut_line_is(self):
        with self.assertRaisesRegex(ZenonRefusal, "refused reclaim: too early"):
            self.wallet('{"error": "too early"}\n').reclaim(PTLC_ID)
        with self.assertRaisesRegex(WalletUnavailable, "cannot answer reclaim: no node"):
            self.wallet('{"unavailable": "no node"}\n').reclaim(PTLC_ID)
        # The programs wait out an `OSError`.
        self.assertTrue(issubclass(WalletUnavailable, OSError) and not issubclass(WalletClosed, OSError))
        for answers in ((), ('{"timestamp": 7}',), ('{"timestamp": ' + "1" * 9_000 + "}\n",)):
            with self.subTest(answers=len(answers)), self.assertRaises(WalletClosed):
                self.wallet(*answers).timestamp()

    def test_a_wallet_that_does_not_start_or_signs_for_another_chain_is_not_used(self):
        for account, error, reason in (("", WalletClosed, ""),
                                       ('{"chain_id": 1, "address": "z1"}\n', RegtestError, "another chain")):
            with self.subTest(account=account), self.assertRaisesRegex(error, reason), \
                    patch.object(ZenonWallet, "close", autospec=True, side_effect=ZenonWallet.close) as close:
                self.wallet(account=account)
            close.assert_called_once()

    def test_a_wallet_that_has_died_is_noticed(self):
        wallet = self.wallet('{"timestamp": 7}\n')
        wallet.timestamp()
        for _ in range(2):
            with self.assertRaises(WalletClosed):
                wallet.timestamp()


class PatienceTests(unittest.TestCase):
    def test_each_new_reason_is_logged_once(self):
        results = iter([RegtestError("a"), RegtestError("a"), None, OSError(), RegtestError("a"), "done"])

        def step():
            result = next(results)
            if isinstance(result, Exception):
                raise result
            return result
        with patch("lane_a.swap.log") as log, patch("lane_a.swap.time.sleep") as sleep:
            self.assertEqual(Patience("depositor", 3).until(step, (OSError, RegtestError)), "done")
        self.assertEqual([call.kwargs["reason"] for call in log.call_args_list], ["a", "OSError", "a"])
        self.assertEqual([call.args for call in sleep.call_args_list], [(3,)] * 5)

    def test_other_errors_end_the_wait(self):
        with self.assertRaises(KeyError):
            Patience("depositor", 3).until({}.popitem, RegtestError)


class CloseLockTests(unittest.TestCase):
    def test_an_unlock_that_the_chain_drops_is_sent_again(self):
        zenon = FakeZenon()
        zenon.open = True
        # The first unlock is one Momentum short of permanent. The second counts from the first look at which the
        # lock was gone again.
        steps = [lambda: zenon.advance(29), zenon.drop_block, lambda: zenon.advance(1), lambda: zenon.advance(29),
                 lambda: zenon.advance(1)]
        with patch("lane_a.swap.time.sleep", lambda _: steps.pop(0)()):
            block = close_lock(zenon, PTLC_ID, lambda: zenon.unlock(PTLC_ID, "5e"), 31, Patience("depositor", 1))
        self.assertEqual((block, zenon.closings, steps), ("unlock-2", 2, []))


class ChainWatchTests(unittest.TestCase):
    def test_it_follows_a_reorganization(self):
        bitcoin = FakeBitcoin()
        watch = ChainWatch(bitcoin, 101)
        self.assertEqual(watch.find(OUTPOINT["txid"]), (101, bitcoin.getblockhash(101)))
        bitcoin.mine("a")
        bitcoin.mine("b")
        self.assertEqual((watch.find("b"), watch.tip), ((103, bitcoin.getblockhash(103)), 103))
        # The other branch drops the funding too, confirms it lower, and leaves "b" out.
        bitcoin.reorganize(4, (OUTPOINT["txid"], "a"), (), (), ())
        self.assertEqual(watch.find(OUTPOINT["txid"]), (100, bitcoin.getblockhash(100)))
        self.assertEqual((watch.find("a")[0], watch.find("b"), watch.tip), (100, None, 103))
        bitcoin.reorganize(2)
        self.assertEqual((watch.find("a")[0], watch.tip), (100, 101))

    def test_only_a_missing_entry_means_that_nothing_is_pending(self):
        bitcoin = FakeBitcoin()
        bitcoin.mempool.append("a")
        watch = ChainWatch(bitcoin, 101)
        self.assertEqual((watch.pending("a"), watch.pending("b")), (True, False))
        with patch.object(FakeBitcoin, "getmempoolentry", side_effect=RegtestError("getmempoolentry: RPC error -28")), \
                self.assertRaisesRegex(RegtestError, "-28"):
            watch.pending("b")


if __name__ == "__main__":
    unittest.main()
