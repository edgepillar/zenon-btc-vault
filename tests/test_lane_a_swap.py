from dataclasses import replace
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

from lane_a.swap import (
    ChainWatch, KeyMissing, Lookout, OwnNode, Patience, SwapRecord, Terms, WalletClosed, WalletUnavailable, ZenonRefusal,
    ZenonWallet, close_lock, compressed_key, connect, hexadecimal, log, open_wallet, payout_transaction,
    require_in_step, require_key, taproot_script, transaction_id,
)
from lane_a.timing import NotYet
from regtest import RegtestError, RPCError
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
            ({"vault_sats": 659, "feerate": 0.25}, "too small to pay for its refund"),
            # A place for the payout with a child of 1,000 vB costs more than a quarter of the vault.
            ({"vault_sats": 22_219}, "too small for the agreed feerate"),
        ):
            with self.subTest(changes=changes), self.assertRaisesRegex(RegtestError, reason):
                replace(TERMS, **changes)
        self.assertEqual(replace(TERMS, vault_sats=22_220).signing_limit, 5_555)

    def test_a_feerate_below_one_sat_still_pays_whole_sats(self):
        terms = replace(TERMS, feerate=0.3)
        # 222 and 258 vB at 0.3 sat/vB are 66.6 and 77.4 sats.
        self.assertEqual((terms.first_payout_fee, terms.first_refund_fee), (67, 78))
        self.assertEqual([type(fee) for fee in (terms.first_payout_fee, terms.first_refund_fee)], [int, int])


class PayoutTests(unittest.TestCase):
    def test_the_payout_is_the_one_that_bitcoin_core_builds(self):
        # From `createrawtransaction` of Bitcoin Core 32.1, and its `decoderawtransaction` for the txid.
        script = "512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        unsigned = payout_transaction({"txid": "0123456789abcdef" * 4, "vout": 258}, 1_234_567, script)
        self.assertEqual(unsigned, "0300000001" + "efcdab8967452301" * 4 + "0201000000fdffffff0187d612000000000022" +
                         script + "00000000")
        self.assertEqual(transaction_id(unsigned), "61c82a52e6fd7d086b331b7be4ff44364b1531457f0bec910a038bc4970e0862")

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

    def test_a_swap_keeps_its_terms_and_its_account_from_its_first_step_on(self):
        record = SwapRecord(self.state, resume=False)
        record.belongs_to(TERMS, "z1a")
        # Without a first step there is no swap yet, so the next start is free.
        self.assertFalse((self.state / "swap.json").exists())
        record.update(point="p")
        record.close()
        for terms, account, reason in ((replace(TERMS, feerate=4), "z1a", "The terms have changed"),
                                       (TERMS, "z1b", "The Zenon wallet had another account")):
            resumed = SwapRecord(self.state, resume=True)
            with self.assertRaisesRegex(RegtestError, reason):
                resumed.belongs_to(terms, account)
            resumed.close()
        resumed = SwapRecord(self.state, resume=True)
        self.addCleanup(resumed.close)
        resumed.belongs_to(TERMS, "z1a")
        self.assertEqual(resumed["terms"], TERMS.digest())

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
        wallet = self.wallet('{"timestamp": 7}\n', '{"block": "ab"}\n', '{"ptlc_id": null}\n', '{"amount": "9"}\n',
                             '{"available": 5, "unlock": 2}\n')
        self.assertEqual((wallet.address, wallet.timestamp(), wallet.unlock(PTLC_ID, "5e"), wallet.find_lock("7a", 31),
                          wallet.balance("zts1"), wallet.plasma()), ("z1", 7, "ab", None, 9, (5, 2)))
        asked = [json.loads(line) for line in self.requests]
        self.assertEqual([request["op"] for request in asked], ["frontier", "unlock", "find_lock", "balance", "plasma"])
        self.assertEqual(asked[2], {"op": "find_lock", "point": "7a", "confirmations": 31})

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


class LogTests(unittest.TestCase):
    def test_a_full_disk_does_not_end_a_swap(self):
        """The log can be on the disk that holds everything else."""
        errors = Mock(write=Mock(side_effect=OSError(28, "No space left on device")))
        with patch("sys.stderr", errors):
            log("depositor", "WAITING", reason="a")
        errors.write.assert_called()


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

    def test_the_wallet_is_asked_again_for_what_a_longer_chain_has_paid(self):
        zenon = FakeZenon()
        zenon.open = True
        steps = [lambda: setattr(zenon, "block", "another"), lambda: zenon.advance(30)]
        with patch("lane_a.swap.time.sleep", lambda _: steps.pop(0)()):
            block = close_lock(zenon, PTLC_ID, lambda: zenon.unlock(PTLC_ID, "5e"), 31, Patience("depositor", 1))
        self.assertEqual((block, zenon.closings, steps), ("another", 1, []))


class ConnectTests(unittest.TestCase):
    def test_a_node_that_does_not_know_its_two_fee_estimators_is_refused(self):
        """Such a node refuses the question for either of them. The programs would take that for no estimate, and sign
        or pay while a place in a block is dear."""
        for version, refused in ((320_100, None), (330_000, None), (310_200, "older than Bitcoin Core 32.1")):
            with self.subTest(version=version):
                rpc = Mock()
                answers = {"getblockchaininfo": {"initialblockdownload": False}, "getblockhash": TERMS.bitcoin_genesis,
                           "getnetworkinfo": {"version": version}}
                rpc.call.side_effect = lambda method, *_: answers[method]
                with patch("lane_a.swap.OwnNode", return_value=rpc):
                    if refused is None:
                        self.assertIs(connect({"rpc_port": 1, "cookie": "cookie"}, TERMS), rpc)
                    else:
                        with self.assertRaisesRegex(RegtestError, refused):
                            connect({"rpc_port": 1, "cookie": "cookie"}, TERMS)

    def test_it_waits_for_a_node_that_starts_and_refuses_one_on_another_chain(self):
        waits = []
        for genesis, answers, reason in (
            (TERMS.bitcoin_genesis, [OSError("down"), RegtestError("RPC error -28"), True, False], None),
            ("0f" * 32, [False], "follows another chain"), (TERMS.bitcoin_genesis, [True] * 300, "is not ready"),
        ):
            with self.subTest(reason=reason):
                waits.clear()
                chain = Mock(side_effect=[each if isinstance(each, Exception) else {"initialblockdownload": each}
                                          for each in answers])
                rpc = Mock()
                rpc.call.side_effect = lambda method, *asked: {
                    "getblockchaininfo": chain, "getblockhash": lambda: genesis if asked == (0,) else "0e" * 32,
                    "getnetworkinfo": lambda: {"version": 320_100}}[method]()
                with patch("lane_a.swap.OwnNode", return_value=rpc), patch("lane_a.swap.time.sleep", waits.append), \
                        patch("lane_a.swap.time.monotonic", lambda: sum(waits)):
                    if reason is None:
                        self.assertIs(connect({"rpc_port": 1, "cookie": "cookie"}, TERMS), rpc)
                        self.assertEqual(len(waits), 3)
                    else:
                        with self.assertRaisesRegex(RegtestError, reason):
                            connect({"rpc_port": 1, "cookie": "cookie"}, TERMS)
        self.assertEqual(sum(waits), 120)


class LookoutTests(unittest.TestCase):
    def setUp(self):
        self.bitcoin, self.zenon, self.now, self.events = FakeBitcoin(), FakeZenon(), 1_000, []
        self.lookout = Lookout("depositor", self.bitcoin, self.zenon, 1, 120)
        for target, value in (("lane_a.swap.time.monotonic", lambda: self.now), (
                "lane_a.swap.log", lambda party, event, **fields: self.events.append((event, *fields.values())))):
            patching = patch(target, value)
            patching.start()
            self.addCleanup(patching.stop)

    def looks(self, seconds):
        """A look every five seconds for so long."""
        for _ in range(seconds // 5):
            self.now += 5
            self.lookout.look()

    def test_it_tells_of_nodes_that_have_lost_their_networks(self):
        peers, self.bitcoin.peers = self.bitcoin.peers, []
        reason = "Too few peers confirm the Bitcoin node's chain"
        self.looks(600)
        self.assertEqual(self.events, [])
        with patch.object(self.bitcoin, "getpeerinfo", wraps=self.bitcoin.getpeerinfo) as asked:
            self.looks(7_200)
        self.assertEqual(self.events, [("NODES_ALONE", reason)])
        # It looks once a minute, and not each time that the program does.
        self.assertIn(asked.call_count, range(100, 121))
        self.bitcoin.peers = peers
        self.looks(120)
        self.assertEqual(self.events, [("NODES_ALONE", reason), ("NODES_BACK",)])
        # A Zenon node that is down, or whose chain stands.
        self.events.clear()
        self.zenon.go_down()
        self.looks(900)
        self.assertEqual(self.events, [("NODES_ALONE", "The Zenon node is down")])
        self.zenon.come_back()
        self.zenon.start -= 1_000
        self.looks(900)
        self.assertEqual(len(self.events), 1)

    def test_what_passes_soon_or_has_a_line_of_its_own_is_no_news(self):
        peers = self.bitcoin.peers
        for _ in range(5):
            self.bitcoin.peers = []
            self.looks(500)
            self.bitcoin.peers = peers
            self.looks(100)
        with patch.object(self.bitcoin, "getpeerinfo", side_effect=OSError("down")):
            self.looks(7_200)
        self.assertEqual(self.events, [])


class OpenWalletTests(unittest.TestCase):
    def test_a_wallet_that_somebody_opens_meanwhile_is_open(self):
        for opened in (True, False):
            with self.subTest(opened=opened):
                rpc, lists = Mock(), iter(([], ["depositor"] if opened else []))
                rpc.call.side_effect = lambda method, *_: {
                    "listwallets": lambda: next(lists), "listwalletdir": lambda: {"wallets": [{"name": "depositor"}]},
                    "loadwallet": Mock(side_effect=RPCError("loadwallet", -35 if opened else -4))}[method]()
                if opened:
                    open_wallet(rpc, "depositor")
                else:
                    with self.assertRaisesRegex(RegtestError, "-4"):
                        open_wallet(rpc, "depositor")

    def test_the_node_opens_the_wallet_at_each_start_from_then_on(self):
        for present, known, blank, opened in (
            (["depositor"], ["depositor"], False, None), ([], ["other", "depositor"], False, ("loadwallet", True)),
            ([], ["other"], False, ("createwallet", False, False, None, None, None, True)),
            (["other"], [], True, ("createwallet", False, True, None, None, None, True)),
        ):
            with self.subTest(present=present, known=known):
                rpc = Mock()
                answers = {"listwallets": present, "listwalletdir": {"wallets": [{"name": name} for name in known]}}
                rpc.call.side_effect = lambda method, *_: answers.get(method)
                open_wallet(rpc, "depositor", blank=blank)
                calls = [call.args for call in rpc.call.call_args_list if call.args[0] not in answers]
                self.assertEqual(calls, [] if opened is None else [(opened[0], "depositor", *opened[1:])])

    def test_a_wallet_with_keys_of_the_swap_is_not_made_again(self):
        """An empty one would take the name from the copy. Until that is there, the program says what is missing."""
        asked = []

        class Node:
            def call(self, method, *_, wallet=False):
                asked.append(method)
                if wallet:
                    raise RegtestError(f"{method}: RPC error -18")
                return {"listwallets": [], "listwalletdir": {"wallets": []}}[method]
        open_wallet(Node(), "depositor-refund", blank=True, make=False)
        self.assertEqual(asked, ["listwallets", "listwalletdir"])
        with self.assertRaisesRegex(KeyMissing, "lacks the wallet depositor-refund with the key of the refund"):
            require_key(Node(), "depositor-refund", "the-vault", "the refund")
        node = Mock()
        node.call.side_effect = RegtestError("getaddressinfo: RPC error -5")
        with self.assertRaisesRegex(RegtestError, "RPC error -5"):
            require_key(node, "depositor-refund", "the-vault", "this vault's refund")


class OwnNodeTests(unittest.TestCase):
    def test_a_node_that_restarts_counts_as_down(self):
        answers = []

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                self.rfile.read(int(self.headers["Content-Length"]))
                status, body = answers.pop(0)
                self.send_response(status)
                self.send_header("Content-Length", "100")
                self.end_headers()
                self.wfile.write(body.encode())

            def log_message(self, *_):
                pass

        with HTTPServer(("127.0.0.1", 0), Handler) as server, tempfile.TemporaryDirectory() as directory:
            threading.Thread(target=server.serve_forever, daemon=True).start()
            self.addCleanup(server.shutdown)
            cookie = Path(directory) / ".cookie"
            node = OwnNode(server.server_port, cookie)
            # It has not written its cookie yet.
            with self.assertRaises(OSError):
                node.call("getblockcount")
            cookie.write_text("user:password", encoding="ascii")
            for status, body, error in (
                (401, "", OSError), (503, "", OSError), (200, '{"error": {"code": -28}}', OSError),
                (200, '{"result": [1, 2', OSError), (500, "", RegtestError),
                (200, '{"error": {"code": -5}}', RegtestError),
            ):
                with self.subTest(status=status, body=body), self.assertRaises(error):
                    answers.append((status, body))
                    node.call("getblockcount")
            answers.append((200, '{"result": 7}'))
            self.assertEqual(node.call("getblockcount"), 7)
            # The same holds for several calls in one request, where each has an answer of its own.
            for status, body, error in (
                (401, "", OSError), (200, '[{"result": 7}, {"error": {"code": -28}}]', OSError),
                (200, '[{"result": 7}, {"res', OSError), (200, '[{"result": 7}]', RegtestError),
                (200, '{"error": {"code": -32600}}', RegtestError),
            ):
                with self.subTest(status=status, body=body), self.assertRaises(error):
                    answers.append((status, body))
                    node.batch(("getblockcount",), ("getblockhash", 7))
            answers.append((200, '[{"error": {"code": -8}}, {"result": 7}]'))
            refused, known = node.batch(("getblockhash", 9), ("getblockcount",))
            self.assertEqual((str(refused), known), ("getblockhash: RPC error -8", 7))
            server.shutdown()

    def test_a_wallet_that_the_node_has_not_opened_is_opened_first(self):
        opened, calls = set(), []

        def answer(_, method, *params, wallet=False):
            calls.append(method)
            if method == "loadwallet":
                if params[0] in opened or params[0] == "missing":
                    raise RegtestError("loadwallet: RPC error -35")
                opened.add(params[0])
            elif wallet and wallet not in opened:
                raise RegtestError(f"{method}: RPC error -18")
            elif method == "broken":
                raise RegtestError("broken: RPC error -4")
            return method
        node = OwnNode(1, None)
        with patch("lane_a.swap.BitcoinRPC.call", answer):
            for _ in range(2):
                self.assertEqual(node.call("getnewaddress", wallet="depositor"), "getnewaddress")
            self.assertEqual(calls, ["getnewaddress", "loadwallet", "getnewaddress", "getnewaddress"])
            for method, wallet, reason in (("getnewaddress", "missing", "-18"), ("broken", "depositor", "-4")):
                with self.subTest(method=method), self.assertRaisesRegex(RegtestError, reason):
                    node.call(method, wallet=wallet)
            # Another refusal is final, and the node is not asked twice.
            self.assertEqual(calls.count("broken"), 1)

    def test_peers_that_it_chose_have_to_know_its_chain(self):
        def check(*peers, wanted=1, missing=0):
            bitcoin = FakeBitcoin()
            bitcoin.peers, bitcoin.missing = peers, missing
            require_in_step(bitcoin, wanted)
        new, silent, stranger = {"synced_headers": -1}, {"lastrecv": time.time() - 600}, {"inbound": True}
        check({})
        check(new, {}, silent, stranger, {}, wanted=2)
        # This one got the last blocks from the node, and another one is far behind itself.
        check({"synced_headers": 95})
        for peers, wanted in (((), 1), ((new,), 1), ((silent,), 1), ((stranger,), 1), (({"synced_headers": 94},), 1),
                              (({}, new, silent, stranger), 2)):
            with self.subTest(peers=peers), self.assertRaisesRegex(NotYet, "Too few peers"):
                check(*peers, wanted=wanted)
        # Most peers decide what the latest block is. One of them, or a stranger, can show a header without a block.
        longer = {"synced_headers": 102}
        check(longer, {}, {}, wanted=2)
        check({**stranger, **longer}, {**stranger, **longer}, {})
        for peers, missing in ((({}, {}), 1), ((longer,), 0), ((longer, {}), 0), ((longer, longer, {}, new, silent), 0)):
            with self.subTest(peers=peers, missing=missing), self.assertRaisesRegex(NotYet, "lacks the latest blocks"):
                check(*peers, missing=missing)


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

    def test_the_chain_can_change_while_it_reads(self):
        bitcoin = FakeBitcoin()
        bitcoin.mine("a")
        watch = ChainWatch(bitcoin, 101)
        self.assertEqual(watch.find("a")[0], 102)
        count = bitcoin.getblockcount

        def change():
            bitcoin.getblockcount = count
            bitcoin.reorganize(1, ("b",), ("a",))
            return count()
        bitcoin.getblockcount = change
        self.assertEqual((watch.find("a")[0], watch.find("b")[0], watch.tip), (103, 102, 103))

    def test_a_node_that_crashed_gets_its_last_block_again(self):
        bitcoin = FakeBitcoin()
        bitcoin.mine("a")
        watch = ChainWatch(bitcoin, 101)
        self.assertEqual(watch.find("a")[0], 102)
        restore = bitcoin.crash()
        self.assertEqual((watch.find("a"), watch.tip), (None, 101))
        restore()
        self.assertEqual((watch.find("a")[0], watch.tip), (102, 102))
        with patch.object(FakeBitcoin, "getblockheader", side_effect=RegtestError("getblockheader: RPC error -1")), \
                self.assertRaisesRegex(RegtestError, "-1"):
            watch.find("a")

    def test_a_pruned_node_can_tell_nothing_about_a_spent_vault(self):
        bitcoin = FakeBitcoin()
        bitcoin.mine("a")
        bitcoin.mine("b")
        bitcoin.pruned = 103
        watch = ChainWatch(bitcoin, 101)
        self.assertEqual((watch.find("a"), watch.find("b")[0], watch.tip), (None, 103, 103))
        self.assertTrue(watch.left_out({"sent_at": 102, "time": time.time() - 60}))
        with self.assertRaisesRegex(NotYet, "has pruned the blocks"):
            watch.require_every_block()
        ChainWatch(FakeBitcoin(), 101).require_every_block()
        with patch.object(FakeBitcoin, "getblock", side_effect=RegtestError("getblock: RPC error -5")), \
                self.assertRaisesRegex(RegtestError, "-5"):
            ChainWatch(bitcoin, 101).find("a")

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
