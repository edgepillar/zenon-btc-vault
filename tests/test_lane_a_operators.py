from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager, nullcontext
from decimal import Decimal
import json
from math import ceil
import os
from pathlib import Path
import signal
import socket
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lane_a.swap import FEE_CHILD_VSIZE, PAYOUT_VSIZE
from lane_a.timing import TAPROOT_DUST_SATS
from regtest import COIN, RegtestError
from tests.lane_a_operators import (
    COINS, TAP, Cable, Purse, claim_ports, rising, run_program, run_programs, run_swap, unplugged,
)
from tests.regtest_lane_a_operators import CROWD, CROWD_FEE, CROWD_FEERATE, PURSE_SATS, Regtest
from tests.signet_lane_a_operators import Signet

ADDRESS, KEY = "tb1purse", "tr(secret)"


class Node:
    """The RPC calls behind a purse with the given coins. It keeps what the purse asked it to sign."""

    def __init__(self, *sats, descriptor="tr(public)#00000000", private=True):
        self.coins = [{"txid": f"{n:064x}", "vout": 1, "amount": Decimal(value) / COIN} for n, value in enumerate(sats)]
        self.info = {"descriptor": descriptor, "checksum": "11111111", "hasprivatekeys": private}

    def call(self, method, *params, timeout=15):
        return getattr(self, method)(*params)

    def getdescriptorinfo(self, key):
        return self.info

    def deriveaddresses(self, descriptor):
        return [ADDRESS]

    def scantxoutset(self, action, objects):
        assert (action, objects) == ("start", [f"addr({ADDRESS})"])
        return {"success": True, "unspents": self.coins}

    def createpsbt(self, inputs, outputs):
        self.inputs = inputs
        self.outputs = {address: round(Decimal(amount) * COIN)
                        for output in outputs for address, amount in output.items()}
        return "psbt"

    def descriptorprocesspsbt(self, psbt, descriptors):
        assert (psbt, descriptors) == ("psbt", [f"{KEY}#11111111"])
        return {"complete": True, "hex": "signed"}

    def sendrawtransaction(self, raw):
        assert raw == "signed"
        return "txid"


@patch("tests.lane_a_operators.note", new=lambda event, **fields: None)
class PurseTests(unittest.TestCase):
    def test_the_rest_comes_back_if_it_is_worth_an_output(self):
        # Two inputs with two and with three outputs have 212 and 255 vB.
        for held, change in ((3_000 + 212, None), (3_000 + 255 + 329, None), (3_000 + 255 + 330, 330)):
            with self.subTest(held=held):
                node = Node(1_000, held - 1_000)
                Purse(node, KEY, 1).pay({"a": 1_000, "b": 2_000})
                self.assertEqual(node.outputs, {"a": 1_000, "b": 2_000, **({ADDRESS: change} if change else {})})
                self.assertEqual(len(node.inputs), 2)

    def test_it_pays_nothing_that_it_cannot_pay_in_full(self):
        node = Node(1_000, 2_211)
        with self.assertRaisesRegex(RegtestError, "lacks 1 sats"):
            Purse(node, KEY, 1).pay({"a": 1_000, "b": 2_000})
        self.assertFalse(hasattr(node, "outputs"))

    def test_the_key_is_a_private_taproot_key(self):
        for node in (Node(private=False), Node(descriptor="wpkh(public)#00000000")):
            with self.subTest(info=node.info), self.assertRaisesRegex(RegtestError, "private Taproot key"):
                Purse(node, KEY, 1)


class FakeParty:
    """A party with BTC in its wallet, unless its program never made the wallet."""

    def __init__(self, name, *, answers=True, wallet=True):
        self.name, self.answers, self.wallets, self.sent = name, answers, [name] * wallet, None
        self.ended = threading.Event()

    def address(self):
        return f"{self.name}'s address"

    def balance(self):
        return COINS["depositor"]

    def end_program(self):
        self.ended.set()

    def call(self, method, *params, wallet=False):
        if not self.answers:
            raise RegtestError("no answer")
        if method == "listwalletdir":
            return {"wallets": [{"name": name, "warnings": []} for name in self.wallets]}
        assert wallet in self.wallets
        if method == "listunspent":
            # Bitcoin Core's `sendall` takes a coin that no block holds yet only by name.
            return [{"txid": "coin", "vout": 1, "confirmations": 0, "safe": False}] if params == (0,) else []
        assert method == "sendall" and params[4] == {"inputs": [{"txid": "coin", "vout": 1}]}
        self.sent = params[0]
        return {"txid": f"{self.name}'s txid"}


@patch("tests.lane_a_operators.note", new=lambda event, **fields: None)
class FailureTests(unittest.TestCase):
    def setUp(self):
        self.zenon = Mock()
        self.network = SimpleNamespace(
            terms=Signet.terms, feerate=1, timeout_seconds=1, poll_seconds=0, stopped=threading.Event(), rpc=Mock(),
            purse=Mock(address=ADDRESS))
        # Like the real one, it ends only when it is told to.
        self.network.run = self.network.stopped.wait

    def swap(self, *parties, error=None):
        outcomes = {"depositor": {"status": "claimed"}, "counterparty": {"status": "paid"}}
        with patch("tests.lane_a_operators.operators", return_value=nullcontext(parties)), \
                patch("tests.lane_a_operators.run_programs", side_effect=error, return_value=outcomes), \
                patch("tests.lane_a_operators.check_bitcoin"):
            run_swap(self.network, None, None, self.zenon, "payout")

    def test_the_coins_go_back_after_a_failure_too(self):
        for error in (None, RegtestError("a program failed")):
            depositor, counterparty = FakeParty("depositor"), FakeParty("counterparty")
            with self.subTest(error=error), \
                    self.assertRaisesRegex(RegtestError, "a program failed") if error else nullcontext():
                self.swap(depositor, counterparty, error=error)
            self.assertEqual((depositor.sent, counterparty.sent), ([ADDRESS], [ADDRESS]))

    def test_a_failure_before_the_counterparty_has_a_wallet_is_reported_as_it_is(self):
        depositor, counterparty = FakeParty("depositor"), FakeParty("counterparty", wallet=False)
        with self.assertRaisesRegex(RegtestError, "a program failed"):
            self.swap(depositor, counterparty, error=RegtestError("a program failed"))
        self.assertEqual((depositor.sent, counterparty.sent), ([ADDRESS], None))

    def test_one_partys_node_cannot_keep_the_other_partys_coins(self):
        counterparty = FakeParty("counterparty")
        with self.assertRaisesRegex(RegtestError, "no answer"):
            self.swap(FakeParty("depositor", answers=False), counterparty)
        self.assertEqual(counterparty.sent, [ADDRESS])

    def programs(self, play, scenario="payout"):
        self.parties = FakeParty("depositor"), FakeParty("counterparty")
        for party in self.parties:
            party.bitcoin = Mock()
        with ThreadPoolExecutor() as pool, \
                patch("tests.lane_a_operators.run_program", side_effect=lambda party, *_: play(party)):
            return run_programs(self.network, pool, self.zenon, scenario, 0, *self.parties)

    def test_the_lock_expires_at_once_when_the_depositor_took_a_refund(self):
        # Also in a scenario that should have paid out: blocks can come too fast for the payout.
        for status, skips in (("claimed", 0), ("refunded", 1)):
            outcomes = {"depositor": {"status": status}, "counterparty": {"status": "any"}}
            with self.subTest(status=status):
                self.assertEqual(self.programs(lambda party: outcomes[party.name]), outcomes)
                self.assertEqual(self.zenon.skip.call_count, skips)

    def test_the_counterparty_does_not_wait_half_a_day_for_the_lock_to_expire(self):
        self.zenon.skip.return_value = False

        def play(party):
            if party.name == "depositor":
                return {"status": "refunded"}
            self.assertTrue(party.ended.wait(30))
            raise RegtestError("The counterparty's program failed")
        with self.assertRaisesRegex(RegtestError, "counterparty's program failed"):
            self.programs(play)

    def test_a_lock_that_nobody_can_skip_expires_while_the_scenario_runs(self):
        self.zenon.skip.return_value = False
        self.network.terms = SimpleNamespace(lock_seconds=30)
        reclaimed = threading.Event()

        def play(party):
            if party.name == "depositor":
                return {"status": "refunded"}
            if not party.bitcoin.cut_power.called:
                return None
            self.assertFalse(party.ended.wait(0.2))
            reclaimed.set()
            return {"status": "reclaimed"}
        outcomes = self.programs(play, "lost_lock")
        self.assertEqual((outcomes["counterparty"], reclaimed.is_set()), ({"status": "reclaimed"}, True))

    def test_the_counterparty_does_not_wait_for_a_depositor_that_failed(self):
        def play(party):
            if party.name == "counterparty":
                self.assertTrue(party.ended.wait(30))
            raise RegtestError(f"The {party.name}'s program failed")
        with self.assertRaisesRegex(RegtestError, "depositor's program failed"):
            self.programs(play)
        self.zenon.skip.assert_called_once()

    def test_a_scenario_whose_kill_did_not_happen_proves_nothing(self):
        with self.assertRaisesRegex(RegtestError, "outlived the scenario's kill"):
            self.programs(lambda party: {"status": "claimed"}, "restarts")


class PortTests(unittest.TestCase):
    def test_swaps_side_by_side_get_different_ports(self):
        with closing(claim_ports()) as ours, closing(claim_ports()) as theirs:
            ports = [next(ports) for _ in range(20) for ports in (ours, theirs)]
        self.assertEqual(len(set(ports)), 40)

    def test_a_port_in_use_is_left_out(self):
        with closing(claim_ports()) as ports:
            first = next(ports)
        with socket.create_server(("127.0.0.1", first)), closing(claim_ports()) as ports:
            self.assertNotIn(first, [next(ports) for _ in range(20)])


# A wallet that answers each request with its kind. It cannot tell yet at the first `lock`.
WALLET = """
import json, sys
print(json.dumps({"address": "z1"}), flush=True)
early = True
for line in sys.stdin:
    op = json.loads(line)["op"]
    print(json.dumps({"unavailable": "busy"} if op == "lock" and early else {"done": op}), flush=True)
    early = early and op != "lock"
"""
# A program that asks for these operations, keeps the answers in a file and prints its outcome.
PROGRAM = """
import json, subprocess, sys
answers, *wallet = sys.argv[1:]
with subprocess.Popen(wallet, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as wallet, \\
        open(answers, "a", encoding="ascii") as kept:
    print(wallet.stdout.readline(), end="", file=kept, flush=True)
    for op in ("frontier", "lock", "lock", "unlock"):
        print(json.dumps({"op": op}), file=wallet.stdin, flush=True)
        print(wallet.stdout.readline(), end="", file=kept, flush=True)
    wallet.stdin.close()
print(json.dumps({"status": "claimed"}))
"""


class TapTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.answers, self.mark = Path(directory.name, "answers"), Path(directory.name, "mark")
        self.party = Mock(install=directory.name, was_killed=self.mark.exists)
        self.party.name = "depositor"

    def run_with_a_tap_at(self, kind, *options, action="kill"):
        self.answers.write_text("", encoding="ascii")
        self.party.program = lambda *_: [
            sys.executable, "-B", "-c", PROGRAM, str(self.answers), sys.executable, "-B", "-c", TAP, action,
            kind, str(self.mark), sys.executable, "-B", "-c", WALLET]
        outcome = run_program(self.party, time.monotonic() + 60, *options)
        return outcome, [json.loads(line) for line in self.answers.read_text(encoding="ascii").splitlines()]

    def test_it_kills_the_program_once_when_the_wallet_has_done_its_work(self):
        account, frontier, busy = {"address": "z1"}, {"done": "frontier"}, {"unavailable": "busy"}
        self.assertEqual(self.run_with_a_tap_at("lock"), (None, [account, frontier, busy]))
        self.assertEqual(self.run_with_a_tap_at("lock", "--resume"), (
            {"status": "claimed"}, [account, frontier, busy, {"done": "lock"}, {"done": "unlock"}]))

    def test_it_holds_one_request_back_until_the_party_is_unplugged(self):
        def unplug():
            while not self.mark.exists():
                time.sleep(0.01)
            time.sleep(0.2)
            self.assertEqual(len(self.answers.read_text(encoding="ascii").splitlines()), 2)
            self.mark.with_name("mark.done").touch()
        with ThreadPoolExecutor() as pool:
            unplugging = pool.submit(unplug)
            outcome, answers = self.run_with_a_tap_at("lock", action="unplug")
            unplugging.result()
        self.assertEqual(outcome, {"status": "claimed"})
        self.assertEqual(answers[2:], [{"unavailable": "busy"}, {"done": "lock"}, {"done": "unlock"}])

    def test_only_the_scenario_may_end_a_program_early(self):
        self.party.program = lambda *_: [sys.executable, "-c", "raise SystemExit(1)"]
        with self.assertRaisesRegex(RegtestError, "depositor's program failed"):
            run_program(self.party, time.monotonic() + 60)
        # Its mark does not excuse the next run.
        self.mark.touch()
        with self.assertRaisesRegex(RegtestError, "depositor's program failed"):
            run_program(self.party, time.monotonic() + 60, "--resume")

    def test_a_program_that_takes_too_long_is_ended(self):
        self.party.program = lambda *_: [
            sys.executable, "-c", "import os, sys, time; print(os.getpid(), file=open(sys.argv[1], 'w'), flush=True);"
            "time.sleep(60)", str(self.answers)]
        self.party.end_program = lambda: os.kill(int(self.answers.read_text(encoding="ascii")), signal.SIGKILL)
        with self.assertRaisesRegex(RegtestError, "depositor's program failed"):
            run_program(self.party, time.monotonic())


@patch("tests.lane_a_operators.note", new=lambda event, **fields: None)
@patch("tests.lane_a_operators.OFFLINE_SECONDS", new=0.01)
class OfflineTests(unittest.TestCase):
    def setUp(self):
        self.steps, self.held, self.free = [], threading.Event(), threading.Event()
        self.party = Mock(is_held=self.held.is_set, let_go=self.let_go, cable=Mock(pulled=self.pulled))
        self.party.name = "depositor"
        self.zenon = Mock(missed=Mock(return_value=6))

    @contextmanager
    def pulled(self):
        self.steps.append("pulled")
        yield
        self.steps.append("back")

    def let_go(self):
        self.steps.append("let go")
        self.free.set()

    def test_the_wallet_signs_when_the_party_is_offline(self):
        with unplugged(self.party, self.zenon):
            self.held.set()
            self.assertTrue(self.free.wait(30))
        self.assertEqual(self.steps, ["pulled", "let go", "back"])

    def test_a_cut_that_did_not_happen_proves_nothing(self):
        with self.assertRaisesRegex(RegtestError, "did not lose its network"), unplugged(self.party, self.zenon):
            pass
        self.zenon.missed.return_value = 3
        with self.assertRaisesRegex(RegtestError, "did not lose its network"), unplugged(self.party, self.zenon):
            self.held.set()
            self.assertTrue(self.free.wait(30))

    def test_the_programs_own_failure_comes_first(self):
        with self.assertRaisesRegex(RegtestError, "program failed"), unplugged(self.party, self.zenon):
            raise RegtestError("The depositor's program failed")

    def test_the_firewall_gets_each_rule_back(self):
        with patch("tests.lane_a_operators.subprocess.run") as run:
            with self.assertRaises(ZeroDivisionError), Cable({"lo": [1, 2], "link": [3]}).pulled():
                raise ZeroDivisionError
        commands = [" ".join(call.args[0]) for call in run.call_args_list]
        added, removed = ([command.partition(f"sudo -n iptables -w {action} ")[2] for command in commands[part]]
                          for action, part in (("-I", slice(8)), ("-D", slice(8, None))))
        self.assertEqual(added, removed)
        self.assertIn("INPUT -i lo -p tcp -m multiport --ports 1,2 -j DROP", added)
        self.assertIn("OUTPUT -o link -p udp -m multiport --ports 3 -j DROP", added)


@patch("tests.regtest_lane_a_operators.note", new=lambda event, **fields: None)
class CrowdTests(unittest.TestCase):
    def test_the_crowd_comes_while_the_payout_waits(self):
        network, mined = Regtest(crowded=True), []
        network.sender = node = Mock()
        network._crowd = [f"{number:064x}" for number in range(2 * CROWD)]

        def call(method, *params):
            if method == "getrawmempool":
                return {str(number): {"fees": {"base": Decimal(fee) / COIN}} for number, fee in enumerate(self.pool)}
            if method == "sendrawtransaction":
                self.pool.append(CROWD_FEE)
            elif method == "generatetodescriptor":
                mined.append(self.pool)
            return len(mined)
        network.rpc = Mock(call=call)
        for self.pool, cuts in (([106], 0), ([0, 56], 1), ([0, 112], 1), ([111], 1)):
            network.mine()
            self.assertEqual(node.cut_power.call_count, cuts)
        crowd = [CROWD_FEE] * CROWD
        self.assertEqual(mined, [[106], [0, 56, *crowd], [0, 112, *crowd], [111]])

    def test_the_payout_outbids_the_crowd_with_twice_the_fee(self):
        first, vsize = Regtest.terms.first_payout_fee, PAYOUT_VSIZE + FEE_CHILD_VSIZE
        self.assertTrue(first / vsize < CROWD_FEERATE < 2 * first / vsize)
        self.assertEqual(Regtest().possible_fees(first), rising(first, Regtest.terms.fee_limit))
        offers = Regtest().possible_payouts()
        self.assertEqual(Regtest(crowded=True).possible_payouts(), [fee for fee in offers if fee >= 2 * first])
        # With two blocks left the payout offers a sixteenth of the vault, and with one a quarter.
        self.assertTrue({first, 2 * first, Regtest.terms.payout_floor(2), Regtest.terms.payout_floor(1)} <= set(offers))


@patch("tests.lane_a_operators.note", new=lambda event, **fields: None)
class AmountTests(unittest.TestCase):
    def test_the_purse_pays_for_a_swap_and_leaves_a_coin(self):
        purse = Purse(Node(*PURSE_SATS), KEY, Signet(None, KEY).feerate)
        self.assertGreaterEqual(purse.rest(purse.coins(), COINS, change=True), TAPROOT_DUST_SATS)

    def test_the_depositors_coin_covers_what_its_program_needs(self):
        # The vault, and its funding with one input and no change, 111 vB at twice the feerate.
        self.assertGreaterEqual(COINS["depositor"], Signet.terms.vault_sats + ceil(111 * 2 * Signet.terms.feerate))

    def test_a_fee_doubles_up_to_its_limit(self):
        self.assertEqual((rising(56, 340), rising(340, 340)), ([56, 112, 224, 340], [340]))

    def test_regtest_rehearses_the_terms_of_signet(self):
        differing = {name for name, value in vars(Signet.terms).items() if value != getattr(Regtest.terms, name)}
        self.assertEqual(differing, {"bitcoin_genesis"})


if __name__ == "__main__":
    unittest.main()
