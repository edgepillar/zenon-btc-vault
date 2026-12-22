from dataclasses import replace
import os
from pathlib import Path
import re
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lane_a.private_zenon import PTLC_CONTRACT, ZNN
from regtest import RegtestError
from regtest_taproot import REFUND_DELAY
from tests.lane_a_counterparty import ROOT, Operator
from tests.lane_a_operators import RECLAIMED, SCENARIOS
from tests.lane_a_zenon_daemons import Daemon, ZenonDaemons, zenon_network
from tests.regtest_lane_a_operators import Regtest
from tests.signet_lane_a_operators import MODES

DEPOSITOR, COUNTERPARTY = "z1depositor", "z1counterparty"
# A daemon that is at height 1, answers each other call with its process id, and refuses one.
DAEMON = """
import http.server, json, os, sys
config = json.load(open(sys.argv[2]))
class Rpc(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        method = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["method"]
        answer = {"error": {}} if method == "refused" else {
            "result": {"height": 1} if method == "ledger.getFrontierMomentum" else os.getpid()}
        self.send_response(200)
        self.end_headers()
        self.wfile.write(json.dumps(answer).encode())
    def log_message(self, *_):
        pass
http.server.HTTPServer((config["RPC"]["HTTPHost"], config["RPC"]["HTTPPort"]), Rpc).serve_forever()
"""


class DaemonTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        program = Path(directory.name, "znnd")
        program.write_text(f"#!/bin/sh\nexec '{sys.executable}' -B -c '{DAEMON}' \"$@\"\n", encoding="ascii")
        program.chmod(0o700)
        self.operator = Operator(directory.name)
        self.daemon = Daemon("depositor", self.operator, (), program, {}, seeders=["enode://a@10.77.0.1:1"])

    def test_it_starts_again_after_an_abrupt_end(self):
        self.daemon.start()
        self.addCleanup(lambda: self.daemon.stop())
        self.daemon.wait_for(1)
        first = self.daemon.ask("any")
        self.daemon.stop("KILL")
        with self.assertRaises(RegtestError):
            self.daemon.ask("any")
        self.daemon.start()
        self.daemon.wait_for(1)
        self.assertNotEqual(self.daemon.ask("any"), first)

    def test_a_refusal_is_an_error(self):
        self.daemon.start()
        self.addCleanup(self.daemon.stop)
        self.daemon.wait_for(1)
        with self.assertRaisesRegex(RegtestError, "did not answer refused"):
            self.daemon.ask("refused")

    def test_nobody_waits_for_a_daemon_that_has_ended(self):
        with patch.object(self.daemon, "_command", ["false"]):
            self.daemon.start()
        with self.assertRaisesRegex(RegtestError, "has ended"):
            self.daemon.wait_for(1)

    def test_only_its_operator_can_read_the_configuration(self):
        # The pillar's has a password.
        self.assertEqual(os.stat(self.operator.home / "znnd.json").st_mode & 0o77, 0)


class ScenarioTests(unittest.TestCase):
    """A swap without a payout waits for the lock to expire, and no daemon can skip that time."""

    def test_the_daemons_need_a_short_lock_for_a_swap_without_a_payout(self):
        short = Regtest(real_momentums=True, short_lock=True).terms
        for scenario in SCENARIOS:
            with self.subTest(scenario=scenario):
                if scenario == "offline":
                    with self.assertRaisesRegex(RegtestError, "none can be offline"):
                        zenon_network("wallet", None, scenario, Regtest.terms)
                else:
                    self.assertIsNone(zenon_network("wallet", None, scenario, Regtest.terms).daemon)
                if scenario in RECLAIMED:
                    with self.assertRaisesRegex(RegtestError, "until this lock expires"):
                        zenon_network("wallet", "znnd", scenario, Regtest.terms)
                self.assertEqual(zenon_network("wallet", "znnd", scenario, short).daemon, "znnd")

    def test_the_short_lock_outlasts_its_confirmations_and_the_refund(self):
        # The depositor signs once 31 Momentums have confirmed the lock. By then the funding has two confirmations.
        terms = Regtest(real_momentums=True, short_lock=True).terms
        self.assertGreater(terms.lock_seconds - 10 * (terms.refund.lock_confirmations + 3),
                           terms.refund.seconds(REFUND_DELAY - 1))
        kept = {"lock_seconds": Regtest.terms.lock_seconds, "refund": Regtest.terms.refund,
                "disclosure": Regtest.terms.disclosure}
        self.assertEqual(replace(terms, **kept), Regtest.terms)

    def test_the_signet_workflow_runs_each_scenario_on_the_network_that_it_needs(self):
        workflow = (ROOT / ".github" / "workflows" / "lane-a-signet.yml").read_text(encoding="utf-8")
        self.assertIn(f"options: [{', '.join(MODES)}]\n", workflow)
        steps = workflow.split("\n      - ")
        for command, scenarios in (("--zenon-daemon", {*MODES} - {"check", *RECLAIMED}), ("go test", RECLAIMED)):
            with self.subTest(command=command):
                step, = (step for step in steps if command in step.partition("run:")[2])
                self.assertEqual(set(re.findall(r"inputs\.mode == '(\w+)'", step)), set(scenarios))


class OutcomeTests(unittest.TestCase):
    def finish(self, balances, *, address=PTLC_CONTRACT, confirmed=True, reclaimed=False):
        zenon = ZenonDaemons(None, None)
        zenon._funds = {"depositor": (DEPOSITOR, 0), "counterparty": (COUNTERPARTY, 12_345)}

        def ask(method, asked):
            if method == "ledger.getAccountBlockByHash":
                self.assertEqual(asked, "reclaim" if reclaimed else "unlock")
                return {"address": address, "confirmationDetail": {"momentumHeight": 50} if confirmed else None}
            self.assertEqual(method, "ledger.getAccountInfoByAddress")
            return {"balanceInfoMap": {ZNN: {"balance": balances[asked]}} if asked in balances else {}}
        zenon._network = Mock(ask=ask)
        with patch("tests.lane_a_zenon_daemons.note"):
            zenon.finish({"depositor": {"zenon_unlock": "unlock"}, "counterparty": {"status": "paid"}}
                         if not reclaimed else
                         {"depositor": {}, "counterparty": {"status": "reclaimed", "zenon_reclaim": "reclaim"}})

    def test_the_znn_has_moved_by_a_confirmed_unlock(self):
        moved = {DEPOSITOR: "12345"}
        self.finish(moved)
        self.finish({**moved, COUNTERPARTY: "0"})
        for balances in ({}, {DEPOSITOR: "12344"}, {**moved, COUNTERPARTY: "1"}, {**moved, PTLC_CONTRACT: "1"}):
            with self.subTest(balances=balances), self.assertRaisesRegex(RegtestError, "not where the outcome says"):
                self.finish(balances)
        for options in ({"address": DEPOSITOR}, {"confirmed": False}):
            with self.subTest(options=options), self.assertRaisesRegex(RegtestError, "has the lock open"):
                self.finish(moved, **options)

    def test_the_znn_is_back_after_a_confirmed_reclaim(self):
        self.finish({COUNTERPARTY: "12345"}, reclaimed=True)
        for balances in ({DEPOSITOR: "12345"}, {PTLC_CONTRACT: "12345"}, {}):
            with self.subTest(balances=balances), self.assertRaisesRegex(RegtestError, "not where the outcome says"):
                self.finish(balances, reclaimed=True)


class BlockTests(unittest.TestCase):
    def test_blocks_confirm_each_transaction_twice_and_then_wait(self):
        pools = [["a"], [], [], [], ["b"], ["c"], [], []]
        for real_momentums, hurried, mined in ((True, False, [0, 1, 4, 5, 6]), (True, True, list(range(8))),
                                               (False, False, list(range(8)))):
            with self.subTest(real_momentums=real_momentums, hurried=hurried):
                network, turns, blocks = Regtest(real_momentums=real_momentums), iter(pools), []
                network.hurried = hurried
                network.rpc = Mock(call=lambda method: self.pool)

                def wait(_):
                    self.pool = next(turns, None)
                    return self.pool is None
                network.stopped = SimpleNamespace(wait=wait)
                network.mine = lambda: blocks.append(self.pool)
                network.run()
                self.assertEqual(blocks, [pools[turn] for turn in mined])


if __name__ == "__main__":
    unittest.main()
