import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from regtest import RegtestError
from tests.lane_a_counterparty import Operator
from tests.lane_a_zenon_daemons import (
    PILLAR_CONTRACT, PLASMA_CONTRACT, PTLC_CONTRACT, PTLC_SPORK, QSR, WALLET_QSR, ZNN, Daemon, ZenonDaemons, genesis,
)
from tests.regtest_lane_a_operators import Regtest

PILLAR, DEPOSITOR, COUNTERPARTY = "z1pillar", "z1depositor", "z1counterparty"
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


class GenesisTests(unittest.TestCase):
    def setUp(self):
        start = genesis(1777, PILLAR, {DEPOSITOR: 0, COUNTERPARTY: 12_345})
        self.start = start
        self.held = {block["Address"]: block["BalanceList"] for block in start["GenesisBlocks"]}

    def test_the_accounts_hold_what_the_tokens_the_pillar_and_the_plasma_need(self):
        # A daemon refuses to start otherwise.
        for token in self.start["TokenConfig"]["Tokens"]:
            held = sum(balances.get(token["TokenStandard"], 0) for balances in self.held.values())
            self.assertEqual(token["TotalSupply"], held)
        fused = {fusion["beneficiaryAddress"]: fusion["Amount"] for fusion in self.start["PlasmaConfig"]["Fusions"]}
        self.assertEqual(self.held[PLASMA_CONTRACT], {QSR: sum(fused.values())})
        self.assertEqual(self.held[PILLAR_CONTRACT], {ZNN: self.start["PillarConfig"]["Pillars"][0]["Amount"]})
        self.assertEqual((fused[DEPOSITOR], fused[COUNTERPARTY]), (WALLET_QSR, WALLET_QSR))

    def test_the_parties_start_with_what_the_swap_needs_and_no_more(self):
        self.assertEqual(self.held[COUNTERPARTY], {ZNN: 12_345})
        self.assertNotIn(DEPOSITOR, self.held)
        spork, = self.start["SporkConfig"]["Sporks"]
        self.assertEqual((spork["Id"], spork["Activated"]), (PTLC_SPORK, True))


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


class OutcomeTests(unittest.TestCase):
    def finish(self, balances, *, address=PTLC_CONTRACT, confirmed=True):
        zenon = ZenonDaemons(None, None)
        zenon._funds = {"depositor": (DEPOSITOR, 0), "counterparty": (COUNTERPARTY, 12_345)}

        def ask(method, asked):
            if method == "ledger.getAccountBlockByHash":
                self.assertEqual(asked, "unlock")
                return {"address": address, "confirmationDetail": {"momentumHeight": 50} if confirmed else None}
            self.assertEqual(method, "ledger.getAccountInfoByAddress")
            return {"balanceInfoMap": {ZNN: {"balance": balances[asked]}} if asked in balances else {}}
        zenon._network = Mock(ask=ask)
        with patch("tests.lane_a_zenon_daemons.note"):
            zenon.finish({"depositor": {"zenon_unlock": "unlock"}})

    def test_the_znn_has_moved_by_a_confirmed_unlock(self):
        moved = {DEPOSITOR: "12345"}
        self.finish(moved)
        self.finish({**moved, COUNTERPARTY: "0"})
        for balances in ({}, {DEPOSITOR: "12344"}, {**moved, COUNTERPARTY: "1"}, {**moved, PTLC_CONTRACT: "1"}):
            with self.subTest(balances=balances), self.assertRaisesRegex(RegtestError, "not where the outcome says"):
                self.finish(balances)
        for options in ({"address": DEPOSITOR}, {"confirmed": False}):
            with self.subTest(options=options), self.assertRaisesRegex(RegtestError, "lacks the unlock"):
                self.finish(moved, **options)


class BlockTests(unittest.TestCase):
    def test_blocks_confirm_each_transaction_twice_and_then_wait(self):
        pools = [["a"], [], [], [], ["b"], ["c"], [], []]
        for real_momentums, mined in ((True, [0, 1, 4, 5, 6]), (False, list(range(8)))):
            with self.subTest(real_momentums=real_momentums):
                network, turns, blocks = Regtest(delay_first_fee=False, real_momentums=real_momentums), iter(pools), []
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
