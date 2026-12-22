"""Checks that the guide for two machines and its files still fit the programs."""

from dataclasses import replace
from importlib.util import find_spec
import json
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest

from lane_a import counterparty, depositor
from lane_a.private_zenon import PILLAR_CONTRACT, PLASMA_CONTRACT, PTLC_SPORK, QSR, WALLET_QSR, ZNN, genesis
from lane_a.swap import Terms
from signet_node import SIGNET_GENESIS
from tests.lane_a_counterparty import ROOT, Operator
from tests.lane_a_operators import Party, agreed_terms
from tests.lane_a_zenon_daemons import Daemon
from tests.regtest_lane_a_operators import Regtest

PILLAR, DEPOSITOR, COUNTERPARTY = "z1pillar", "z1depositor", "z1counterparty"
GUIDE = (ROOT / "docs/lane-a-two-machines.md").read_text(encoding="utf-8")
TERMS, PILLAR_NODE, PARTY_NODE, CONFIG = (json.loads(block) for block in re.findall(r"```json\n(.*?)```", GUIDE, re.S))
PROGRAMS = [Path(module.__file__).read_text(encoding="utf-8") for module in (depositor, counterparty)]


def names(settings):
    """The names in a file of settings, without their values."""
    return {name: names(value) for name, value in settings.items()} if isinstance(settings, dict) else None


class GenesisTests(unittest.TestCase):
    def setUp(self):
        self.read(genesis(1777, PILLAR, {DEPOSITOR: 0, COUNTERPARTY: 12_345}))

    def read(self, start):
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

    def test_the_guides_command_writes_it_for_the_terms(self):
        command, = re.findall(r"python3 (-B -m lane_a\.private_zenon .*?) > ", GUIDE, re.S)
        with tempfile.TemporaryDirectory() as directory:
            def write(*accounts, **changes):
                Path(directory, "terms.json").write_text(json.dumps({**TERMS, **changes}), encoding="ascii")
                given = iter(accounts)
                options = [next(given) if option == "z1…" else option.replace("~/lane-a", directory)
                           for option in shlex.split(command.replace("\\\n", " "))]
                return subprocess.run([sys.executable, *options], cwd=ROOT, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE, text=True, timeout=30)
            self.read(json.loads(write(PILLAR, DEPOSITOR, COUNTERPARTY).stdout))
            self.assertEqual((self.start["ChainIdentifier"], self.start["SporkAddress"]), (1777, PILLAR))
            self.assertEqual(self.held[COUNTERPARTY], {ZNN: int(TERMS["znn_amount"])})
            for refused, reason in ((write(PILLAR, PILLAR, COUNTERPARTY), "need an account each"),
                                    (write(PILLAR, DEPOSITOR, COUNTERPARTY, znn_token=QSR), "no other token than ZNN"),
                                    (write(PILLAR, DEPOSITOR, COUNTERPARTY, lock_seconds=60), "lock is too short")):
                self.assertEqual((refused.returncode, refused.stdout), (2, ""))
                self.assertIn(reason, refused.stderr)


class GuideTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)

    def written(self, operator, name):
        return names(json.loads(operator.read(name)))

    def test_the_terms_are_those_of_the_pilots_but_for_the_amounts_and_the_fee(self):
        path = self.directory / "terms.json"
        path.write_text(json.dumps(TERMS), encoding="ascii")
        self.assertEqual(Terms.load(path), replace(
            agreed_terms(SIGNET_GENESIS), vault_sats=5_000, znn_amount="100000000", feerate=1))

    def test_a_program_names_the_file_that_is_missing(self):
        home = self.directory / "lane-a"
        home.mkdir()
        (home / "terms.json").write_text(json.dumps(TERMS), encoding="ascii")
        (home / "config.json").write_text(json.dumps(CONFIG).replace("/home/operator", str(self.directory)),
                                          encoding="ascii")
        for missing in ("state/swap.pid", "bin/lane-a-wallet"):
            for program in ("depositor", "counterparty"):
                ended = subprocess.run([sys.executable, "-B", "-m", f"lane_a.{program}", "--config",
                                        str(home / "config.json")], cwd=ROOT, stdout=subprocess.PIPE,
                                       stderr=subprocess.PIPE, text=True, timeout=30)
                self.assertEqual((ended.returncode, ended.stdout), (1, ""))
                self.assertIn(f"{program} failed: FileNotFoundError", ended.stderr)
                self.assertIn(str(home / missing), ended.stderr)
            (home / "state").mkdir(mode=0o700, exist_ok=True)

    @unittest.skipUnless(shutil.which("openssl"), "needs openssl")
    def test_the_configuration_has_the_settings_of_the_recorded_swaps(self):
        parties = [Party(name, Operator(self.directory), (), ROOT, "signer", "wallet")
                   for name in ("depositor", "counterparty")]
        listen = json.loads("{" + re.search(r"`(\"listen\": \[.*?\])`", GUIDE).group(1) + "}")
        guides = [CONFIG, {**{name: value for name, value in CONFIG.items() if name != "peer"}, **listen}]
        optional = dict.fromkeys(("poll_seconds", "bitcoin_peers"))
        for party, other, guide, role in zip(parties, parties[::-1], guides, ("peer", "listen")):
            party.bitcoin = SimpleNamespace(rpc_port=1, cookie="cookie")
            party.configure(Regtest(delay_first_fee=False), other, zenon_wallet=["wallet"], **{role: ["127.0.0.1", 1]})
            self.assertEqual(self.written(party.operator, "config.json"), {**names(guide), **optional}, party.name)

    def test_the_nodes_have_the_settings_of_the_recorded_swaps(self):
        party, pillar = Operator(self.directory), Operator(self.directory)
        Daemon("depositor", party, (), "znnd", {}, seeders=["enode://a@203.0.113.7:1"])
        Daemon("network", pillar, (), "znnd", {}, Producer=PILLAR_NODE["Producer"])
        self.assertEqual(self.written(party, "znnd.json"), names(PARTY_NODE))
        self.assertEqual(self.written(pillar, "znnd.json"), names(PILLAR_NODE))
        for port in ("HTTPPort", "ListenPort"):
            section = "RPC" if port == "HTTPPort" else "Net"
            self.assertNotEqual(PARTY_NODE[section][port], PILLAR_NODE[section][port])

    def test_the_wallet_has_the_options_and_finds_the_partys_node(self):
        source = (ROOT / "research/lane-a-ptlc/wallet/main.go").read_text(encoding="utf-8")
        options = set(re.findall(r'flag\.\w+\("([\w-]+)"', source))
        _, *given = CONFIG["zenon_wallet"]
        settings = dict(zip(given[::2], given[1::2]))
        self.assertLessEqual({name.lstrip("-") for name in settings} | {"create"}, options)
        self.assertEqual(settings["-rpc"], f"http://127.0.0.1:{PARTY_NODE['RPC']['HTTPPort']}")
        self.assertEqual(settings["-chain"], str(TERMS["zenon_chain_id"]))

    def test_the_optional_settings_have_the_defaults_of_the_programs(self):
        listed = dict(re.findall(r"^\| `(\w+)` \| (\d+) \|", GUIDE, re.M))
        defaults = {name: str(getattr(depositor, value, value))
                    for source in PROGRAMS for name, value in re.findall(r'config\.get\("(\w+)", (\w+)\)', source)}
        self.assertEqual(listed, defaults)

    def test_the_log_lines_and_outcomes_are_those_of_the_programs(self):
        table = GUIDE.split("| When | Depositor | Counterparty |\n")[1].split("\n\n")[0]
        rows = [row.split("|")[1:-1] for row in table.splitlines()[1:]]
        for source, column in zip(PROGRAMS, (1, 2)):
            events = set(re.findall(r"`([A-Z_]+)`", " ".join(row[column] for row in rows)))
            self.assertTrue(events)
            for event in events:
                self.assertTrue(f'"{event}"' in source or f'"{event.lower()}"' in source, event)
        listed = re.findall(r"^\| (`.*?`) \|", GUIDE.split("## The outcome")[1], re.M)
        possible = re.findall(r'status(?:": |=)"(\w+)"(?: if .*? else "(\w+)")?', "\n".join(PROGRAMS))
        self.assertEqual(set(re.findall(r"`(\w+)`", " ".join(listed))), set(sum(possible, ())) - {""})

    def test_the_versions_and_programs_are_those_that_ci_runs(self):
        workflow = (ROOT / ".github/workflows/lane-a-ptlc.yml").read_text(encoding="utf-8")
        bitcoind = (ROOT / ".github/scripts/install-bitcoind.sh").read_text(encoding="utf-8")
        for source, pattern, text in ((workflow, r"ZENON_SOURCE: (\w{40})", "checkout {}\n"),
                                      (workflow, r"go-version: '([\d.]+)'", "Go {},"),
                                      (workflow, r"cargo \+([\d.]+) build", "cargo +{} install"),
                                      (bitcoind, r"bitcoin-core-([\d.]+)/", "Bitcoin Core {} ")):
            version = re.search(pattern, source).group(1)
            self.assertIn(text.format(version), GUIDE)
        for module in re.findall(r"python3 -B -m (\S+)", GUIDE):
            self.assertIsNotNone(find_spec(module), module)


if __name__ == "__main__":
    unittest.main()
