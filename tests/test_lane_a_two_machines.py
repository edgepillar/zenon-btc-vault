"""Checks that the guide for two machines and its files still fit the programs, and the harness that follows it."""

from dataclasses import replace
from importlib.util import find_spec
import json
from pathlib import Path
import re
import shlex
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest import mock

from lane_a import counterparty, depositor
from lane_a.private_zenon import PILLAR_CONTRACT, PLASMA_CONTRACT, QSR, SPORKS, WALLET_QSR, ZNN, genesis
from lane_a.swap import Terms
from regtest import RegtestError
from signet_node import SIGNET_GENESIS
from tests import lane_a_two_machines, tunnel
from tests.lane_a_counterparty import ROOT, Operator
from tests.lane_a_operators import Party, agreed_terms
from tests.lane_a_zenon_daemons import Daemon
from tests.regtest_lane_a_operators import Regtest
from tests.signet_lane_a_operators import Signet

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
        # Nobody else can take it back.
        for fusion in self.start["PlasmaConfig"]["Fusions"]:
            self.assertEqual(fusion["Owner"], fusion["beneficiaryAddress"])

    def test_the_parties_start_with_what_the_swap_needs_and_no_more(self):
        self.assertEqual(self.held[COUNTERPARTY], {ZNN: 12_345})
        self.assertNotIn(DEPOSITOR, self.held)
        sporks = {spork["Name"]: (spork["Id"], spork["EnforcementHeight"]) for spork in
                  self.start["SporkConfig"]["Sporks"] if spork["Activated"]}
        self.assertEqual(sporks, SPORKS)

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

    def test_the_terms_are_those_of_the_pilots_but_for_the_amounts_the_fee_and_a_deeper_refund(self):
        path, terms = self.directory / "terms.json", agreed_terms(SIGNET_GENESIS)
        path.write_text(json.dumps(TERMS), encoding="ascii")
        self.assertEqual(Terms.load(path), replace(
            terms, vault_sats=9_000, znn_amount="100000000", feerate=1,
            refund=replace(terms.refund, refund_confirmations=3)))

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
            party.configure(Regtest(real_momentums=True), other, zenon_wallet=["wallet"], **{role: ["127.0.0.1", 1]})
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
        workflow, runners = ((ROOT / f".github/workflows/lane-a-{name}.yml").read_text(encoding="utf-8")
                             for name in ("ptlc", "two-machines"))
        bitcoind = (ROOT / ".github/scripts/install-bitcoind.sh").read_text(encoding="utf-8")
        for source, pattern, text in ((workflow, r"ZENON_SOURCE: (\w{40})", "checkout {}\n"),
                                      (workflow, r"go-version: '([\d.]+)'", "Go {},"),
                                      (runners, r"go-version: '([\d.]+)'", "Go {},"),
                                      (workflow, r"cargo \+([\d.]+) build", "cargo +{} install"),
                                      (runners, r"rustup toolchain install ([\d.]+)", "cargo +{} install"),
                                      (bitcoind, r"bitcoin-core-([\d.]+)/", "Bitcoin Core {} ")):
            version = re.search(pattern, source).group(1)
            self.assertIn(text.format(version), GUIDE)
        for module in re.findall(r"python3 -B -m (\S+)", GUIDE):
            self.assertIsNotNone(find_spec(module), module)


class HarnessTests(unittest.TestCase):
    def test_an_operators_files_have_a_value_in_every_place(self):
        accounts = {"pillar": PILLAR, "depositor": DEPOSITOR, "counterparty": COUNTERPARTY}
        for network in (Regtest(real_momentums=True), Signet(None, "")):
            for party in tunnel.ADDRESSES:
                files = [lane_a_two_machines.pillar_node(PILLAR, "password"),
                         lane_a_two_machines.party_node(party, "key"),
                         lane_a_two_machines.configuration(party, network), lane_a_two_machines.terms_of(network)]
                for text in (lane_a_two_machines.genesis_command(accounts), *files):
                    self.assertNotRegex(text, r"z1…|203\.0\.113\.7|PUBLIC_KEY|the content of|/home/operator")
                _, node, config, terms = map(json.loads, files)
                host = "127.0.0.1" if party == "counterparty" else tunnel.ADDRESSES["counterparty"]
                self.assertEqual(node["Net"]["Seeders"], [f"enode://key@{host}:35985"])
                self.assertEqual({"peer", "listen"} & set(config), {"peer" if party == "depositor" else "listen"})
                self.assertEqual(terms, {**TERMS, "bitcoin_genesis": network.terms.bitcoin_genesis,
                                         "vault_sats": 5_000, "feerate": 0.25})

    def test_a_missing_place_in_the_guide_is_an_error(self):
        with self.assertRaisesRegex(RegtestError, "The guide has place 0 times"):
            lane_a_two_machines.fill("text", ("place", "value"))


class TunnelTests(unittest.TestCase):
    # The sample of RFC 5769, section 2.2.
    NUMBER = bytes.fromhex("b7e7a701bc34d686fa87dfae")
    ANSWER = bytes.fromhex("0101003c2112a442") + NUMBER + bytes.fromhex(
        "8022000b7465737420766563746f7220" "002000080001a147e112a643"
        "000800142b91f599fd9e90c38c7489f92af9ba53f06be7d7" "80280004c07d4c96")

    def test_a_servers_answer_gives_the_address_and_the_port(self):
        self.assertEqual(tunnel.read_answer(self.ANSWER, self.NUMBER), ("192.0.2.1", 32_853))
        self.assertIsNone(tunnel.read_answer(self.ANSWER, bytes(12)))
        for size in range(48):
            self.assertIsNone(tunnel.read_answer(self.ANSWER[:size], self.NUMBER))

    def server(self, shift):
        """A STUN server that sees the port of whoever asks it, moved by `shift`."""
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(udp.close)
        udp.bind(("127.0.0.1", 0))
        udp.settimeout(10)

        def answer():
            request, (host, port) = udp.recvfrom(2_048)
            seen = struct.pack("!HHHHI", 0x20, 8, 1, port + shift ^ 0x2112,
                               struct.unpack("!I", socket.inet_aton(host))[0] ^ 0x2112A442)
            udp.sendto(struct.pack("!HH", 0x101, len(seen)) + request[4:20] + seen, (host, port))
        thread = threading.Thread(target=answer)
        thread.start()
        self.addCleanup(thread.join)
        return udp.getsockname()

    def test_a_port_that_each_peer_sees_as_another_one_is_an_error(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.bind(("0.0.0.0", 0))
            port = probe.getsockname()[1]
        with mock.patch.object(tunnel, "PORT", port):
            with mock.patch.object(tunnel, "STUN_SERVERS", [self.server(0), self.server(0)]):
                self.assertEqual(tunnel.find_endpoint(), ["127.0.0.1", port])
            with mock.patch.object(tunnel, "STUN_SERVERS", [self.server(0), self.server(1)]):
                with self.assertRaisesRegex(RegtestError, f"to each peer as another one: .*{port}.*{port + 1}"):
                    tunnel.find_endpoint()

    def test_a_job_that_did_not_succeed_ends_the_wait_for_its_card(self):
        def jobs(conclusion):
            return [{"name": "depositor", "conclusion": None}, {"name": "counterparty", "conclusion": conclusion}]
        for conclusion, failed in ((None, False), ("success", False), ("failure", True), ("cancelled", True)):
            self.assertEqual(tunnel.has_failed(jobs(conclusion), "counterparty"), failed)
            self.assertFalse(tunnel.has_failed(jobs(conclusion), "depositor"))


if __name__ == "__main__":
    unittest.main()
