"""Checks what the build of the vault on a light client writes for the programs."""

import json
from pathlib import Path
import re
from tempfile import TemporaryDirectory
import unittest
from unittest import mock

from regtest import RegtestError
from vault_evidence import light_rules

CONTRACT = Path(__file__).resolve().parents[1] / "research/zeno-multi-asset-vault/contract-light-client"
MAINNET = (CONTRACT / "src/mainnet.rs").read_text(encoding="utf-8")


class RulesTests(unittest.TestCase):
    def test_it_reads_the_constants_of_a_module(self):
        self.assertEqual(light_rules.read(MAINNET), {
            "client": {"depth": 576, "delay": 2_160, "patience": 360, "steps": 4, "kept": 8},
            "funding": {"depth": 144, "delay": 2_160}, "refund": {"depth": 144, "delay": 2_160},
            "csvDelay": 1_008, "room": 2_500, "fees": {"ZNN": 100_000_000, "QSR": 1_000_000_000}})

    def test_a_constant_in_another_form_ends_the_build(self):
        for old, new in (("ROOM: u32 = 2_500;", "ROOM: u32 = 2 * 1_250;"), ("u16 = 1_008;", "u16 = WEEK;"),
                         ("    patience: 360,", "    patience: HOUR,"),
                         ("REFUND: Settled = FUNDING;", "REFUND: Settled = OTHER;"),
                         ("pub const FEE_QSR", "const FEE_QSR"), ("    steps: 4,", "    steps: 4,\n    more: 1,")):
            self.assertEqual(MAINNET.count(old), 1, old)
            with self.assertRaisesRegex(RegtestError, "^The constant "):
                light_rules.read(MAINNET.replace(old, new))

    def test_each_module_gets_its_own_rules_with_its_hash(self):
        modules = dict(re.findall(r'^    \{ name = "(\w+)",(?: features = \["(\w+)"\],)?',
                                  (CONTRACT / "Cargo.toml").read_text(encoding="utf-8"), re.M))
        self.assertEqual({name: network or "regtest" for name, network in modules.items()}, light_rules.SOURCES)
        with TemporaryDirectory() as directory:
            contract = Path(directory)
            (contract / "src").symlink_to(CONTRACT / "src")
            (contract / "artifacts").mkdir()
            for at, name in enumerate(modules):
                (contract / f"artifacts/{name}.hashes.json").write_text(json.dumps({"code_hash": f"{at:064x}"}))
            with mock.patch("sys.argv", ["light_rules", directory]):
                light_rules.main()
            for at, (name, network) in enumerate(light_rules.SOURCES.items()):
                source = (CONTRACT / f"src/{network}.rs").read_text(encoding="utf-8")
                self.assertEqual(json.loads((contract / f"artifacts/{name}.rules.json").read_text()),
                                 {"codeHash": f"{at:064x}", **light_rules.read(source)})


if __name__ == "__main__":
    unittest.main()
