"""Checks that the page for whoever runs the SPV vault knows every alert, and that its configurations fit."""

import json
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
VAULT = ROOT / "research/zeno-multi-asset-vault"
PAGE = (VAULT / "spv-operating.md").read_text(encoding="utf-8")
RELAYER, DEPOSIT, REFUND = (json.loads(block) for block in re.findall(r"```json\n(.*?)```", PAGE, re.S))
CODE = {name: (VAULT / name).read_text(encoding="utf-8")
        for name in ("spv-client.ts", "spv-relayer.ts", "spv-relayer-service.ts", "spv-owner.ts", "spv-deposit.ts",
                     "spv-refund.ts")}


def fields(interface):
    """The fields of an exported interface, each with whether it may be left out."""
    (base, body), = [match.groups() for source in CODE.values() for match in re.finditer(
        rf"^export interface {interface}(?: extends (\w+))? \{{\n(.*?)^\}}", source, re.M | re.S)]
    own = {name: optional == "?" for name, optional in re.findall(r"^  (\w+)(\??): ", body, re.M)}
    return {**(fields(base) if base else {}), **own}


class OperatingTests(unittest.TestCase):
    def fits(self, given, interface):
        known = fields(interface)
        self.assertLessEqual(set(given), set(known), interface)
        self.assertLessEqual({name for name, optional in known.items() if not optional}, set(given), interface)

    def test_says_what_to_do_about_every_alert(self):
        relayer = CODE["spv-relayer.ts"]
        decision = (ROOT / "vault_evidence/spv_relayer.py").read_text(encoding="utf-8")
        failure = (ROOT / "vault_evidence/spv_alert.py").read_text(encoding="utf-8")
        raised = set(re.findall(r"(?:current|failed)\.set\(\"([\w-]+)\"", relayer))
        raised |= {f"node-1-{what}" for what in re.findall(r"Alert\(f\"node-\{number\}-(\w+)\"", decision)}
        self.assertIn('if (decision.action === "behind" || decision.action === "disconnected") {', relayer)
        self.assertIn('"unit-failed"', failure)
        raised |= {"behind", "disconnected", "unit-failed"}
        rows = re.findall(r"^\| (`.*?`) \|", PAGE.split("## What each alert asks for")[1], re.M)
        self.assertEqual(sorted(key for row in rows for key in re.findall(r"`([\w-]+)`", row)), sorted(raised))

    def test_its_configurations_have_the_programs_fields(self):
        for config, interface, parameters in ((RELAYER, "ServiceConfig", "VaultParameters"),
                                              (DEPOSIT, "DepositConfig", "DepositParameters"),
                                              (REFUND, "RefundConfig", "RefundParameters")):
            self.fits(config, interface)
            self.fits(config["zenon"], "ZenonConfig")
            self.fits(config["key"], "KeyConfig")
            self.fits(config["vault"]["parameters"], parameters)
            self.assertRegex(config["key"]["address"], r"^z1[0-9a-z]{38}$")
            self.assertRegex(config["vault"]["contract"], r"^[0-9a-f]{64}$")
        for node in (*RELAYER["bitcoin"], DEPOSIT["bitcoin"], REFUND["bitcoin"]):
            self.fits(node, "NodeConfig")
        for txid in (REFUND["deposit"]["txid"], *REFUND["refunds"]):
            self.assertRegex(txid, r"^[0-9a-f]{64}$")

    def test_its_plasma_limits_are_the_least_that_the_programs_take(self):
        for config, name in ((RELAYER, "spv-relayer-service.ts"), (DEPOSIT, "spv-owner.ts"), (REFUND, "spv-owner.ts")):
            base, each = re.search(r"leastPlasmaLimit = \(maxHeaders: number\) => ([\d_]+)n \+ ([\d_]+)n \* BigInt",
                                   CODE[name]).groups()
            self.assertEqual(int(config["plasmaLimit"]),
                             int(base) + int(each) * config["vault"]["parameters"]["maxHeaders"])


if __name__ == "__main__":
    unittest.main()
