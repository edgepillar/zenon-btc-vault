"""Checks that the page for whoever runs the SPV vault knows every alert, and that the programs take the configurations
on that page and on the light vault's."""

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import unittest

from tests import signet_light_vault
from vault_evidence import spv_alert

ROOT = Path(__file__).resolve().parents[1]
VAULT = ROOT / "research/zeno-multi-asset-vault"
PAGE, LIGHT_PAGE = ((VAULT / name).read_text(encoding="utf-8")
                    for name in ("spv-operating.md", "contract-light-client/README.md"))
(RELAYER, DEPOSIT, REFUND, LIGHT_DEPLOY, LIGHT_RELAYER, LIGHT_WEBHOOK, LIGHT_DEPOSIT, LIGHT_REFUND, LIGHT_RELEASE,
 LIGHT_STATUS) = (
    json.loads(block) for page in (PAGE, LIGHT_PAGE) for block in re.findall(r"```json\n(.*?)```", page, re.S))
CODE = {name: (VAULT / name).read_text(encoding="utf-8")
        for name in ("spv-client.ts", "spv-relayer.ts", "spv-relayer-service.ts", "spv-owner.ts", "spv-deposit.ts",
                     "spv-refund.ts", "light-relayer-service.ts", "light-owner.ts", "light-deposit.ts",
                     "light-refund.ts", "light-release.ts", "light-status.ts", "light-deploy.ts")}
# Each configuration, its program with the function that checks it, its interface, and that of the vault's parameters.
SHOWN = ((RELAYER, "spv-relayer-service", "parseConfig", "ServiceConfig", ("parameters", "VaultParameters")),
         (DEPOSIT, "spv-deposit", "parseConfig", "DepositConfig", ("parameters", "DepositParameters")),
         (REFUND, "spv-refund", "parseConfig", "RefundConfig", ("parameters", "RefundParameters")),
         (LIGHT_DEPLOY, "light-deploy", "parseDeployConfig", "LightDeployConfig", None),
         (LIGHT_RELAYER, "light-relayer-service", "parseLightConfig", "LightServiceConfig", ("rules", "ClientRules")),
         (LIGHT_DEPOSIT, "light-deposit", "parseDepositConfig", "LightDepositConfig", ("rules", "LightRules")),
         (LIGHT_REFUND, "light-refund", "parseRefundConfig", "LightRefundConfig", ("rules", "LightRules")),
         (LIGHT_RELEASE, "light-release", "parseReleaseConfig", "LightReleaseConfig", ("rules", "ReleaseRules")),
         (LIGHT_STATUS, "light-status", "parseStatusConfig", "LightStatusConfig", None))


def fields(interface):
    """The fields of an exported interface, each with whether it may be left out."""
    (base, body), = [match.groups() for source in CODE.values() for match in re.finditer(
        rf"^export interface {interface}(?: extends (\w+))? \{{\n(.*?)^\}}", source, re.M | re.S)]
    own = {name: optional == "?" for name, optional in re.findall(r"^  (\w+)(\??): ", body, re.M)}
    return {**(fields(base) if base else {}), **own}


def numbers(source, *names):
    """The module's constants of these names."""
    found = (re.search(rf"^pub const {name}: u\d+ = ([\d_]+);$", source, re.M)[1] for name in names)
    return [int(number.replace("_", "")) for number in found]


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

    def test_the_light_vaults_page_says_what_to_do_about_every_alert(self):
        relayer = (VAULT / "light-relayer.ts").read_text(encoding="utf-8")
        decision = (ROOT / "vault_evidence/light_relayer.py").read_text(encoding="utf-8")
        raised = set(re.findall(r"await set\(\"([\w-]+)\"", relayer))
        raised |= {f"node-1-{what}" for what in re.findall(r"alerts\[f\"node-\{number\}-(\w+)\"\]", decision)}
        self.assertIn('for (const kind of ["behind", "disconnected"] as const) await set(kind,', relayer)
        raised |= {"behind", "disconnected", "unit-failed"}
        rows = re.findall(r"^\| (`.*?`) \|", LIGHT_PAGE.split("| Alert |")[1].split("\n\n")[0], re.M)
        self.assertEqual(sorted(key for row in rows for key in re.findall(r"`([\w-]+)`", row)), sorted(raised))

    def test_the_light_vaults_page_names_every_finding_of_a_status(self):
        found = set(re.findall(r"findings\.(\w+) = ", CODE["light-status.ts"]))
        survey = (ROOT / "vault_evidence/light_status.py").read_text(encoding="utf-8")
        found |= set(re.findall(r"findings\[\"(\w+)\"\]", survey))
        found |= set(re.findall(r"return seen, \{\"(\w+)\"", survey))
        rows = re.findall(r"^\| (`.*?`) \|", LIGHT_PAGE.split("| Finding |")[1].split("\n\n")[0], re.M)
        self.assertEqual(sorted(key for row in rows for key in re.findall(r"`(\w+)`", row)), sorted(found))
        # A watcher is no stricter than the relayer, whose clock stands after its patience.
        self.assertEqual(LIGHT_STATUS["limits"]["silent"], LIGHT_RELAYER["vault"]["rules"]["patience"])
        self.assertEqual(LIGHT_STATUS["limits"]["storage"], LIGHT_RELAYER["storageAlert"])

    def test_the_configurations_have_the_programs_fields(self):
        for config, _, _, interface, named in SHOWN:
            self.fits(config, interface)
            self.fits(config["zenon"], "ZenonConfig")
            if config is LIGHT_RELEASE:
                self.assertRegex(config["deposit"]["owner"], r"^z1[0-9a-z]{38}$")
            elif config is not LIGHT_STATUS:
                self.fits(config["key"], "KeyConfig")
                self.assertRegex(config["key"]["address"], r"^z1[0-9a-z]{38}$")
            if named is not None:
                parameters, of_vault = named
                self.fits(config["vault"][parameters], of_vault)
            if config is LIGHT_DEPLOY:
                continue
            self.assertRegex(config["vault"]["contract"], r"^[0-9a-f]{64}$")
            nodes = config["bitcoin"]
            for node in nodes if isinstance(nodes, list) else [nodes]:
                self.fits(node, "NodeConfig")
        for refund in (REFUND, LIGHT_REFUND):
            for txid in (refund["deposit"]["txid"], *refund["deposit"].get("refunds", refund.get("refunds"))):
                self.assertRegex(txid, r"^[0-9a-f]{64}$")

    def test_the_relayers_files_lie_where_the_systemd_template_has_them(self):
        template = (VAULT / "spv-relayer@.service").read_text(encoding="utf-8")
        # An instance can write nowhere else.
        for line in ("ProtectSystem=strict", "StateDirectory=spv-relayer/%i",
                     "LoadCredentialEncrypted=relayer-password:/etc/spv-relayer/%i/password.cred"):
            self.assertIn(f"\n{line}\n", template)
        work = re.search(r"^WorkingDirectory=(.*)$", template, re.M)[1]
        for config, name in ((RELAYER, "first"), (LIGHT_RELAYER, "light")):
            self.assertEqual(config["budget"]["state"], f"/var/lib/spv-relayer/{name}/budget.json")
            self.assertEqual(config["key"]["file"], f"/etc/spv-relayer/{name}/key.json")
            self.assertEqual(config["key"]["passwordCredential"], "relayer-password")
            self.assertEqual(config["alert"][-1], f"/etc/spv-relayer/{name}/webhook.json")
            self.assertRegex(config["vault"]["interface"], rf"^{work}/\w+\.interface\.json$")
            self.assertTrue(all(node["cookie"].startswith("/") for node in config["bitcoin"]))
        self.assertIn(f"\nLoadCredentialEncrypted={LIGHT_WEBHOOK['tokenCredential']}:/etc/spv-relayer/", template)
        self.assertEqual(spv_alert.load_config(json.dumps(LIGHT_WEBHOOK)), LIGHT_WEBHOOK)

    @unittest.skipUnless(shutil.which("node") or os.environ.get("CI"), "Node.js runs the programs")
    def test_the_programs_take_the_configurations(self):
        asked = [(program, check, config) for config, program, check, *_ in SHOWN]
        # Without a node each program complains.
        asked += [(program, check, {**config, "bitcoin" if "bitcoin" in config else "zenon": None})
                  for program, check, config in asked]
        found = json.loads(subprocess.run(
            ["node", "--no-warnings", str(Path(__file__).with_name("shown_configurations.mjs")), json.dumps(asked)],
            check=True, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, text=True).stdout)
        self.assertEqual(found[:len(SHOWN)], [None] * len(SHOWN))
        self.assertNotIn(None, found[len(SHOWN):])

    def test_the_light_vaults_page_has_the_rules_of_its_module(self):
        source = (VAULT / "contract-light-client/src/mainnet.rs").read_text(encoding="utf-8")
        rules, funding = (
            {name: int(value.replace("_", "")) for name, value in re.findall(r"^    (\w+): ([\d_]+),$", body, re.M)}
            for body in re.findall(r"^pub const (?:RULES|FUNDING): \w+ = \w+ \{\n(.*?)^\};", source, re.M | re.S))
        self.assertIn("pub const REFUND: Settled = FUNDING;", source)
        csv_delay, room, fee = numbers(source, "CSV_DELAY", "ROOM", "FEE_ZNN")
        self.assertEqual(LIGHT_RELAYER["vault"]["rules"],
                         {**{name: rules[name] for name in ("depth", "delay", "patience", "steps")}, "room": room})
        settled = {"kept": rules["kept"], "settled": funding}
        self.assertEqual(LIGHT_DEPOSIT["vault"]["rules"],
                         {**settled, "csvDelay": csv_delay, "room": room, "fee": fee})
        self.assertEqual(LIGHT_STATUS["limits"]["room"], room)
        self.assertEqual(LIGHT_REFUND["vault"]["rules"], settled)
        self.assertEqual(LIGHT_RELEASE["vault"]["rules"], {"depth": funding["depth"], "csvDelay": csv_delay})
        # The one who releases the bitcoin has agreed on what the depositor names.
        self.assertEqual({**LIGHT_DEPOSIT["deposit"], "owner": LIGHT_DEPOSIT["key"]["address"],
                          "txid": LIGHT_REFUND["deposit"]["txid"]}, LIGHT_RELEASE["deposit"])

    def test_the_signet_run_has_the_rules_of_its_module(self):
        source = (VAULT / "contract-light-client/src/signet.rs").read_text(encoding="utf-8")
        rules, funding, refund = (
            {name: int(value) for name, value in re.findall(r"^    (\w+): (\d+),$", body, re.M)}
            for body in re.findall(r"^pub const (?:RULES|FUNDING|REFUND): \w+ = \w+ \{\n(.*?)^\};", source,
                                   re.M | re.S))
        csv_delay, room, fee = numbers(source, "CSV_DELAY", "ROOM", "FEE_ZNN")
        shown = lambda fields: ", ".join(f"{name}: {value}" for name, value in fields.items())  # noqa: E731
        run = (VAULT / "light-signet.ts").read_text(encoding="utf-8")
        relayer = {**{name: rules[name] for name in ("depth", "delay", "patience", "steps")}, "room": room}
        for line in (
                f"relayer: {{ {shown(relayer)} }},",
                f"deposit: {{ kept: KEPT, settled: {{ {shown(funding)} }}, csvDelay: {csv_delay}, room: {room}, "
                f"fee: {fee:_} }},",
                f"refund: {{ kept: KEPT, settled: {{ {shown(refund)} }} }},",
                f"release: {{ depth: {funding['depth']}, csvDelay: {csv_delay} }},"):
            self.assertIn(line, run)
        self.assertIn(f"export const KEPT = {rules['kept']}\n", (VAULT / "light-flow.ts").read_text(encoding="utf-8"))
        self.assertEqual(csv_delay, signet_light_vault.CSV_DELAY)

    def test_its_plasma_limits_are_the_least_that_the_programs_take(self):
        for config, name in ((RELAYER, "spv-relayer-service.ts"), (DEPOSIT, "spv-owner.ts"), (REFUND, "spv-owner.ts")):
            base, each = re.search(r"leastPlasmaLimit = \(maxHeaders: number\) => ([\d_]+)n \+ ([\d_]+)n \* BigInt",
                                   CODE[name]).groups()
            self.assertEqual(int(config["plasmaLimit"]),
                             int(base) + int(each) * config["vault"]["parameters"]["maxHeaders"])


if __name__ == "__main__":
    unittest.main()
