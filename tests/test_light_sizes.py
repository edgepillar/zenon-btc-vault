"""Checks that the module for random worlds with mainnet's sizes has those that the vault's page gives."""

import re
import runpy
import unittest

from tests.light_vault_world import CONTRACT, REGTEST, documented


def numbers(source, name):
    """The numbers of a constant's value, by field, or the only one."""
    value = re.search(rf"^pub const {name}: \w+ = (.*?);$", source, re.M | re.S)[1]
    fields = {field: int(number.replace("_", "")) for field, number in re.findall(r"(\w+): ([\d_]+),", value)}
    return fields or int(value.replace("_", ""))


REGTEST_RULES, MAINNET_RULES = (
    (CONTRACT / f"src/{name}.rs").read_text(encoding="utf-8") for name in ("regtest", "mainnet"))
RESIZED = runpy.run_path(str(CONTRACT / "harness/mainnet_sizes.py"))["resized"]


class SizesTests(unittest.TestCase):
    def check(self, source, sizes):
        rules = numbers(source, "RULES")
        self.assertEqual({field: getattr(sizes.rules, field) for field in ("depth", "delay", "patience", "steps")},
                         {field: rules[field] for field in ("depth", "delay", "patience", "steps")})
        self.assertEqual(rules["kept"], 8)
        self.assertEqual(numbers(source, "REFUND"), {"depth": sizes.refund.depth, "delay": sizes.refund.delay})
        self.assertEqual(numbers(source, "ROOM"), sizes.rules.room)

    def test_the_trial_module_has_the_sizes_of_the_page(self):
        self.check(REGTEST_RULES, REGTEST)
        resized = RESIZED(REGTEST_RULES, MAINNET_RULES)
        self.check(resized, documented())
        # The deposit, the network and everything else stay regtest's.
        self.assertEqual(numbers(resized, "FUNDING"), {"depth": 2, "delay": 30})
        self.assertIn("network: Network::Regtest,", resized)
        changed = [line for line in resized.splitlines() if line not in REGTEST_RULES.splitlines()]
        self.assertLessEqual(len(changed), 6, changed)

    def test_another_form_of_the_rules_ends_it(self):
        for old, new in (("REFUND: Settled = FUNDING;", "REFUND: Settled = OTHER;"),
                         ("ROOM: u32 = ", "ROOM: u32 = 2 * ")):
            self.assertEqual(MAINNET_RULES.count(old), 1)
            with self.assertRaises(SystemExit):
                RESIZED(REGTEST_RULES, MAINNET_RULES.replace(old, new))


if __name__ == "__main__":
    unittest.main()
