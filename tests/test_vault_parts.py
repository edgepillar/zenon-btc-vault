"""Checks which of CI's parts for the two vaults a change needs."""

import importlib.util
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location("vault_parts", ROOT / ".github/scripts/vault_parts.py")
vault_parts = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(vault_parts)
ASSETS, parts = vault_parts.ASSETS, vault_parts.parts
ALL = ["contract", "programs", "mainnet", "light"]


class PartsTests(unittest.TestCase):
    def test_a_change_runs_what_it_can_break(self):
        for names, expected in (
                ([], []),
                (["README.md", "docs/evidence-history.md", "lane_a/swap.py", "tests/test_lane_a_world.py"], []),
                ([f"{ASSETS}/registrar-spv.md", f"{ASSETS}/light-devnet-receipt.json"], []),
                ([f"{ASSETS}/header-proving/measure.sh", ".github/workflows/spv-header-proving.yml"], []),
                ([f"{ASSETS}/contract-light-client/README.md"], ["light"]),
                ([f"{ASSETS}/light-relayer.ts", "vault_evidence/light_relayer.py", "README.md"], ["light"]),
                (["tests/light_vault_world.py", "tests/regtest_light_wallet.py", "tests/test_light_owner.py"], ["light"]),
                ([f"{ASSETS}/spv-operating.md"], ALL),
                # The light vault rests on these too.
                ([f"{ASSETS}/light-relayer.ts", f"{ASSETS}/vault-spv/src/lib.rs"], ALL),
                ([f"{ASSETS}/spv-relayer.ts"], ALL),
                (["tests/spv_vault_world.py"], ALL),
                ([".github/workflows/zeno-checks.yml"], ALL),
                ([f"{ASSETS}/hash-probe/src/lib.rs"], ALL),
                (["a new file"], ALL)):
            with self.subTest(names=names):
                self.assertEqual(parts(names), expected)

    def test_the_older_vault_uses_no_file_of_the_light_one(self):
        """Otherwise a change of that file would have to run its parts."""
        older = [path for folder, pattern in (("tests", "spv_*"), ("vault_evidence", "spv_*.py"), (ASSETS, "spv-*.ts"))
                 for path in (ROOT / folder).glob(pattern)]
        self.assertGreater(len(older), 20)
        for path in older:
            with self.subTest(path=path.name):
                used = re.findall(r"""^(?:import|from) .*\blight_\w+|^import .* from ["']\./light-.*""",
                                  path.read_text(encoding="utf-8"), re.M)
                self.assertEqual(used, [])

    def test_the_pages_exist(self):
        for page in vault_parts.PAGES:
            self.assertTrue((ROOT / page).is_file(), page)


if __name__ == "__main__":
    unittest.main()
