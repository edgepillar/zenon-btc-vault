"""Checks that the guide for reviewers of the SPV vault and the pages of the light client and of the vault that holds it
name code, tests, files and sections that exist, and that the links of the page for whoever runs a vault lead somewhere
too."""

from pathlib import Path
import re
import unittest

VAULT = Path(__file__).resolve().parents[1] / "research/zeno-multi-asset-vault"
GUIDE = VAULT / "spv-review-guide.md"
CLIENT = VAULT / "light-client/README.md"
HOLDER = VAULT / "contract-light-client/README.md"


class GuideTests(unittest.TestCase):
    def test_every_rule_names_functions_and_tests_that_exist(self):
        verifier = ("vault-spv/src", "vault-spv/tests")
        for page, crates in ((GUIDE, ("contract-spv/src", *verifier)),
                             (CLIENT, ("light-client/src", "light-client/tests", *verifier)),
                             (HOLDER, ("contract-light-client/src", "light-client/src", *verifier))):
            sources = "\n".join(path.read_text(encoding="utf-8")
                                for crate in crates for path in (VAULT / crate).rglob("*.rs"))
            text = page.read_text(encoding="utf-8").split("\n## What has to hold\n")[1].split("\n## ")[0]
            rules = re.split(r"\n(?=\d+\. )", text.strip())
            self.assertGreater(len(rules), 5)
            for rule in rules:
                code, tests = (re.findall(r"`([\w:]+)`", part) for part in rule.split("Code: ")[1].split("Tests: "))
                self.assertTrue(code and tests, rule)
                for name in code:
                    self.assertRegex(sources, rf"\bfn {name.split('::')[-1]}\b")
                for name in tests:
                    self.assertRegex(sources, rf"#\[test\]\n(?:\s*#\[.*\n)*\s*fn {name}\(")

    def test_its_links_lead_to_files_and_sections(self):
        for page in (GUIDE, VAULT / "spv-operating.md", CLIENT, HOLDER):
            links = re.findall(r"\]\((?!https:)([^)#]+)(?:#([\w-]+))?\)", page.read_text(encoding="utf-8"))
            self.assertTrue(links, page)
            for target, section in links:
                path = page.parent / target
                self.assertTrue(path.exists(), target)
                if section:
                    titles = re.findall(r"^#+ (.*)$", path.read_text(encoding="utf-8").lower(), re.M)
                    self.assertIn(section, [re.sub(r"[^\w -]", "", title).replace(" ", "-") for title in titles])


if __name__ == "__main__":
    unittest.main()
