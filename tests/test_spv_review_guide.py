"""Checks that the guide for reviewers of the SPV vault names code, tests, files and sections that exist, and that the
links of the page for whoever runs a vault lead somewhere too."""

from pathlib import Path
import re
import unittest

VAULT = Path(__file__).resolve().parents[1] / "research/zeno-multi-asset-vault"
GUIDE = (VAULT / "spv-review-guide.md").read_text(encoding="utf-8")


class GuideTests(unittest.TestCase):
    def test_every_rule_names_functions_and_tests_that_exist(self):
        sources = "\n".join(path.read_text(encoding="utf-8")
                            for crate in ("contract-spv/src", "vault-spv/src", "vault-spv/tests")
                            for path in (VAULT / crate).rglob("*.rs"))
        rules = re.split(r"\n(?=\d+\. )", GUIDE.split("\n## What has to hold\n")[1].split("\n## ")[0].strip())
        self.assertGreater(len(rules), 5)
        for rule in rules:
            code, tests = (re.findall(r"`([\w:]+)`", part) for part in rule.split("Code: ")[1].split("Tests: "))
            self.assertTrue(code and tests, rule)
            for name in code:
                self.assertRegex(sources, rf"\bfn {name.split('::')[-1]}\b")
            for name in tests:
                self.assertRegex(sources, rf"#\[test\]\n(?:\s*#\[.*\n)*\s*fn {name}\(")

    def test_its_links_lead_to_files_and_sections(self):
        pages = GUIDE + (VAULT / "spv-operating.md").read_text(encoding="utf-8")
        for target, section in re.findall(r"\]\((?!https:)([^)#]+)(?:#([\w-]+))?\)", pages):
            path = VAULT / target
            self.assertTrue(path.exists(), target)
            if section:
                titles = re.findall(r"^#+ (.*)$", path.read_text(encoding="utf-8"), re.M)
                self.assertIn(section, [re.sub(r"[^\w -]", "", title.lower()).replace(" ", "-") for title in titles])


if __name__ == "__main__":
    unittest.main()
