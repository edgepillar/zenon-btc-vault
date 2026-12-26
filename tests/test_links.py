"""Checks that each link from one page of this repository to another file or heading leads somewhere."""

from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parent.parent
PAGES = sorted(page for page in ROOT.rglob("*.md") if not {".git", "target", "node_modules"} & set(page.parts))


def prose(page):
    """The page without its blocks of code."""
    return re.sub(r"^ *```.*?^ *```", "", page.read_text(encoding="utf-8"), flags=re.M | re.S)


def anchors(page):
    """The names that GitHub gives the page's headings. The second heading of a name ends with -1."""
    found = []
    for title in re.findall(r"^#+ (.*)$", prose(page), re.M):
        name = re.sub(r"[^\w\- ]", "", re.sub(r"\[([^]]*)\]\([^)]*\)", r"\1", title).lower()).replace(" ", "-")
        found.append(f"{name}-{found.count(name)}" if name in found else name)
    return found


class LinkTests(unittest.TestCase):
    def test_each_link_leads_somewhere(self):
        checked = 0
        for page in PAGES:
            for link in re.findall(r"\]\((?!https?:|mailto:)([^)\s]+)\)", prose(page)):
                with self.subTest(page=str(page.relative_to(ROOT)), link=link):
                    name, _, anchor = link.partition("#")
                    target = page.parent / name if name else page
                    self.assertTrue(target.exists(), "No such file")
                    if anchor and target.suffix == ".md":
                        self.assertIn(anchor, anchors(target))
                    checked += 1
        self.assertGreater(checked, 300)


if __name__ == "__main__":
    unittest.main()
