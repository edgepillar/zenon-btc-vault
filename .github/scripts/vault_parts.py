"""Says which parts of the job `spv-vault` a pull request needs, from the names of the files that it changes.

    git diff --name-only HEAD^1 HEAD | python3 -B .github/scripts/vault_parts.py

The older vault's parts take most of CI's time, and few changes touch it any more. A file that this program does not
know needs every part, and so does a push to main.
"""

import json
import re
import sys

ASSETS = "research/zeno-multi-asset-vault"
# The programs run with the configurations on these two pages.
PAGES = {f"{ASSETS}/spv-operating.md", f"{ASSETS}/contract-light-client/README.md"}
# No part reads the other pages, the receipts of runs, the files of Lane A, the measurements or the other workflows.
NONE = re.compile(rf".*\.md|{ASSETS}/[\w-]*receipt\.json|lane_a/.*|tests/(test_|regtest_)?lane_a\w*\.py|"
                  rf"{ASSETS}/(coinbase-sample|delay-race|header-proving|state-tree)/.*|"
                  r"\.github/workflows/(?!zeno-checks\.yml)[\w-]+\.yml")
LIGHT = re.compile(rf"{ASSETS}/(contract-light-client|light-client)/.*|{ASSETS}/light-[\w.-]+\.ts|"
                   r"tests/(test_|regtest_)?light_\w+\.(py|mjs)|vault_evidence/light_\w+\.py")


def parts(names):
    needed = [name for name in names if name in PAGES or not NONE.fullmatch(name)]
    if not needed:
        return []
    return ["light"] if all(LIGHT.fullmatch(name) for name in needed) else ["contract", "programs", "mainnet", "light"]


if __name__ == "__main__":
    print(json.dumps(parts(sys.stdin.read().splitlines())))
