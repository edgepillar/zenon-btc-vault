"""Gives the module for regtest the depths, the delays and the room of the one for mainnet.

Random worlds need blocks that cost no work, and the rules of a deployment. A deposit keeps what regtest asks for,
since the fixture's address holds regtest's CSV delay.

    python3 -B mainnet_sizes.py <the contract's directory in the SDK>
"""

import re
import sys
from pathlib import Path


def value(text, name):
    """A constant's value, without its struct's name and the network."""
    struct = r"\w+ \{\n(?:    network: [^\n]*\n)?(.*?)^\}"
    found = re.search(rf"^pub const {name}: \w+ = (?:{struct}|([\d_]+));$", text, re.M | re.S)
    if found is None:
        raise SystemExit(f"{name} has another form")
    return found, 1 if found[2] is None else 2


def resized(regtest, mainnet):
    # Mainnet's deposit and refund wait for the same.
    if "\npub const REFUND: Settled = FUNDING;\n" not in mainnet:
        raise SystemExit("Mainnet's refund has rules of its own")
    for name, source in (("RULES", "RULES"), ("REFUND", "FUNDING"), ("ROOM", "ROOM")):
        (old, at), (new, of) = value(regtest, name), value(mainnet, source)
        regtest = regtest[:old.start(at)] + new[of] + regtest[old.end(at):]
    return regtest


if __name__ == "__main__":
    source = Path(sys.argv[1]) / "src"
    path = source / "regtest.rs"
    path.write_text(resized(path.read_text(encoding="utf-8"), (source / "mainnet.rs").read_text(encoding="utf-8")),
                    encoding="utf-8")
