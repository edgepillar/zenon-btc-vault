"""Write what the programs have to know of each module of the vault on a light client into a file beside the module.

    python3 -m vault_evidence.light_rules <the contract's directory>

`contract-light-client/check.sh` runs it on the sources that it has just built. The relayer and the programs of a
deposit go by the module's depths, delays, room and fees: with another CSV delay a depositor would pay into an output
that the vault does not take, and could take the bitcoin back only after that delay. So nobody copies them by hand. The
file names the module by its hash, and the programs compare that with the contract's.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re

from regtest import RegtestError, require

# Each module that Cargo.toml names, and the source of its network's constants.
SOURCES = {"btc_vault_light": "regtest", "btc_vault_light_mainnet": "mainnet", "btc_vault_light_signet": "signet"}


def read(source):
    """The rules that a network's source gives its module."""
    def constant(name, *fields):
        found = re.search(rf"^pub const {name}: (\w+) = (?:\1 \{{\n(.*?)^\}}|(\w+));$", source, re.M | re.S)
        require(found is not None, f"The constant {name} has another form")
        if not fields:
            require(re.fullmatch(r"\d[\d_]*", found[3] or "") is not None, f"The constant {name} is no number")
            return int(found[3].replace("_", ""))
        if found[2] is None:
            return constant(found[3], *fields)
        shown = {field: int(number.replace("_", ""))
                 for field, number in re.findall(r"^    (\w+): (\d[\d_]*),$", found[2], re.M)}
        require(set(shown) == set(fields), f"The constant {name} has other fields")
        return shown

    return {
        "client": constant("RULES", "depth", "delay", "patience", "steps", "kept"),
        "funding": constant("FUNDING", "depth", "delay"), "refund": constant("REFUND", "depth", "delay"),
        "csvDelay": constant("CSV_DELAY"), "room": constant("ROOM"),
        "fees": {"ZNN": constant("FEE_ZNN"), "QSR": constant("FEE_QSR")},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("contract", type=Path)
    contract = parser.parse_args().contract
    for module, network in SOURCES.items():
        built = contract / "artifacts" / module
        code_hash = json.loads(Path(f"{built}.hashes.json").read_text(encoding="utf-8"))["code_hash"]
        rules = read((contract / f"src/{network}.rs").read_text(encoding="utf-8"))
        Path(f"{built}.rules.json").write_text(json.dumps({"codeHash": code_hash, **rules}) + "\n", encoding="utf-8")


if __name__ == "__main__":
    try:
        main()
    except RegtestError as error:
        raise SystemExit(str(error))
