"""Gives a copy of the pinned executor the starting values of Zeno's next gas table.

    next_gas_table.py <zeno-executor> [levels]

The table is for domains with validity proofs. Section C.4 of Zeno's specification names its starting values and says
that a later measurement fixes the final ones. No release has it yet.
https://github.com/Zeno-L2/zeno-docs/blob/7bedf539165d426e3fa6d96a7e6bde64d0411888/phase-2/SPEC.md

It charges for a state key by the length of its proof. This takes 17 levels by default, which the specification expects
in a tree of 100,000 leaves: 2,000 gas and 500 a level for each key that a call touches, and 500 a level again for each
that it writes. The contract's quota leaf is one of those whenever the call changes how much it stores.
"""
import json
from pathlib import Path
import sys

LEVELS = 17


def main(executor, levels=LEVELS):
    walk = 500 * int(levels)
    wasm = Path(executor) / "plugins/wasm"
    path = wasm / "internal/module/wasm-gas-table-v1.json"
    table = json.loads(path.read_text(encoding="utf-8"))
    opcodes = {"call": 140, "call_indirect": 165, "return": 4}
    for opcode in table["opcodes"]:
        opcode["cost"] = opcodes.pop(opcode["mnemonic"], opcode["cost"])
    if opcodes:
        raise SystemExit(f"The gas table lacks {sorted(opcodes)}")
    table["memory_model"]["memory_grow_per_page"] = 18_000
    table["surcharges"]["memory.grow"]["per_page"] = 18_000
    table["per_input_charges"]["min_call"] = 15_000
    table["per_input_charges"]["code"]["per_32_bytes"] = 300
    table["host_functions"]["storage_len"]["base"] = 400
    table["host_functions"]["storage_read"].update(base=650, per_32_bytes=40)
    table["witness_key"]["cost"] = 2_000 + walk
    table["post_execution_effect_charges"]["state_diff_entry"]["base"] += walk
    path.write_text(json.dumps(table, indent=2) + "\n", encoding="utf-8")

    # The runtime reads and writes the quota leaf itself, and the input's gas has to cover both.
    path = wasm / "effects.go"
    text = path.read_text(encoding="utf-8")
    for charge in ("if remaining-charge < module.WitnessKeyCost() {\n", "gasUsed += module.WitnessKeyCost()\n"):
        if text.count(charge) != 1:
            raise SystemExit("The executor charges for the quota leaf elsewhere")
        text = text.replace(charge, charge.replace("WitnessKeyCost()", f"WitnessKeyCost()+{walk}"))
    path.write_text(text, encoding="utf-8")


if __name__ == "__main__":
    main(*sys.argv[1:])
