"""Derive the constants that the vault on a light client pins for its root on Bitcoin's mainnet.

    python3 -m vault_evidence.light_root <headers> <first height> <root height> [<mainnet.rs>]

The file of headers, 80 bytes each from the first height on, is what `vault_evidence.mainnet_headers` writes after it
has checked their work and their targets. It has to reach back to the first block of the root's difficulty period and
to the root's tenth ancestor, and the heights are the caller's word. The command prints `ROOT` and `ROOT_TIMES` as
`contract-light-client/src/mainnet.rs` has them, or puts them into the file that it is given. Whoever deposits into a
vault can run it on headers of their own and compare the module's hash.

The headers prove no work below the root, so the client counts it from one. Only the work above the root decides.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import re

from regtest import RegtestError, require
from vault_evidence.mainnet_headers import PERIOD
from vault_evidence.spv_evidence import HEADER_SIZE, hash256

ANCESTORS = 10


def derive(headers, first, height):
    """The root's 80 bytes and the times of its ten ancestors, oldest first."""
    count = len(headers) // HEADER_SIZE
    require(len(headers) % HEADER_SIZE == 0 and first <= height < first + count, "Expected headers with the root")
    start = height - height % PERIOD
    require(first <= min(start, height - ANCESTORS), "Expected headers from the start of the root's difficulty period "
            f"on, block {start}, and from its tenth ancestor on, block {height - ANCESTORS}")

    def header(at):
        return headers[(at - first) * HEADER_SIZE:][:HEADER_SIZE]

    for at in range(min(start, height - ANCESTORS) + 1, height + 1):
        require(header(at)[4:36] == hash256(header(at - 1)), f"Block {at} does not follow the one before")

    def number(at, offset):
        return int.from_bytes(header(at)[offset:offset + 4], "little")

    root = (hash256(header(height)) + height.to_bytes(4, "big") + number(height, 72).to_bytes(4, "big")
            + number(height, 68).to_bytes(4, "big") + number(start, 68).to_bytes(4, "big") + (1).to_bytes(32, "big"))
    return root, [number(at, 68) for at in range(height - ANCESTORS, height)]


def constants(root, times):
    """The two constants as rustfmt sets them."""
    rows = [root[at:at + 16] for at in range(0, len(root), 16)]
    rows = "".join(f"    {', '.join(f'0x{byte:02x}' for byte in row)},\n" for row in rows)
    times = "".join(f"    {time:_},\n" for time in times)
    return (f"pub const ROOT: [u8; 80] = [\n{rows}];", f"pub const ROOT_TIMES: [u32; ANCESTOR_TIMES] = [\n{times}];")


def pin(text, height, root, times):
    """The source of the rules with these constants, and what its comment says about the block."""
    for name, value in zip(("ROOT: ", "ROOT_TIMES: "), constants(root, times)):
        text, found = re.subn(rf"^pub const {name}.*?^\];", value, text, flags=re.M | re.S)
        require(found == 1, f"Expected one constant {name.rstrip(': ')}")
    return re.sub(r"^/// Block [\d,]+,.*?(?=^pub const ROOT: )", f"/// Block {height:,}. The headers prove no work "
                  "below it, so it counts from one.\n", text, flags=re.M | re.S)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("headers", type=Path)
    parser.add_argument("first", type=int, help="the height of the first header")
    parser.add_argument("height", type=int, help="the height of the root")
    parser.add_argument("source", type=Path, nargs="?", help="mainnet.rs, to put the constants into")
    args = parser.parse_args()
    found = derive(args.headers.read_bytes(), args.first, args.height)
    if args.source is None:
        print("\n".join(constants(*found)))
        return
    args.source.write_text(pin(args.source.read_text(encoding="utf-8"), args.height, *found), encoding="utf-8")


if __name__ == "__main__":
    try:
        main()
    except RegtestError as error:
        raise SystemExit(str(error))
