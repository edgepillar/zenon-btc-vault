"""Proves transactions of real mainnet blocks as the owner's programs do, and has the contract's verifier check that.

An owner's payment or refund shares its block with thousands of transactions that others have made. The program has to
read all of them, or it can prove nothing. So this takes whole blocks from a public API: some that stand out, and the
newest. Each has to have a mainnet block's work and to name its height, so the API cannot make one up. For some
transactions of each block `vault_evidence.light_relayer.prove` makes every kind of evidence that the vault takes, and
`check_proofs`, an example of the verifier's crate, checks it with the code that the contract runs.

    python3 -B -m tests.mainnet_blocks <check_proofs> [--blocks <height> ...] [--latest <number>] [--proofs <number>]
"""

import argparse
from functools import lru_cache
from pathlib import Path
from random import Random
import subprocess
import time
from unittest.mock import patch
import urllib.error
import urllib.request

from regtest import require
from vault_evidence import spv_evidence
from vault_evidence.light_relayer import prove
from vault_evidence.spv_evidence import HEADER_SIZE, hash256
from vault_evidence.spv_relayer import block_work

API = "https://mempool.space/api"
# The first block with witnesses and the first with Taproot, one with a transaction of almost four megabytes, two whose
# coinbases pay a pool's miners, and one with 11,295 transactions.
NOTABLE = (481_824, 709_632, 774_628, 976_820, 980_707, 978_572)
# The most bytes of a transaction in a proof, and the least work of a block here. The first of them has twelve times it.
MOST, WORK = 1 << 16, 1 << 68


def fetch(path, attempts=6):
    request = urllib.request.Request(API + path, headers={"User-Agent": "mainnet-blocks"})
    for attempt in range(attempts):
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                return response.read(8_000_000)
        except (urllib.error.URLError, TimeoutError):
            if attempt == attempts - 1:
                raise
            time.sleep(5 * 2 ** attempt)
    raise AssertionError("unreachable")


def download(height):
    """A whole block of mainnet's."""
    shown = fetch(f"/block-height/{height}").decode("ascii")
    raw = fetch(f"/block/{shown}/raw")
    header = raw[:HEADER_SIZE]
    require(hash256(header)[::-1].hex() == shown, f"Block {height}: the header has another hash")
    bits = int.from_bytes(header[72:76], "little")
    target = (bits & 0x7FFFFF) << 8 * ((bits >> 24) - 3)
    require(int.from_bytes(hash256(header), "little") <= target and block_work(header) >= WORK,
            f"Block {height} has not the work of one of mainnet's")
    return shown, raw


class Node:
    """What a Bitcoin node with one block answers to the owner's program."""

    def __init__(self, height, shown, raw):
        self.height, self.shown, self.raw = height, shown, raw

    def call(self, method, *params, **_):
        if method == "getblockhash":
            require(params == (self.height,), "Expected the block that the node has")
            return self.shown
        require((method, params) == ("getblock", (self.shown, 0)), f"Expected the whole block, not {method} {params}")
        return self.raw.hex()


def chosen(block, random, number):
    """Some transactions beside the coinbase: the ends of the tree, the shortest and the longest that fit a proof, and
    others."""
    fit = [index for index, each in enumerate(block.transactions) if index and len(each.raw) < MOST]
    if not fit:
        return []
    by_size = sorted(fit, key=lambda index: len(block.transactions[index].raw))
    return sorted({fit[0], fit[-1], by_size[0], by_size[-1], *random.sample(fit, min(number, len(fit)))})


def lines(height, random, number):
    """The proofs of a block, one a line, for `check_proofs`."""
    shown, raw = download(height)
    node, began = Node(height, shown, raw), time.monotonic()
    block = spv_evidence.Block(raw)
    took, coinbase = time.monotonic() - began, block.transactions[0].stripped
    # BIP 34: the coinbase's input starts with the height.
    require(coinbase[42:46] == bytes([3]) + height.to_bytes(3, "little"), f"Block {height} names another height")
    picked, made = chosen(block, random, number), []
    # The program reads the block anew for each proof.
    with patch.object(spv_evidence, "Block", lru_cache(maxsize=1)(spv_evidence.Block)):
        for index in picked:
            transaction = block.transactions[index]
            txid = transaction.txid
            # A payment is proven by its txid, and a refund with its witness, which each has.
            for way in ("txid", "witness", "apart") if transaction.witnesses else ("txid",):
                if way != "apart" and len(coinbase) >= MOST:
                    continue
                at, evidence = prove(node, txid, height, 8, way != "txid", way == "apart", height)
                require(at == height, "Expected the block's height")
                more = [coinbase.hex()] if way == "apart" else []
                made.append(" ".join([way, block.hash.hex(), txid.hex(), evidence.hex(), *more]))
    print(f"MAINNET block {height}: {len(raw):,} bytes, {len(block.transactions):,} transactions, a coinbase of "
          f"{len(coinbase):,} bytes, read in {took:.1f} s, {len(made)} proofs for {len(picked)} transactions",
          flush=True)
    return made


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("checker", type=Path, help="the example check_proofs of vault-spv, built with its pieces")
    parser.add_argument("--blocks", type=int, nargs="*", default=NOTABLE, help="the heights of some blocks")
    parser.add_argument("--latest", type=int, default=10, help="how many of the newest blocks")
    parser.add_argument("--proofs", type=int, default=12, help="for how many transactions of a block chosen by chance")
    args = parser.parse_args()
    tip = int(fetch("/blocks/tip/height"))
    random, proven = Random(tip), 0
    for height in [*args.blocks, *range(tip - args.latest + 1, tip + 1)]:
        made = lines(height, random, args.proofs)
        answer = subprocess.run([args.checker], input="\n".join(made), text=True, check=True,
                                stdout=subprocess.PIPE).stdout
        require(answer == f"{len(made)} proofs hold\n", f"Block {height}: {answer}")
        proven += len(made)
        time.sleep(1)
    print(f"PASS: the contract's verifier took all {proven} proofs")


if __name__ == "__main__":
    main()
