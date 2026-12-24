"""Ask Bitcoin Core about a random tree of blocks, for the light client.

`research/zeno-multi-asset-vault/light-client` checks headers and picks the best
chain by itself. Its own tests compare it with a model from the same hands, so
this script takes Bitcoin Core as the judge. Miners extend any recent block of a
regtest chain, some with too little work, a forbidden time or an old version, and
some blocks arrive twice or before their parent. The node gets each block, and
its answers go into a file, one line each:

    block <the node's time> <header> <answer> <hash of the best block>
    confirmations <hash> <number, or -1 beside the best chain>

Hashes are in the headers' byte order. `light-client/tests/core.rs` gives the
same headers to the client and compares it with the answers.
"""

import argparse
import base64
import json
import random
from contextlib import closing
from http.client import HTTPConnection
from pathlib import Path
from typing import NamedTuple

from regtest import require, start_regtest
from withdrawal_authorization import REGTEST_GENESIS

from tests.regtest_vault_spv_core import GENESIS_TIME, sha256d, var_bytes


BITS = 0x207FFFFF
# How far a header's time may run ahead of the node's.
FUTURE = 2 * 60 * 60
# A branch leaves the best chain at most this many blocks below its tip, so the
# client's root, which lies deeper, never passes the place.
FORK = 24
# How many ancestors count for a block's median time past. The first blocks have
# fewer, where the client's root always has all of them, so no branch starts below.
ANCESTORS = 10
ANSWERS = {None, "inconclusive", "duplicate", "duplicate-inconclusive", "high-hash", "time-too-old", "time-too-new",
           "prev-blk-not-found"}


class Block(NamedTuple):
    hash: bytes
    parent: bytes
    height: int
    time: int
    header: bytes
    body: bytes


def coinbase(height, extra):
    """A coinbase that pays nothing to anyone. Its script starts with the height, as BIP 34 asks."""
    if height <= 16:
        number = bytes([0x50 + height])
    else:
        number = var_bytes(height.to_bytes((height.bit_length() + 8) // 8, "little"))
    script = number + var_bytes(extra)
    return ((2).to_bytes(4, "little") + b"\x01" + bytes(32) + b"\xff" * 4 + var_bytes(script) + b"\xff" * 4
            + b"\x01" + bytes(8) + var_bytes(b"\x51") + bytes(4))


def mine(parent, time, version, works, rng):
    """A block on `parent` whose hash meets regtest's target or, if not `works`, just does not."""
    transaction = coinbase(parent.height + 1, rng.randbytes(8))
    start = (version.to_bytes(4, "little") + parent.hash + sha256d(transaction) + time.to_bytes(4, "little")
             + BITS.to_bytes(4, "little"))
    for nonce in range(1 << 16):
        header = start + nonce.to_bytes(4, "little")
        block = sha256d(header)
        # The target is 7fffff and zeros, from the highest byte down.
        if (block[31] < 0x80 and block[29:] != b"\xff\xff\x7f") == works:
            return Block(block, parent.hash, parent.height + 1, time, header, b"\x01" + transaction)
    raise RuntimeError("Expected a nonce")


class Node:
    """Calls the node over one connection. `BitcoinRPC` opens one for every call, and a world makes thousands."""

    def __init__(self, rpc):
        self.connection = HTTPConnection("127.0.0.1", rpc.port, timeout=15)
        login = base64.b64encode(rpc.cookie.read_bytes().strip()).decode("ascii")
        self.headers = {"Authorization": "Basic " + login, "Content-Type": "application/json"}

    def call(self, method, *params):
        body = json.dumps({"jsonrpc": "2.0", "id": "world", "method": method, "params": params})
        self.connection.request("POST", "/", body, self.headers)
        response = json.loads(self.connection.getresponse().read())
        require("error" not in response, f"Expected an answer to {method}")
        return response["result"]

    def close(self):
        self.connection.close()


class World:
    """The blocks that the node keeps, those that it refused, and its answers."""

    def __init__(self, node, seed):
        require(node.call("getbestblockhash") == REGTEST_GENESIS, "Expected a chain without blocks above genesis")
        self.node = node
        self.rng = random.Random(seed)
        self.now = GENESIS_TIME + 600
        genesis = Block(bytes.fromhex(REGTEST_GENESIS)[::-1], bytes(32), 0, GENESIS_TIME, b"", b"")
        self.kept = {genesis.hash: genesis}
        self.refused = []
        self.best = genesis
        self.lines = [f"core {node.call('getnetworkinfo')['subversion']}"]

    def ancestors(self, block):
        while block.height > 0:
            yield block
            block = self.kept[block.parent]
        yield block

    def median(self, block):
        """The median time past of a block that the node keeps."""
        times = sorted(block.time for block, _ in zip(self.ancestors(block), range(ANCESTORS + 1)))
        return times[len(times) // 2]

    def near(self, blocks):
        """Those of the kept `blocks` that leave the best chain not too far below its tip."""
        lowest = max(self.best.height - FORK, ANCESTORS)

        def base(block):
            return next(older for older in self.ancestors(block) if older.height <= lowest)

        return [block for block in blocks if block.height >= lowest and base(block) == base(self.best)]

    def new(self):
        """A new block. Its parent, its time, its version or its work may be wrong."""
        rng = self.rng
        if self.refused and rng.random() < 0.03:
            parent = rng.choice(self.refused[-5:])
            return mine(parent, parent.time + 1, 4, True, rng)
        # Most miners stay with the newest block, so a branch often overtakes the best chain.
        recent = self.near(list(self.kept.values())[-60:])
        parent = rng.choices([recent[-1], self.best, rng.choice(recent[-8:]), rng.choice(recent)], [80, 6, 13, 1])[0]
        median = self.median(parent)
        time = max(median + 1, min(self.now + rng.randrange(-1800, 1800), self.now + FUTURE))
        if rng.random() < 0.15:
            time = rng.choice([median, median + 1, median - rng.randrange(600), self.now + FUTURE,
                               self.now + FUTURE + 1, self.now + FUTURE + rng.randrange(3600)])
        version = rng.choice([4, 0x20000000, 0x3FFFE000, 0x7FFFFFFF])
        if rng.random() < 0.04:
            version = rng.choice([0, 1, 2, 3, 0x80000004, 0xFFFFFFFF])
        return mine(parent, time, version, rng.random() > 0.04, rng)

    def give(self, block):
        """Gives a block to the node and writes down what it says."""
        self.node.call("setmocktime", self.now)
        answer = self.node.call("submitblock", (block.header + block.body).hex())
        require(answer in ANSWERS or answer.startswith("bad-version("), f"Expected an answer that the test knows, not {answer}")
        if answer in (None, "inconclusive"):
            self.kept[block.hash] = block
        elif block.hash not in self.kept:
            self.refused.append(block)
        self.best = self.kept[bytes.fromhex(self.node.call("getbestblockhash"))[::-1]]
        self.lines.append(f"block {self.now} {block.header.hex()} {answer or 'accepted'} {self.best.hash.hex()}")

    def ask(self):
        """Asks how many confirmations a recent block has."""
        block = self.rng.choice(list(self.kept.values())[-80:])
        header = self.node.call("getblockheader", block.hash[::-1].hex())
        self.lines.append(f"confirmations {block.hash.hex()} {header['confirmations']}")

    def step(self):
        rng = self.rng
        self.now += rng.randrange(3600) if rng.random() < 0.05 else rng.randrange(300)
        if rng.random() < 0.06:
            # Someone sends a block again, perhaps one that came too early.
            known = self.near(list(self.kept.values())[-20:])
            parents = {block.hash for block in self.near(list(self.kept.values())[-60:])}
            self.give(rng.choice(known + [block for block in self.refused[-20:] if block.parent in parents]))
        else:
            self.give(self.new())
        self.ask()


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("datadir", type=Path)
    parser.add_argument("bitcoind", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--blocks", type=int, default=2000)
    args = parser.parse_args()
    with start_regtest(args.bitcoind, args.datadir, disable_wallet=True) as rpc, closing(Node(rpc)) as node:
        world = World(node, args.seed)
        for _ in range(ANCESTORS):
            world.now += 600
            world.give(mine(world.best, world.now, 4, True, world.rng))
        require(world.best.height == ANCESTORS, "Expected the first blocks in one chain")
        for _ in range(args.blocks - ANCESTORS):
            world.step()
    args.output.write_text("".join(line + "\n" for line in world.lines), encoding="ascii")
    print(f"PASS: Bitcoin Core judged {args.blocks} blocks and kept {len(world.kept) - 1}, "
          f"{world.best.height} of them in its best chain", flush=True)


if __name__ == "__main__":
    main()
