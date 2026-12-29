"""A Bitcoin node of headers alone, on the network's own blocks, for a rehearsal of a deployment on mainnet.

A whole mainnet node needs hundreds of gigabytes and days. The light vault's relayer asks its node for heights, hashes
and headers only, and this answers those questions as Bitcoin Core does. It takes the headers from public nodes, which
need no trust: each header has to follow a known block and to carry the work of its target, and the target may change
only as the rules say. It answers once it is level with the network. Then it looks for new blocks every half a minute,
with another node each time, and keeps the chain with the most work.

    python3 -m tests.header_node serve <port> <cookie file> <first height> <hash of the block before>
    python3 -m tests.header_node root <port> <cookie file> <headers file> [<height>]

`root` picks a block for the vault to start from, some 590 blocks below the tip as for a deployment, and writes the
headers that `contract-light-client/check.sh` needs for it. It prints the first one's height and the root's. It takes no
root from a node that still catches up with the network, since that one would lie too deep. With the height of a root
that somebody else has picked it writes the headers around that block, from this node's own chain.
"""

import argparse
import base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import secrets
import socket
import sys
import threading
import time

from regtest import BitcoinRPC, RegtestError, require
from vault_evidence.mainnet_headers import PERIOD, Peer, check, fetch, nodes
from vault_evidence.proofs import write_private
from vault_evidence.spv_evidence import HEADER_SIZE, hash256
from vault_evidence.spv_relayer import block_work

# `check.sh` takes the block so far above the first header as the root.
ABOVE_FIRST = 1_844
DEEP = 590
# How far below the tip a look for new blocks starts, so that it sees another branch too.
BACK = 10
LOOK_SECONDS = 30
# With an older block at its tip a node is behind the network. The light vault's programs allow as much.
AGE_SECONDS = 180 * 60


def age(header):
    """How long ago a header was made, by its own word."""
    return time.time() - int.from_bytes(header[68:72], "little")


class Headers:
    """The best chain known, from the height `first` on. `parent` is the hash of the block before."""

    def __init__(self, first, parent, headers=b""):
        self.first, self.parent, self.lock = first, parent, threading.Lock()
        self.headers, self.hashes, self.heights, self.works = [], [], {}, []
        if headers:
            self.take(0, headers)

    @property
    def tip(self):
        return self.first + len(self.headers) - 1

    def take(self, kept, more):
        """Goes on with other headers after the first `kept` ones, if they are valid and the chain gains work."""
        require(len(more) % HEADER_SIZE == 0, "Expected whole headers")
        chain = self.headers[:kept] + [more[at:at + HEADER_SIZE] for at in range(0, len(more), HEADER_SIZE)]
        check(b"".join(chain), self.first, self.parent)
        works, total = [], 0
        for header in chain:
            total += block_work(header)
            works.append(total)
        if self.works and total <= self.works[-1]:
            return False
        hashes = [hash256(header) for header in chain]
        with self.lock:
            self.headers, self.hashes, self.works = chain, hashes, works
            self.heights = {block_hash: self.first + at for at, block_hash in enumerate(hashes)}
        return True

    def look(self, peer):
        """Asks a node for what comes after a block a little below the tip."""
        kept = max(len(self.headers) - BACK, 1)
        more = peer.headers_after(self.hashes[kept - 1])
        require(more[4:36] == self.hashes[kept - 1], "The node does not know this chain")
        return self.take(kept, more)

    def answer(self, method, params):
        """What Bitcoin Core's RPC would say, or a LookupError."""
        with self.lock:
            if method == "getblockcount":
                return self.tip
            if method == "getblockchaininfo":
                return {"warnings": []}
            if method == "getblockhash":
                if not self.first <= params[0] <= self.tip:
                    raise LookupError("Block height out of range")
                return self.hashes[params[0] - self.first][::-1].hex()
            if method == "getblockheader":
                height = self.heights.get(bytes.fromhex(params[0])[::-1])
                if height is None:
                    raise LookupError("Block not found")
                header = self.headers[height - self.first]
                if params[1:] == [False]:
                    return header.hex()
                # The work counts from the first header. Two such nodes compare their chains alike.
                return {"hash": params[0], "height": height, "confirmations": self.tip - height + 1,
                        "chainwork": f"{self.works[height - self.first]:064x}",
                        "time": int.from_bytes(header[68:72], "little")}
        raise LookupError("Method not found")


def follow(headers, addresses, wait=time.sleep, level=False):
    """Looks for new blocks with one node after another, for good or until the chain is `level` with the network."""
    while True:
        for address in addresses():
            if level and age(headers.headers[-1]) < AGE_SECONDS:
                return
            try:
                with socket.create_connection(address, timeout=15) as connection:
                    if headers.look(Peer(connection)):
                        print(f"HEADER_NODE tip {headers.tip} {headers.hashes[-1][::-1].hex()}", flush=True)
            except (OSError, RegtestError) as error:
                # Many public nodes are full or gone. The next one is asked soon.
                print(f"HEADER_NODE a node did not help: {error}", flush=True)
                wait(LOOK_SECONDS / 10)
                continue
            wait(0 if level else LOOK_SECONDS)
        wait(LOOK_SECONDS)


def server(headers, port, cookie):
    expected = "Basic " + base64.b64encode(cookie.encode()).decode("ascii")

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            asked = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            status, answer = 200, {"result": None, "error": None, "id": asked.get("id")}
            if not secrets.compare_digest(self.headers.get("Authorization", ""), expected):
                status = 401
            else:
                try:
                    answer["result"] = headers.answer(asked["method"], asked.get("params", []))
                except LookupError as error:
                    status, answer["error"] = 500, {"code": -8, "message": str(error)}
            body = json.dumps(answer).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_):
            """Each round of a relayer asks many questions."""

    return ThreadingHTTPServer(("127.0.0.1", port), Handler)


def serve(port, cookie_file, first, parent):
    headers = Headers(first, parent)
    raw = bytearray()
    for address in nodes():
        # A node that has no more headers ends the first look with an error, and what it gave counts.
        try:
            fetch(address, parent, 1_000_000, raw)
        except OSError as error:
            print(f"HEADER_NODE a node has given {len(raw) // HEADER_SIZE} headers: {error}", flush=True)
        if raw and headers.take(0, bytes(raw)):
            break
        raw.clear()
    require(headers.headers, "No node gave any headers")
    # That node may have stopped halfway.
    follow(headers, nodes, level=True)
    print(f"HEADER_NODE tip {headers.tip} {headers.hashes[-1][::-1].hex()}", flush=True)
    cookie = f"__cookie__:{secrets.token_hex(32)}"
    with server(headers, port, cookie) as listener:
        write_private(cookie_file, cookie.encode())
        threading.Thread(target=follow, args=(headers, nodes), daemon=True).start()
        listener.serve_forever()


def root_below(tip):
    """The root for a deployment: `DEEP` blocks below the tip, or somewhat deeper, so that the first of the headers
    that `check.sh` takes lies no higher than the start of the root's difficulty period."""
    root = tip - DEEP
    return min(root, root - root % PERIOD + ABOVE_FIRST)


def pick(rpc, file, root=None):
    def header(height):
        return bytes.fromhex(rpc.call("getblockheader", rpc.call("getblockhash", height), False))

    tip = rpc.call("getblockcount")
    behind = age(header(tip))
    require(behind < AGE_SECONDS, f"The node's newest block, {tip}, is {behind / 3_600:.0f} hours old. Wait until the "
            "node has caught up with the network")
    last = tip
    if root is None:
        root = root_below(tip)
    else:
        # A deployment leaves as many blocks above its root. The tests need no more, and years later there are many.
        last = root + DEEP
        require(last <= tip, f"Block {root} lies {tip - root} blocks below the node's tip, and a root at least {DEEP}")
        require(root == root_below(last), f"Block {root} lies too late in its difficulty period for a root")
    first = root - ABOVE_FIRST
    file.write_bytes(b"".join(map(header, range(first, last + 1))))
    return {"first": first, "root": root, "tip": tip, "hash": rpc.call("getblockhash", root)}


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("serve", "root"):
        each = commands.add_parser(name)
        each.add_argument("port", type=int)
        each.add_argument("cookie", type=Path)
        if name == "serve":
            each.add_argument("first", type=int)
            each.add_argument("parent", help="the hash of the block before the first one, as nodes show it")
        else:
            each.add_argument("headers", type=Path)
            each.add_argument("height", type=int, nargs="?", help="the height of the root, if somebody has picked it")
    args = parser.parse_args()
    if args.command == "serve":
        serve(args.port, args.cookie, args.first, bytes.fromhex(args.parent)[::-1])
    else:
        print(json.dumps(pick(BitcoinRPC(args.port, args.cookie), args.headers, args.height)))


if __name__ == "__main__":
    try:
        main()
    except RegtestError as error:
        sys.exit(str(error))
