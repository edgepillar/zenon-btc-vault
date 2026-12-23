"""Fetch a stretch of Bitcoin mainnet's headers from public nodes and check it.

    python3 -m vault_evidence.mainnet_headers <first height> <hash of the block before> <number> <file>

A deployment of the SPV vault can play the blocks up to today against the
contract with the parameters that it is going to pin, as
`tests/spv_vault_history.py` does. The nodes need no trust. The headers have
to follow the named block, and each has to carry the work of its target. The
target may change only where a difficulty period starts, and then as the
times of the period before say. The file holds 80 bytes for each header, as
`getblockheader` gives them.
"""

import argparse
from os import urandom
from pathlib import Path
import socket
from struct import pack
import time

from regtest import RegtestError, require
from vault_evidence.spv_evidence import HEADER_SIZE, hash256

PERIOD, TWO_WEEKS = 2_016, 14 * 86_400
EASIEST = 0xffff << 208
MAGIC, PORT, PROTOCOL = bytes.fromhex("f9beb4d9"), 8333, 70_016
SEEDS = ("seed.bitcoin.sipa.be", "dnsseed.bluematt.me", "seed.btc.petertodd.net", "seed.bitcoin.sprovoost.nl",
         "dnsseed.emzy.de", "seed.bitcoin.wiz.biz")


def target(bits):
    exponent, mantissa = bits >> 24, bits & 0x7fffff
    return mantissa << 8 * (exponent - 3) if exponent > 3 else mantissa >> 8 * (3 - exponent)


def next_bits(bits, seconds):
    """The bits of a period whose predecessor took so many seconds from its first block to its last."""
    value = min(target(bits) * min(max(seconds, TWO_WEEKS // 4), TWO_WEEKS * 4) // TWO_WEEKS, EASIEST)
    size = (value.bit_length() + 7) // 8
    mantissa = value >> 8 * (size - 3) if size > 3 else value << 8 * (3 - size)
    if mantissa & 0x800000:
        mantissa, size = mantissa >> 8, size + 1
    return size << 24 | mantissa


def check(headers, first, parent):
    """Checks consecutive headers from height `first` on, of which the first one follows the block `parent`. Returns the
    changes of the difficulty by height. The bits of the first header are its own claim, and so are those of the next
    period if the headers do not hold the whole one before."""
    require(headers and len(headers) % HEADER_SIZE == 0, "Expected whole headers")
    known, started, changes = None, None, {}
    for height, offset in enumerate(range(0, len(headers), HEADER_SIZE), first):
        header = headers[offset:offset + HEADER_SIZE]
        seconds, bits = (int.from_bytes(header[at:at + 4], "little") for at in (68, 72))
        require(header[4:36] == parent, f"Block {height} does not follow the one before")
        if known is not None:
            expected = known[0]
            if height % PERIOD == 0:
                expected = bits if started is None else next_bits(known[0], known[1] - started)
            require(bits == expected, f"Block {height} has another target")
            if bits != known[0]:
                changes[height] = target(known[0]) / target(bits) - 1
        parent = hash256(header)
        require(int.from_bytes(parent, "little") <= target(bits) <= EASIEST, f"Block {height} lacks its work")
        if height % PERIOD == 0:
            started = seconds
        known = bits, seconds
    return changes


class Peer:
    """A connection to a Bitcoin node, as far as asking for headers needs one."""

    def __init__(self, connection):
        self.connection = connection
        self.send(b"version", pack("<iQq", PROTOCOL, 0, int(time.time())) + bytes(52) + urandom(8) + bytes(6))
        missing = {b"version", b"verack"}
        while missing:
            command, _ = self.receive()
            if command == b"version":
                self.send(b"verack")
            missing.discard(command)

    def send(self, command, payload=b""):
        self.connection.sendall(MAGIC + command.ljust(12, b"\0") + pack("<I", len(payload)) + hash256(payload)[:4] +
                                payload)

    def read(self, size):
        data = b""
        while len(data) < size:
            part = self.connection.recv(size - len(data))
            if not part:
                raise OSError("the node closed the connection")
            data += part
        return data

    def receive(self):
        head = self.read(24)
        size = int.from_bytes(head[16:20], "little")
        if head[:4] != MAGIC or size > 4_000_000:
            raise OSError("no node of this network")
        command, payload = head[4:16].rstrip(b"\0"), self.read(size)
        if command == b"ping":
            self.send(b"pong", payload)
        return command, payload

    def headers_after(self, block_hash):
        """Up to 2,000 headers."""
        self.send(b"getheaders", pack("<I", PROTOCOL) + b"\1" + block_hash + bytes(32))
        while True:
            command, payload = self.receive()
            if command == b"headers":
                # A count of one or three bytes, and a zero after each header.
                start = 3 if payload[:1] == b"\xfd" else 1
                return b"".join(payload[at:at + HEADER_SIZE] for at in range(start, len(payload), HEADER_SIZE + 1))


def fetch(address, parent, number, headers, seconds=15):
    """Adds the headers after the block `parent` to `headers` until there are `number`, from one node."""
    with socket.create_connection(address, timeout=seconds) as connection:
        peer = Peer(connection)
        while len(headers) < HEADER_SIZE * number:
            last = hash256(bytes(headers[-HEADER_SIZE:])) if headers else parent
            more = peer.headers_after(last)
            if more[4:36] != last:
                raise OSError("the node has no headers after that block")
            headers += more[:HEADER_SIZE * number - len(headers)]


def nodes():
    for seed in SEEDS:
        try:
            found = socket.getaddrinfo(seed, PORT, socket.AF_INET, socket.SOCK_STREAM)
        except OSError:
            continue
        yield from [entry[4] for entry in found][:6]


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("first", type=int)
    parser.add_argument("parent", help="the hash of the block before the first one, as nodes show it")
    parser.add_argument("number", type=int)
    parser.add_argument("file", type=Path)
    args = parser.parse_args()
    parent = bytes.fromhex(args.parent)[::-1]
    require(args.first > 0 and args.number > 0 and len(parent) == 32, "Expected a height, a block hash and a number")
    headers = bytearray()
    for address in nodes():
        try:
            fetch(address, parent, args.number, headers)
            break
        except OSError as error:
            print(f"{address[0]}: {error}", flush=True)
    if len(headers) < HEADER_SIZE * args.number:
        raise RegtestError("No node gave all of these headers")
    changes = check(bytes(headers), args.first, parent)
    args.file.write_bytes(headers)
    last = hash256(bytes(headers[-HEADER_SIZE:]))[::-1].hex()
    print(f"Blocks {args.first} to {args.first + args.number - 1}, the last one {last}")
    for height, change in changes.items():
        print(f"Block {height} changes the difficulty by {change:+.2%}")


if __name__ == "__main__":
    main()
