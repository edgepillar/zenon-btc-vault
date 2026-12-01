"""Replay public Bitcoin regtest blocks in a fresh, offline node."""

from hashlib import sha256
from io import BytesIO
from struct import pack, unpack

from regtest import require
from withdrawal_authorization import REGTEST_GENESIS


MAX_BLOCKS = 1_000
MAX_CHECKPOINT_BYTES = 1024 * 1024
HEADER_BYTES = 80


def check_regtest_chain(rpc, height, tip):
    require(type(height) is int and 0 <= height <= MAX_BLOCKS, "The regtest checkpoint height exceeds its bound")
    require(rpc.call("getblockhash", 0) == REGTEST_GENESIS and
            rpc.call("getnetworkinfo")["networkactive"] is False,
            "The checkpoint requires an offline regtest node")
    require(rpc.call("getblockcount") == height and rpc.call("getbestblockhash") == tip,
            "The regtest checkpoint tip differs")


def capture_blocks(rpc, height, tip):
    check_regtest_chain(rpc, height, tip)
    require(height > 0 and not rpc.call("getrawmempool"), "Capture requires a mined, quiet regtest chain")
    result = bytearray()
    for index in range(1, height + 1):
        block_hash = rpc.call("getblockhash", index)
        raw = bytes.fromhex(rpc.call("getblock", block_hash, 0))
        require(HEADER_BYTES < len(raw) and len(result) + 4 + len(raw) <= MAX_CHECKPOINT_BYTES,
                "The regtest checkpoint exceeded its byte limit")
        result.extend(pack(">I", len(raw)))
        result.extend(raw)
    check_regtest_chain(rpc, height, tip)
    require(not rpc.call("getrawmempool"), "The regtest mempool changed during capture")
    return bytes(result)


def restore_blocks(rpc, payload, height, tip, expected_digest):
    require(type(height) is int and 0 < height <= MAX_BLOCKS, "The regtest checkpoint height exceeds its bound")
    require(0 < len(payload) <= MAX_CHECKPOINT_BYTES and sha256(payload).hexdigest() == expected_digest,
            "The regtest checkpoint differs from its recorded digest")
    check_regtest_chain(rpc, 0, REGTEST_GENESIS)
    stream = BytesIO(payload)
    chain = []
    previous = bytes.fromhex(REGTEST_GENESIS)[::-1]
    for _ in range(height):
        length = stream.read(4)
        require(len(length) == 4, "The regtest checkpoint block length is incomplete")
        size, = unpack(">I", length)
        require(HEADER_BYTES < size <= len(payload) - stream.tell(), "The regtest checkpoint block size differs")
        block = stream.read(size)
        require(block[4:36] == previous, "A regtest checkpoint block does not extend its predecessor")
        previous = sha256(sha256(block[:HEADER_BYTES]).digest()).digest()
        chain.append((block, previous[::-1].hex()))
    require(not stream.read(1) and chain[-1][1] == tip, "The regtest checkpoint does not end at its selected tip")
    for index, (block, block_hash) in enumerate(chain, start=1):
        require(rpc.call("submitblock", block.hex()) is None and rpc.call("getblockhash", index) == block_hash,
                "Bitcoin Core refused an original regtest block")
    check_regtest_chain(rpc, height, tip)
