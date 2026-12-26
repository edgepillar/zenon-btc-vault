"""Measure how much of one send's payload the coinbase takes in mainnet blocks.

`record_bitcoin_refund` proves the refund through the block's witness
commitment, so its proof carries the block's coinbase without witnesses.
This script samples mainnet blocks from an Esplora API (mempool.space by
default) and records, for each block, its transaction count and the
stripped size of its coinbase. Before recording a block it checks that the
reported header fields hash to the block hash and that the coinbase bytes
hash to the reported coinbase txid. The transaction count is the API's.
`pool` does the same with the last blocks of one mining pool, as the API
assigns them. A pool that pays its miners from the coinbase has the longest.

`summarize` turns a sample into the room that one send leaves for headers
next to the vault's refund in each block. Settlement takes a longer payload in
chunks.

Usage, from the repository root:
    python3 -B research/zeno-multi-asset-vault/coinbase-sample/sample.py fetch --tip <height> <output.json>
    python3 -B research/zeno-multi-asset-vault/coinbase-sample/sample.py pool --tip <height> <name> <output.json>
    python3 -B research/zeno-multi-asset-vault/coinbase-sample/sample.py summary <sample.json>
"""

import argparse
import hashlib
import json
import struct
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))

from vault_evidence.spv_evidence import HEADER_SIZE, ONE_SEND, OVERHEAD, parse_transaction  # noqa: E402

API = "https://mempool.space/api"
# The vault's CSV refund with its script-path witness, as Bitcoin Core
# mined it in `vault-spv/tests/core-regtest.txt`.
REFUND_BYTES = 233
# The largest final link: a finalization keeps a checkpoint hash at every
# multiple of 48, so a block is never more than 48 headers below one.
FINAL_LINK = 48
# The fewest headers recent evidence carries: the refund block and its six
# descendants.
RECENT_LINK = 7
LARGE_COINBASE = 1000
FIELDS = ["height", "hash", "tx_count", "coinbase_stripped_bytes", "coinbase_bytes"]


def hash256(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def fetch(path, binary=False, attempts=5):
    request = urllib.request.Request(API + path, headers={"User-Agent": "coinbase-sample"})
    for attempt in range(attempts):
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                data = response.read(8_000_000)
            return data if binary else json.loads(data)
        except (urllib.error.URLError, TimeoutError) as error:
            if attempt == attempts - 1:
                raise
            print(f"retry {path}: {error}", file=sys.stderr)
            time.sleep(2 ** attempt)
    raise AssertionError("unreachable")


def header_hash(block):
    header = (struct.pack("<I", block["version"]) + bytes.fromhex(block["previousblockhash"])[::-1]
              + bytes.fromhex(block["merkle_root"])[::-1]
              + struct.pack("<III", block["timestamp"], block["bits"], block["nonce"]))
    assert len(header) == HEADER_SIZE
    return hash256(header)[::-1].hex()


def measured(block, pace):
    """The record of a block that the API describes, once its header and its coinbase fit their hashes."""
    if header_hash(block) != block["id"]:
        raise ValueError(f"Block {block['height']}: the header fields do not hash to its id")
    txid = fetch(f"/block/{block['id']}/txid/0", binary=True).decode("ascii")
    raw = bytes.fromhex(fetch(f"/tx/{txid}/hex", binary=True).decode("ascii"))
    coinbase, end = parse_transaction(raw)
    if end != len(raw) or coinbase.txid[::-1].hex() != txid:
        raise ValueError(f"Block {block['height']}: the coinbase bytes do not hash to its txid")
    time.sleep(pace)
    return [block["height"], block["id"], block["tx_count"], len(coinbase.stripped), len(raw)]


def pool_of(block):
    return block.get("extras", {}).get("pool", {}).get("name")


def sample(tip, blocks, stride, pace):
    """Every `stride`-th block from `tip` down over `blocks` heights."""
    wanted = set(range(tip, tip - blocks, -stride))
    records, pools = [], {}
    for page in range(tip, tip - blocks, -10):
        for block in fetch(f"/blocks/{page}"):
            if block["height"] not in wanted:
                continue
            records.append(measured(block, pace))
            if records[-1][3] > LARGE_COINBASE:
                pools[str(block["height"])] = pool_of(fetch(f"/v1/block/{block['id']}"))
    records.sort()
    if len(records) != len(wanted):
        raise ValueError(f"Expected {len(wanted)} blocks, found {len(records)}")
    return {"source": API, "tip": tip, "blocks": blocks, "stride": stride, "fields": FIELDS, "records": records,
            "large_coinbase_pools": pools}


def pool_sample(name, tip, blocks, pace):
    """The last `blocks` blocks of the pool `name` up to `tip`."""
    records, pools, below = [], {}, tip + 1
    while len(records) < blocks:
        # The API gives the blocks below a height, the newest first.
        page = [block for block in fetch(f"/v1/mining/pool/{name}/blocks/{below}") if block["height"] < below]
        if not page:
            raise ValueError(f"Expected {blocks} blocks, found {len(records)}")
        for block in page[:blocks - len(records)]:
            records.append(measured(block, pace))
            if records[-1][3] > LARGE_COINBASE:
                pools[str(block["height"])] = pool_of(block)
        below = page[-1]["height"]
    records.sort()
    return {"source": API, "tip": tip, "pool": name, "blocks": blocks, "fields": FIELDS, "records": records,
            "large_coinbase_pools": pools}


def depth(tx_count):
    return (tx_count - 1).bit_length()


def witness_proof_bytes(tx_count, coinbase_stripped, refund=REFUND_BYTES):
    """height, index and depth; the coinbase txid and refund wtxid branches;
    the witness reserved value; then both transactions with u16 lengths."""
    return 4 + 4 + 1 + 64 * depth(tx_count) + 32 + 2 + coinbase_stripped + 2 + refund


def header_room(tx_count, coinbase_stripped, final):
    """Headers that fit next to the refund's witness proof in one call."""
    prefix = 4 + 2 if final else 2
    room = ONE_SEND - OVERHEAD["record_bitcoin_refund"] - prefix
    return (room - witness_proof_bytes(tx_count, coinbase_stripped)) // HEADER_SIZE


def percentile(values, fraction):
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(fraction * len(ordered)))]


def summarize(data):
    records = data["records"]
    sizes = [r[3] for r in records]
    final = [header_room(r[2], r[3], True) for r in records]
    recent = [header_room(r[2], r[3], False) for r in records]
    short = [r for r, room in zip(records, final) if room < FINAL_LINK]
    return {
        "blocks": len(records),
        "heights": [records[0][0], records[-1][0]],
        "coinbase_median": percentile(sizes, 0.5),
        "coinbase_p90": percentile(sizes, 0.9),
        "coinbase_p99": percentile(sizes, 0.99),
        "coinbase_max": max(sizes),
        "depth_max": max(depth(r[2]) for r in records),
        "final_room_min": min(final),
        "below_final_link": len(short),
        "below_recent_link": sum(room < RECENT_LINK for room in recent),
        "below_final_link_pools": sorted({data["large_coinbase_pools"].get(str(r[0])) or "unknown" for r in short}),
        "large_coinbases": sum(size > LARGE_COINBASE for size in sizes),
        "large_coinbase_pools": sorted(set(data["large_coinbase_pools"].values())),
        "deepest_blocks": sum(depth(r[2]) == max(depth(q[2]) for q in records) for r in records),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    fetch_command = commands.add_parser("fetch")
    fetch_command.add_argument("--tip", type=int, required=True)
    fetch_command.add_argument("--blocks", type=int, default=2016)
    fetch_command.add_argument("--stride", type=int, default=4)
    pool_command = commands.add_parser("pool")
    pool_command.add_argument("--tip", type=int, required=True)
    pool_command.add_argument("--blocks", type=int, default=200)
    pool_command.add_argument("name", help="as the API's addresses name the pool, such as ocean")
    for command in (fetch_command, pool_command):
        command.add_argument("--pace", type=float, default=0.3)
        command.add_argument("output", type=Path)
    summary_command = commands.add_parser("summary")
    summary_command.add_argument("sample", type=Path)
    args = parser.parse_args()
    if args.command != "summary":
        data = (sample(args.tip, args.blocks, args.stride, args.pace) if args.command == "fetch"
                else pool_sample(args.name, args.tip, args.blocks, args.pace))
        args.output.write_text(json.dumps(data, separators=(",", ":")) + "\n")
    print(json.dumps(summarize(json.loads((args.sample if args.command == "summary" else args.output).read_text())),
                     indent=1))


if __name__ == "__main__":
    main()
