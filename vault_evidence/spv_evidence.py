"""Build the SPV-checked vault's evidence arguments from Bitcoin blocks.

A relayer reads blocks from Bitcoin Core and passes these bytes to the vault
in `research/zeno-multi-asset-vault/contract-spv`. The layouts are the ones
that `vault-spv` decodes, with big-endian integers:

- evidence: the header count (u16), the headers, then a proof;
- final evidence: a stored checkpoint's height (u32), then evidence whose
  headers end at that checkpoint;
- txid proof: the block height and the transaction's position (u32 each),
  the branch depth (u8), the txid branch, then the transaction (u16 length);
- witness proof: height, position and depth as above, the coinbase's txid
  branch, the transaction's wtxid branch, the witness reserved value, then
  the coinbase without witnesses and the transaction (u16 length each).

A block above the contract's checkpoint is proven with recent evidence:
headers from just above the checkpoint to the tip. A block at or below it is
proven with final evidence: headers from the block up to the lowest stored
checkpoint at or above it. The vault takes at most `Parameters.most` headers
above its checkpoint and a payload of MAX_PAYLOAD bytes, and the builder
refuses evidence beyond either. Settlement takes a payload of more than 8,192 bytes
in chunks, which is the caller's matter.

A proof draws on the transactions of one block, and evidence otherwise
carries headers alone, so the builder reads the blocks it presents by their
80-byte headers and only the block that holds the proven transaction whole.
It finds that block through the node's transaction index, if the node keeps
one, or else by reading each block's transaction list down from the tip.

The contract keeps the hashes of its first checkpoint, of every multiple of
MAX_ADVANCE that the checkpoint has passed, and of the current checkpoint,
so the current height alone gives the stored heights.
"""

import argparse
from dataclasses import dataclass
import json
from hashlib import sha256
from pathlib import Path
from struct import pack

from regtest import BitcoinRPC, RegtestError, RPCError, require


HEADER_SIZE = 80
# Above the checkpoint a call carries each header's version, Merkle root,
# time and nonce. The contract derives the previous hash and the bits.
COMPACT_HEADER_SIZE = 44
# The most bytes of payload that the vault takes, and that Settlement takes in
# one send.
MAX_PAYLOAD = 98_304
ONE_SEND = 8_192
MAX_BRANCH_DEPTH = 20
# One advance moves the checkpoint at most this many blocks.
MAX_ADVANCE = 48
WITNESS_COMMITMENT = bytes.fromhex("6a24aa21a9ed")

# Payload bytes besides the evidence: the 4-byte selector, the call's other
# arguments, and the evidence's 4-byte length.
OVERHEAD = {
    "advance_checkpoint": 4 + 4,
    "finalize_checkpoint": 4 + 4,
    # vout, depositor, asset, payout, recipient, output key, refund key
    "admit_funding": 4 + 4 + 20 + 32 + 8 + 32 + 32 + 32 + 4,
    # funding txid and vout
    "record_bitcoin_refund": 4 + 32 + 4 + 4,
    # funding txid, vout and the expected revision or claim input
    "hold_bitcoin_refund": 4 + 32 + 4 + 8 + 4,
    "reanchor_bitcoin_refund": 4 + 32 + 4 + 8 + 4,
    "replace_bitcoin_refund": 4 + 32 + 4 + 8 + 4,
    "approve_refund_delivery": 4 + 32 + 4 + 8 + 4,
}
FINAL = {
    "admit_funding": "admit_final_funding",
    "record_bitcoin_refund": "record_final_bitcoin_refund",
    "hold_bitcoin_refund": "hold_final_bitcoin_refund",
    "reanchor_bitcoin_refund": "reanchor_final_bitcoin_refund",
    "replace_bitcoin_refund": "replace_final_bitcoin_refund",
    "approve_refund_delivery": "approve_final_refund_delivery",
}
# The refund record and its replacement read the refund's witness through
# the coinbase commitment; the other calls prove txids.
WITNESS_CALLS = {"record_bitcoin_refund", "replace_bitcoin_refund"}


@dataclass(frozen=True)
class Parameters:
    """The constants of the vault's module that shape a relayer's calls. The
    defaults are the regtest fixture's; every deployment sets its own."""
    # MAX_HEADERS: the most headers above the checkpoint that one call
    # carries.
    most: int = 370
    # CHECKPOINT_DEPTH: the contract proposes a checkpoint this many blocks
    # below a presented tip.
    depth: int = 7
    # CHECKPOINT_DELAY: Momentums between a proposal and its finalization.
    delay: int = 30
    # PROPOSAL_LIFE: a finalization this many Momentums after the proposal
    # starts a second delay instead, unless its chain has `most` headers.
    life: int = 60

    @staticmethod
    def add_to(parser):
        for flag, field, meaning in (
                ("--max-headers", "most", "MAX_HEADERS, the most headers above the checkpoint that one call carries"),
                ("--depth", "depth", "CHECKPOINT_DEPTH, how far below the tip it proposes a checkpoint"),
                ("--delay", "delay", "CHECKPOINT_DELAY, the Momentums between a proposal and its finalization"),
                ("--life", "life", "PROPOSAL_LIFE, the age at which a proposal waits again")):
            default = getattr(REGTEST, field)
            parser.add_argument(flag, type=int, dest=field, default=default,
                                help=f"the vault's {meaning}; {default} in the regtest fixture")

    @staticmethod
    def of(args):
        require(args.depth > 0 and args.depth + MAX_ADVANCE <= args.most, "A call must carry the depth and a full move")
        require(0 < args.delay < args.life, "A proposal must live longer than its delay")
        return Parameters(args.most, args.depth, args.delay, args.life)


REGTEST = Parameters()


def hash256(data):
    return sha256(sha256(data).digest()).digest()


def _varint(data, offset):
    require(offset < len(data), "Truncated Bitcoin data")
    first = data[offset]
    if first < 0xFD:
        return first, offset + 1
    size = {0xFD: 2, 0xFE: 4, 0xFF: 8}[first]
    end = offset + 1 + size
    require(end <= len(data), "Truncated Bitcoin varint")
    return int.from_bytes(data[offset + 1:end], "little"), end


def _skip(data, offset, size):
    end = offset + size
    require(end <= len(data), "Truncated Bitcoin data")
    return end


class Transaction:
    """A transaction as a block serializes it, with its txid and wtxid."""

    def __init__(self, raw, stripped, outputs, witnesses):
        self.raw = raw
        self.stripped = stripped
        self.outputs = outputs
        self.witnesses = witnesses
        self.txid = hash256(stripped)
        self.wtxid = hash256(raw)


def parse_transaction(data, offset=0):
    start = offset
    offset = _skip(data, offset, 4)
    segwit = data[offset:offset + 2] == b"\x00\x01"
    if segwit:
        offset += 2
    body = offset
    inputs, offset = _varint(data, offset)
    require(inputs > 0, "A transaction needs an input")
    for _ in range(inputs):
        offset = _skip(data, offset, 36)
        length, offset = _varint(data, offset)
        offset = _skip(data, offset, length + 4)
    count, offset = _varint(data, offset)
    outputs = []
    for _ in range(count):
        value_end = _skip(data, offset, 8)
        length, script = _varint(data, value_end)
        offset = _skip(data, script, length)
        outputs.append((int.from_bytes(data[value_end - 8:value_end], "little"), data[script:offset]))
    body_end = offset
    witnesses = []
    if segwit:
        for _ in range(inputs):
            items, offset = _varint(data, offset)
            stack = []
            for _ in range(items):
                length, offset = _varint(data, offset)
                stack.append(data[offset:_skip(data, offset, length)])
                offset += length
            witnesses.append(stack)
    end = _skip(data, offset, 4)
    stripped = data[start:start + 4] + data[body:body_end] + data[offset:end]
    return Transaction(data[start:end], stripped, outputs, witnesses), end


def _merkle_root(leaves):
    level = list(leaves)
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [hash256(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


def merkle_branch(leaves, index):
    """The sibling hashes from a leaf to the root, leaf level first."""
    level = list(leaves)
    branch = []
    while len(level) > 1:
        branch.append(level[index ^ 1 if index ^ 1 < len(level) else index])
        if len(level) % 2:
            level.append(level[-1])
        level = [hash256(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
        index //= 2
    require(len(branch) <= MAX_BRANCH_DEPTH, "The Merkle branch is deeper than the verifier accepts")
    return branch


# Bitcoin Core sends a whole block as hex: up to twice the 4,000,000 bytes
# that a block may take, with room for the JSON around it.
BLOCK_RPC_LIMIT = 2 * 4_000_000 + 1024


class Block:
    def __init__(self, raw):
        require(len(raw) > HEADER_SIZE, "Truncated Bitcoin block")
        self.header = raw[:HEADER_SIZE]
        count, offset = _varint(raw, HEADER_SIZE)
        self.transactions = []
        for _ in range(count):
            transaction, offset = parse_transaction(raw, offset)
            self.transactions.append(transaction)
        require(offset == len(raw), "Trailing bytes after the block's transactions")
        require(self.transactions and _merkle_root([tx.txid for tx in self.transactions]) == raw[36:68],
                "The block's transactions do not match its Merkle root")
        self.raw = raw
        self.hash = hash256(self.header)
        self.prev_hash = raw[4:36]


class Header:
    """A block read by its header alone, which is all that the checkpoint
    calls present."""

    transactions = None

    def __init__(self, header):
        require(len(header) == HEADER_SIZE, "Expected an 80-byte block header")
        self.header = header
        self.hash = hash256(header)
        self.prev_hash = header[4:36]


class Chain:
    """Consecutive blocks; `blocks[0]` is at height `start`."""

    def __init__(self, start, blocks):
        require(start >= 0 and blocks, "Expected at least one block")
        for parent, block in zip(blocks, blocks[1:]):
            require(block.prev_hash == parent.hash, "The blocks do not link")
        self.start = start
        self.blocks = blocks

    @classmethod
    def from_rpc(cls, rpc, start, end=None, headers=False, whole=()):
        """The node's active chain from `start` to `end` or its tip. With
        `headers`, it reads each block's 80-byte header and not the whole
        block, which on mainnet can take megabytes, except at the heights in
        `whole`."""
        end = rpc.call("getblockcount") if end is None else end
        require(0 <= start <= end, "Expected a block range on the node's chain")

        def read(height):
            if headers and height not in whole:
                return Header(bytes.fromhex(rpc.call("getblockheader", rpc.call("getblockhash", height), False)))
            return Block(bytes.fromhex(kept_block(rpc, height, LOST, 0, limit=BLOCK_RPC_LIMIT)))
        return cls(start, [read(height) for height in range(start, end + 1)])

    @property
    def tip_height(self):
        return self.start + len(self.blocks) - 1

    def block(self, height):
        require(self.start <= height <= self.tip_height, f"Block {height} is outside the loaded range")
        return self.blocks[height - self.start]

    def headers(self, first, last):
        require(first <= last, "Expected a header range")
        return b"".join(self.block(height).header for height in range(first, last + 1))

    def locate(self, txid):
        """The height and index of `txid` among the blocks read whole."""
        whole = [(offset, block) for offset, block in enumerate(self.blocks) if block.transactions is not None]
        require(whole, "The chain was read by its headers alone")
        for offset, block in whole:
            for index, transaction in enumerate(block.transactions):
                if transaction.txid == txid:
                    return self.start + offset, index
        raise LookupError("The transaction is not in the loaded blocks")


# Why a proof or a search fails on a node that no longer has a block, or that is still downloading.
LOST = ("The node does not have block {height}. If it has pruned that, `getblockfrompeer {hash}` fetches it again, "
        "with the id of a peer that keeps all blocks (`NETWORK` in `getpeerinfo`). Or ask another node")
UNSEEN = ("The node does not have block {height}, and no block above that holds the transaction. If the transaction is "
          "younger, start the search higher. Or ask another node")


def kept_block(rpc, height, missing, *arguments, **more):
    """`getblock` for the block at `height`, which a pruned node keeps for some time only."""
    block_hash = rpc.call("getblockhash", height)
    try:
        return rpc.call("getblock", block_hash, *arguments, **more)
    except RPCError as error:
        if error.code != -1:
            raise
    raise RegtestError(missing.format(height=height, hash=block_hash))


class NotInBlocks(LookupError):
    """The transaction is in none of the blocks that were looked through."""


def find_transaction(rpc, txid, low, end):
    """The height of the block from `low` to `end` on the node's active chain
    that holds `txid`."""
    return find_one(rpc, [txid], low, end)[1]


def find_one(rpc, txids, low, end):
    """The one of these transactions that a block from `low` to `end` on the
    node's active chain holds, and the block's height. No two of them may fit
    one chain, as with the refunds of one output. A node with a transaction
    index names the block, and one whose mempool holds a transaction says so.
    Otherwise each block's transaction list is read, down from `end`, which
    finds a recent transaction within a few blocks."""
    shown = {txid[::-1].hex(): txid for txid in txids}
    for name, txid in shown.items():
        try:
            block_hash = rpc.call("getrawtransaction", name, True).get("blockhash")
        except RegtestError:
            continue
        if block_hash is None:
            raise NotInBlocks("The transaction waits in the node's mempool")
        header = rpc.call("getblockheader", block_hash)
        if header["confirmations"] > 0:
            if low <= header["height"] <= end:
                return txid, header["height"]
            if header["height"] < low:
                raise NotInBlocks("The transaction is below the loaded blocks")
    for height in range(end, low - 1, -1):
        held = shown.keys() & set(kept_block(rpc, height, UNSEEN, 1)["tx"])
        if held:
            return shown[held.pop()], height
    raise NotInBlocks("The transaction is not in the loaded blocks")


def _sized(data):
    require(len(data) < 1 << 16, "A proof transaction exceeds 65,535 bytes")
    return pack(">H", len(data)) + data


def tx_proof(chain, txid):
    """A txid proof with the block's coinbase and its branch, which fix the
    tree's depth (CVE-2017-12842). It carries both transactions without
    their witnesses, which no txid proof needs."""
    height, index = chain.locate(txid)
    require(index > 0, "A txid proof cannot prove the coinbase")
    block = chain.block(height)
    txids = [tx.txid for tx in block.transactions]
    coinbase_branch = merkle_branch(txids, 0)
    branch = merkle_branch(txids, index)
    return (pack(">IIB", height, index, len(branch)) + b"".join(coinbase_branch) + b"".join(branch)
            + _sized(block.transactions[0].stripped) + _sized(block.transactions[index].stripped))


def witness_proof(chain, txid, apart=False):
    """A proof with the transaction's witnesses. With `apart` it leaves the coinbase out, for a vault that has taken it
    in pieces."""
    height, index = chain.locate(txid)
    require(index > 0, "A witness proof cannot prove the coinbase")
    block = chain.block(height)
    coinbase = block.transactions[0]
    wtxids = [bytes(32)] + [tx.wtxid for tx in block.transactions[1:]]
    commitments = [script[6:38] for _, script in coinbase.outputs
                   if len(script) >= 38 and script[:6] == WITNESS_COMMITMENT]
    require(commitments and len(coinbase.witnesses) == 1 and len(coinbase.witnesses[0]) == 1 and
            len(coinbase.witnesses[0][0]) == 32, "Expected a BIP 141 witness commitment")
    reserved = coinbase.witnesses[0][0]
    require(hash256(_merkle_root(wtxids) + reserved) == commitments[-1],
            "The coinbase does not commit to the block's witnesses")
    coinbase_branch = merkle_branch([tx.txid for tx in block.transactions], 0)
    branch = merkle_branch(wtxids, index)
    return (pack(">IIB", height, index, len(branch)) + b"".join(coinbase_branch) + b"".join(branch)
            + reserved + _sized(b"" if apart else coinbase.stripped) + _sized(block.transactions[index].raw))


def compact(header):
    """The record of an 80-byte header that evidence above the checkpoint
    carries: all but the previous hash and the bits."""
    require(len(header) == HEADER_SIZE, "Expected an 80-byte header")
    return header[:4] + header[36:72] + header[76:]


def _counted(headers):
    count = len(headers) // HEADER_SIZE
    require(len(headers) % HEADER_SIZE == 0 and 0 < count < 1 << 16, "Expected whole headers")
    return count


def evidence(headers, proof=b""):
    """Evidence above the checkpoint from whole headers: their count, their
    compact records and the proof."""
    count = _counted(headers)
    records = b"".join(compact(headers[offset:offset + HEADER_SIZE])
                       for offset in range(0, len(headers), HEADER_SIZE))
    return pack(">H", count) + records + proof


def final_evidence(checkpoint_height, headers, proof=b""):
    """A final proof: the stored checkpoint's height, then the whole headers
    that link up to it and the proof."""
    return pack(">IH", checkpoint_height, _counted(headers)) + headers + proof


def _fit(call, argument):
    require(len(argument) + OVERHEAD[call] <= MAX_PAYLOAD,
            f"The {call} evidence exceeds the {MAX_PAYLOAD}-byte call payload; advance the checkpoint first")
    return argument


def advance_tip(chain, checkpoint_height, vault=REGTEST):
    """The tip that an advance presents: the node's tip, or the highest
    block that one call reaches."""
    return min(chain.tip_height, checkpoint_height + vault.most)


def presentation(chain, checkpoint_height, vault=REGTEST):
    """`advance_checkpoint` evidence that presents the node's chain: the
    headers above the checkpoint up to the tip, or as many as one call
    carries, whether or not the vault takes a proposal from it. An advance over a heavier chain
    succeeds without proposing one."""
    last = advance_tip(chain, checkpoint_height, vault)
    return _fit("advance_checkpoint", evidence(chain.headers(checkpoint_height + 1, last)))


def advance(chain, checkpoint_height, vault=REGTEST):
    """`advance_checkpoint` evidence, with the height the contract will
    propose: the headers above the checkpoint up to the tip, or as many as
    one call carries. `finalize_checkpoint` takes the same evidence once the
    proposal's delay has passed, while the chain still holds it."""
    last = advance_tip(chain, checkpoint_height, vault)
    require(last - vault.depth > checkpoint_height,
            "The tip is too close to the checkpoint to advance it")
    stored = min(last - vault.depth, checkpoint_height + MAX_ADVANCE)
    return presentation(chain, checkpoint_height, vault), stored


def finalization(chain, checkpoint_height, height):
    """`finalize_checkpoint` evidence with the headers above the checkpoint
    up to the proposal at `height` alone. The vault finalizes the highest
    waiting proposal whose delay has passed and which a chain holds, without
    fork choice, so a chain that is not heavier than the vault's best tip
    needs no headers above the highest proposal it holds."""
    require(checkpoint_height < height <= chain.tip_height, "The chain does not reach the proposal")
    return _fit("finalize_checkpoint", evidence(chain.headers(checkpoint_height + 1, height)))


def answer_proposal(chain, checkpoint_height, pending_height, pending_hash, vault=REGTEST):
    """What a relayer submits about the vault's pending checkpoint, from the
    node's chain: `finalize_checkpoint` once the proposal's delay has passed
    if the chain holds the proposed block, and otherwise
    `advance_checkpoint`, whose chain replaces the proposal when it is
    heavier than the vault's best tip. `pending_hash` is the stored hash, in
    the header's own byte order. Returns the method, its evidence, whether
    the chain holds the proposal, and the height that the call stores or
    proposes."""
    require(checkpoint_height < pending_height <= checkpoint_height + MAX_ADVANCE,
            "The proposal is not within one advance of the checkpoint")
    require(len(pending_hash) == 32, "Expected a 32-byte block hash")
    argument, proposed = advance(chain, checkpoint_height, vault)
    held = pending_height <= chain.tip_height and chain.block(pending_height).hash == pending_hash
    if held:
        return "finalize_checkpoint", argument, True, pending_height
    return "advance_checkpoint", argument, False, proposed


def stored_checkpoints(checkpoint, first=0):
    """The heights whose hashes the contract keeps once its checkpoint is
    at `checkpoint`: `first`, the multiples of MAX_ADVANCE above it, and the
    current checkpoint."""
    require(checkpoint >= first, "The checkpoint is below the first checkpoint")
    multiples = range((first // MAX_ADVANCE + 1) * MAX_ADVANCE, checkpoint + 1, MAX_ADVANCE)
    return sorted({first, *multiples, checkpoint})


def _final_top(stored, height):
    above = [stored_height for stored_height in stored if stored_height >= height]
    require(above, "No stored checkpoint is at or above the block")
    return min(above)


def room(call, vault=REGTEST):
    """The most headers above the checkpoint that `call` may carry. The vault
    delivers nothing from a chain of as many headers as one call carries."""
    return vault.most - (call == "approve_refund_delivery")


def prove(chain, call, stored, *, txid=None, height=None, vault=REGTEST):
    """The method and evidence for `call`, given the contract's stored
    checkpoint heights, the highest being the current checkpoint.

    `txid` names the transaction to prove; a hold names the anchor's
    `height` instead, since it proves only that the chain moved on."""
    require(call in FINAL, f"Unknown evidence call {call}")
    require((txid is None) == (call == "hold_bitcoin_refund") and (height is None) != (txid is None),
            "A hold takes the anchor height; the other calls take a txid")
    proof = b""
    if txid is not None:
        height, _ = chain.locate(txid)
        proof = witness_proof(chain, txid) if call in WITNESS_CALLS else tx_proof(chain, txid)
    checkpoint = max(stored)
    if height > checkpoint:
        most = room(call, vault)
        require(chain.tip_height - checkpoint <= most,
                f"The {call} evidence takes more than {most} headers; advance the checkpoint first")
        return call, _fit(call, evidence(chain.headers(checkpoint + 1, chain.tip_height), proof))
    top = _final_top(stored, height)
    return FINAL[call], _fit(call, final_evidence(top, chain.headers(height, top), proof))


# The calls whose evidence holds headers alone.
CHECKPOINT_CALLS = ("advance_checkpoint", "finalize_checkpoint", "answer_proposal")


def main():
    parser = argparse.ArgumentParser(description="Build an SPV-checked vault call argument from a Bitcoin Core node.")
    parser.add_argument("--rpc-port", type=int, required=True)
    parser.add_argument("--cookie", type=Path, required=True)
    stored = parser.add_mutually_exclusive_group(required=True)
    stored.add_argument("--checkpoint", type=int, help="the contract's current checkpoint height")
    stored.add_argument("--stored", help="the contract's stored checkpoint heights, comma-separated")
    parser.add_argument("--first-checkpoint", type=int, default=0,
                        help="the height of the contract's constant first checkpoint")
    Parameters.add_to(parser)
    parser.add_argument("call", choices=["advance_checkpoint", "finalize_checkpoint", "answer_proposal", *FINAL])
    parser.add_argument("--txid", help="the transaction to prove, in Bitcoin Core's byte order")
    parser.add_argument("--anchor-height", type=int, help="the anchor's height, for a hold")
    parser.add_argument("--pending-height", type=int, help="the pending checkpoint's height, for answer_proposal")
    parser.add_argument("--pending-hash", help="the pending checkpoint's stored hash in hex, for answer_proposal")
    args = parser.parse_args()
    vault = Parameters.of(args)
    if args.call == "answer_proposal":
        require(args.pending_height is not None and args.pending_hash is not None,
                "answer_proposal takes --pending-height and --pending-hash")
    if args.stored is None:
        stored = stored_checkpoints(args.checkpoint, args.first_checkpoint)
    else:
        stored = sorted({int(height) for height in args.stored.split(",")})
    rpc = BitcoinRPC(args.rpc_port, args.cookie)
    txid = bytes.fromhex(args.txid)[::-1] if args.txid else None
    # Evidence presents headers from the block it proves, or from just above
    # the checkpoint when that block is higher, so only the block that holds
    # the transaction is read whole.
    low, above = stored[0] + 1, stored[-1] + 1
    if args.call in CHECKPOINT_CALLS:
        chain = Chain.from_rpc(rpc, above, headers=True)
    elif txid is None or args.call == "hold_bitcoin_refund":
        start = low if args.anchor_height is None else max(low, min(args.anchor_height, above))
        chain = Chain.from_rpc(rpc, start, headers=True)
    else:
        end = rpc.call("getblockcount")
        height = find_transaction(rpc, txid, low, end)
        chain = Chain.from_rpc(rpc, min(height, above), end, headers=True, whole={height})
    if args.call == "answer_proposal":
        method, argument, held, checkpoint = answer_proposal(
            chain, stored[-1], args.pending_height, bytes.fromhex(args.pending_hash), vault)
        print(json.dumps({"method": method, "evidence": argument.hex(), "held": held, "checkpoint": checkpoint}))
        return
    if args.call in ("advance_checkpoint", "finalize_checkpoint"):
        argument, checkpoint = advance(chain, stored[-1], vault)
        print(json.dumps({"method": args.call, "evidence": argument.hex(), "checkpoint": checkpoint}))
        return
    method, argument = prove(chain, args.call, stored, txid=txid, height=args.anchor_height, vault=vault)
    print(json.dumps({"method": method, "evidence": argument.hex()}))


if __name__ == "__main__":
    main()
