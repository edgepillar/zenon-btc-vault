"""What the programs of a deposit's owner share: the vault's state, their node's chain beside it, and proofs that a
transaction is in that chain.

A transaction whose block the checkpoint has passed is proven through header links to a stored checkpoint, whatever
chains others present. Above the checkpoint the node's chain must outweigh the vault's best tip or end at it.
"""

from __future__ import annotations

from dataclasses import dataclass

from regtest import require
from vault_evidence.spv_evidence import (
    REGTEST, Chain, NotInBlocks, Parameters, find_transaction, prove, room, stored_checkpoints)
from vault_evidence.spv_relayer import block_work


class Wait(Exception):
    """Why the owner has to wait, and the Momentum at which that ends where it is known."""

    def __init__(self, reason, wake_at=None):
        super().__init__(reason)
        self.wake_at = wake_at


@dataclass(frozen=True)
class Vault:
    """The vault's proven state. Hashes are in the header's own byte order. The checkpoint's hash is None until a
    finalization has stored one, and the best tip's until a call has presented a chain."""
    checkpoint: int
    checkpoint_hash: bytes | None
    momentum: int
    best_hash: bytes | None = None
    best_work: int | None = None
    first: int = 0
    parameters: Parameters = REGTEST


@dataclass(frozen=True)
class View:
    """What the owner's node shows: its active chain from the lowest block that a proof may need, the chain work at the
    vault's checkpoint, and the owner's transaction with its height, if the chain holds it."""
    chain: Chain
    checkpoint_work: int
    found: tuple | None = None

    def hash_at(self, height):
        inside = self.chain.start <= height <= self.chain.tip_height
        return self.chain.block(height).hash if inside else None

    def holds(self, block_hash):
        return any(block.hash == block_hash for block in self.chain.blocks)


def check_view(view, vault):
    """Waits for a node that follows the vault. The view is None while the node's tip is below the checkpoint."""
    if view is None or view.chain.tip_height < vault.checkpoint:
        raise Wait("The node's tip is below the vault's checkpoint")
    if vault.checkpoint_hash is not None and view.hash_at(vault.checkpoint) != vault.checkpoint_hash:
        raise Wait("The node's chain does not hold the vault's checkpoint")


def presented(view, vault, call):
    """The node's chain as far as `call` can carry it."""
    chain = view.chain
    top = min(chain.tip_height, vault.checkpoint + room(call, vault.parameters))
    return Chain(chain.start, chain.blocks[:top - chain.start + 1])


def work_from(chain, first):
    return sum(block_work(block.header) for block in chain.blocks[first - chain.start:])


def passes(view, vault, chain):
    """Whether the vault's fork choice takes a call that presents `chain`."""
    if vault.best_hash is None:
        return True
    work = view.checkpoint_work + work_from(chain, vault.checkpoint + 1)
    return work > vault.best_work or (work == vault.best_work and chain.blocks[-1].hash == vault.best_hash)


def prove_found(view, vault, call, confirmations, what):
    """The method and evidence of a call that proves the owner's transaction, which `what` names."""
    txid, height = view.found
    stored = stored_checkpoints(vault.checkpoint, vault.first)
    if height <= vault.checkpoint:
        return prove(view.chain, call, stored, txid=txid, vault=vault.parameters)
    chain = presented(view, vault, call)
    if chain.tip_height - height + 1 < confirmations:
        raise Wait(f"The {what} needs {confirmations} confirmations within what a call carries")
    if work_from(chain, height) < confirmations * block_work(view.chain.block(vault.checkpoint).header):
        raise Wait(f"The {what}'s confirmations carry less work than {confirmations} blocks at the checkpoint")
    if not passes(view, vault, chain):
        raise Wait("The vault has seen a chain at least as heavy as the node's")
    return prove(chain, call, stored, txid=txid, vault=vault.parameters)


def height_of(rpc, txid, vout, low, tip):
    """The height of a transaction's block. As long as nobody has spent its output `vout`, every node knows where it is.
    Otherwise a node with a transaction index names the block, and one without is asked for each block's transactions
    from the tip down to `low`."""
    unspent = rpc.call("gettxout", txid[::-1].hex(), vout, False)
    if unspent:
        height = rpc.call("getblockheader", unspent["bestblock"])["height"] - unspent["confirmations"] + 1
        if height > tip:
            raise NotInBlocks("The transaction's block came after the tip was read")
        return height
    return find_transaction(rpc, txid, low, tip)


def read_chain(rpc, vault, tip, found=None, also=()):
    """The view with the chain from the checkpoint, the found transaction and the heights in `also` on. The checkpoint's
    own block shows the difficulty that confirmations count."""
    start = min([vault.checkpoint, *also, *([] if found is None else [found[1]])])
    block = rpc.call("getblockhash", vault.checkpoint)
    work = int(rpc.call("getblockheader", block)["chainwork"], 16)
    whole = () if found is None else {found[1]}
    return View(Chain.from_rpc(rpc, start, tip, headers=True, whole=whole), work, found)


def hash_of(value):
    data = bytes.fromhex(value)
    require(len(data) == 32, "Expected a 32-byte hash")
    return data


def known(value, read):
    return None if value is None else read(value)


def vault_fields(vault, parameters):
    """The fields of `Vault` from the caller's JSON."""
    return {
        "checkpoint": vault["checkpoint"], "checkpoint_hash": known(vault["checkpointHash"], hash_of),
        "momentum": int(vault["momentum"]), "best_hash": known(vault["bestHash"], hash_of),
        "best_work": known(vault["bestWork"], lambda work: int(work, 16)), "first": vault.get("firstCheckpoint", 0),
        "parameters": parameters,
    }
