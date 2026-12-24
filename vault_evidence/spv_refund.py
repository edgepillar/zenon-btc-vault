"""Decide the next step towards a deposit's refund from the SPV-checked vault.

A depositor who has taken its bitcoin back with a CSV refund gets its deposit
from the vault in four calls: `record` proves the refund, `claim` starts the
delivery delay, and `approve` proves the refund once more and pays. When a
heavier chain drops the refund's block, `hold` puts the record on hold, which
cancels the claim, and `reanchor` proves the same refund in its new block or
`replace` another refund of the deposit, such as one with a higher fee. Then
the owner claims again.

`decide` compares the vault's proven state with the owner's Bitcoin node and
returns the next of these calls, or `wait` with the reason and, where it is
known, the Momentum at which the wait ends. It names a call only if the vault
takes it in the state that it was given, so a call that fails lost a race
against another one, and the next round decides again. `delivered` ends the
way: the domain's executor then sends the deposit to the owner's account.

A refund whose block the checkpoint has passed is proven through header links
to a stored checkpoint, whatever chains others present. Above the checkpoint
the node's chain must outweigh the vault's best tip or end at it, and a
delivery must hold that tip. The [standing relayer](spv_relayer.py) keeps the
public chain the vault's best tip, so the owner only waits for it.

The caller passes the state as one JSON object: `vault` with the checkpoint's
height and hash, the Momentum that stored it, the best tip's hash and work,
the Momentum of the last reorganization and the frontier Momentum, `deposit`
with the leaves of the deposit's output, and `refunds`, the txids of every
refund that the owner has signed for it, as Bitcoin Core shows them.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
from pathlib import Path

from regtest import BitcoinRPC, RegtestError, require
from vault_evidence.spv_evidence import (
    REGTEST, Chain, NotInBlocks, Parameters, find_transaction, prove, stored_checkpoints)
from vault_evidence.spv_relayer import block_work


HELD = bytes(32)
CALLS = {
    "record": "record_bitcoin_refund", "hold": "hold_bitcoin_refund", "reanchor": "reanchor_bitcoin_refund",
    "replace": "replace_bitcoin_refund", "approve": "approve_refund_delivery",
}


@dataclass(frozen=True)
class Delays:
    """More constants of the vault's module. The defaults are the regtest
    fixture's; every deployment sets its own."""
    # REFUND_CONFIRMATIONS: the refund's block and its descendants, which
    # must also carry the work of as many blocks as the checkpoint's.
    confirmations: int = 7
    # DELIVERY_DELAY: Momentums between a claim, or a reorganization of the
    # best tip, and a delivery.
    delivery: int = 60
    # CLAIM_LIFE: a claim this many Momentums old has to be made again.
    life: int = 120
    # MOVE_DELAY: Momentums between a move of the checkpoint and a delivery
    # from above it.
    move: int = 18


@dataclass(frozen=True)
class Vault:
    """The vault's proven state. Hashes are in the header's own byte order.
    `moved` is None until a finalization has stored a checkpoint, and
    `reorganized` until a call has presented a chain."""
    checkpoint: int
    checkpoint_hash: bytes | None
    momentum: int
    best_hash: bytes | None = None
    best_work: int | None = None
    moved: int | None = None
    reorganized: int | None = None
    first: int = 0
    parameters: Parameters = REGTEST
    delays: Delays = Delays()


@dataclass(frozen=True)
class Deposit:
    """What the vault holds about one deposit. `funded` is the height of its
    Bitcoin output. `anchor` is the block that the recorded refund was proven
    in, or zeros while it is on hold, and `revision` changes with it. `claim`
    is the claim's input, and `claimed` its Momentum."""
    registered: bool = True
    funded: int = 0
    recorded: bytes | None = None
    anchor: bytes | None = None
    anchor_height: int | None = None
    anchor_work: int | None = None
    revision: int | None = None
    claim: int | None = None
    claimed: int | None = None
    delivered: bool = False


@dataclass(frozen=True)
class View:
    """What the owner's node shows: its active chain from the lowest block
    that a proof may need, the chain work at the vault's checkpoint, and the
    refund that the chain holds, with its height."""
    chain: Chain
    checkpoint_work: int
    refund: tuple | None = None

    def hash_at(self, height):
        inside = self.chain.start <= height <= self.chain.tip_height
        return self.chain.block(height).hash if inside else None


@dataclass(frozen=True)
class Step:
    step: str
    reason: str
    method: str | None = None
    # The revision that the call expects, or the claim that a delivery names.
    number: int | None = None
    # The anchor that a claim names.
    block: bytes | None = None
    evidence: bytes | None = None
    wake_at: int | None = None

    def to_json(self):
        return {
            "step": self.step, "reason": self.reason, "method": self.method,
            "number": None if self.number is None else str(self.number),
            "block": None if self.block is None else self.block.hex(),
            "evidence": None if self.evidence is None else self.evidence.hex(),
            "wakeAt": None if self.wake_at is None else str(self.wake_at),
        }


def wait(reason, wake_at=None):
    return Step("wait", reason, wake_at=wake_at)


def decide(view, vault, deposit):
    """The owner's next step."""
    if deposit.delivered:
        return Step("delivered", "The vault has paid the deposit out")
    if not deposit.registered:
        return wait("The vault holds no deposit for this output")
    if view is None or view.chain.tip_height < vault.checkpoint:
        return wait("The node's tip is below the vault's checkpoint")
    if vault.checkpoint_hash is not None and view.hash_at(vault.checkpoint) != vault.checkpoint_hash:
        return wait("The node's chain does not hold the vault's checkpoint")
    if deposit.anchor not in (None, HELD) and view.hash_at(deposit.anchor_height) != deposit.anchor:
        return _hold(view, vault, deposit)
    if view.refund is None:
        return wait("The node's chain holds no refund of the deposit")
    txid, height = view.refund
    if deposit.anchor is None:
        return _prove("record", view, vault, None, "The vault has no record of the refund")
    if deposit.anchor == HELD:
        same = txid == deposit.recorded
        return _prove("reanchor" if same else "replace", view, vault, deposit.revision,
                      "The refund is on hold, and the node's chain holds " + ("it again" if same else "another one"))
    now, delays = vault.momentum, vault.delays
    if deposit.claim is None or now >= deposit.claimed + delays.life:
        if height > vault.checkpoint and view.chain.tip_height >= vault.checkpoint + vault.parameters.most:
            # The claim would run out before a call reaches the tip again.
            return wait("The node's chain runs so far above the checkpoint that no call can deliver; the refund can be "
                        "claimed once the checkpoint has passed it")
        return Step("claim", "The refund is recorded" if deposit.claim is None else "The claim is too old",
                    "claim_refund", deposit.revision, deposit.anchor)
    ready = deposit.claimed + delays.delivery
    if now < ready:
        return wait("The claim waits out the delivery delay", ready)
    if height > vault.checkpoint:
        blocked = _blocked(view, vault)
        if blocked is not None:
            return blocked
    return _prove("approve", view, vault, deposit.claim, "The claim has waited long enough")


def _blocked(view, vault):
    """Why the vault delivers nothing from above the checkpoint yet."""
    now, delays = vault.momentum, vault.delays
    if vault.moved is not None and now < vault.moved + delays.move:
        return wait("The checkpoint has just moved", vault.moved + delays.move)
    if vault.reorganized is not None and now < vault.reorganized + delays.delivery:
        return wait("The vault's best tip has just been reorganized", vault.reorganized + delays.delivery)
    if vault.best_hash is not None and all(block.hash != vault.best_hash for block in view.chain.blocks):
        return wait("The node's chain does not hold the vault's best tip")
    return None


def _presented(view, vault, step):
    """The node's chain as far as the call can carry it."""
    room = vault.parameters.most - (step == "approve")
    top = min(view.chain.tip_height, vault.checkpoint + room)
    chain = view.chain
    return Chain(chain.start, chain.blocks[:top - chain.start + 1])


def _work_from(chain, first):
    return sum(block_work(block.header) for block in chain.blocks[first - chain.start:])


def _passes(view, vault, chain):
    """Whether the vault's fork choice takes a call that presents `chain`."""
    if vault.best_hash is None:
        return True
    work = view.checkpoint_work + _work_from(chain, vault.checkpoint + 1)
    return work > vault.best_work or (work == vault.best_work and chain.blocks[-1].hash == vault.best_hash)


def _prove(step, view, vault, number, reason):
    """A call that proves the node's refund, or why it has to wait."""
    txid, height = view.refund
    stored = stored_checkpoints(vault.checkpoint, vault.first)
    if height <= vault.checkpoint:
        method, evidence = prove(view.chain, CALLS[step], stored, txid=txid, vault=vault.parameters)
        return Step(step, reason, method, number, evidence=evidence)
    chain = _presented(view, vault, step)
    depth = vault.delays.confirmations
    if chain.tip_height - height + 1 < depth:
        return wait(f"The refund needs {depth} confirmations within what a call carries")
    if _work_from(chain, height) < depth * block_work(view.chain.block(vault.checkpoint).header):
        return wait(f"The refund's confirmations carry less work than {depth} blocks at the checkpoint")
    if not _passes(view, vault, chain):
        return wait("The vault has seen a chain at least as heavy as the node's")
    method, evidence = prove(chain, CALLS[step], stored, txid=txid, vault=vault.parameters)
    return Step(step, reason, method, number, evidence=evidence)


def _hold(view, vault, deposit):
    """The node's chain does not hold the recorded refund's block."""
    reason = "The node's chain does not hold the block in which the refund was recorded"
    stored = stored_checkpoints(vault.checkpoint, vault.first)
    if deposit.anchor_height > vault.checkpoint:
        chain = _presented(view, vault, "hold")
        if chain.tip_height <= vault.checkpoint or not _passes(view, vault, chain) or (
                view.checkpoint_work + _work_from(chain, vault.checkpoint + 1) <= deposit.anchor_work):
            return wait(reason + ", but is no heavier than one that the vault has seen")
    else:
        chain = view.chain
    method, evidence = prove(chain, CALLS["hold"], stored, height=deposit.anchor_height, vault=vault.parameters)
    return Step("hold", reason, method, deposit.revision, evidence=evidence)


def _height_of(rpc, txid, low, tip):
    """The height of a refund's block. As long as nobody has spent the refund's
    one output, every node knows where it is. Otherwise a node with a
    transaction index names the block, and one without is asked for each
    block's transactions from the tip down to `low`."""
    unspent = rpc.call("gettxout", txid[::-1].hex(), 0, False)
    if unspent:
        height = rpc.call("getblockheader", unspent["bestblock"])["height"] - unspent["confirmations"] + 1
        if height > tip:
            raise NotInBlocks("The refund's block came after the tip was read")
        return height
    return find_transaction(rpc, txid, low, tip)


def read_view(rpc, vault, deposit, refunds):
    """What the node shows, or None while its tip is below the checkpoint. A
    recorded refund whose block the chain still holds is there, and another
    one is looked for."""
    tip = rpc.call("getblockcount")
    if tip < vault.checkpoint:
        return None
    block_hash = lambda height: rpc.call("getblockhash", height)
    refund = None
    if deposit.anchor not in (None, HELD) and deposit.anchor_height <= tip and (
            bytes.fromhex(block_hash(deposit.anchor_height))[::-1] == deposit.anchor):
        refund = deposit.recorded, deposit.anchor_height
    for txid in () if refund else refunds:
        try:
            refund = txid, _height_of(rpc, txid, max(vault.first + 1, deposit.funded), tip)
            break
        except NotInBlocks:
            continue
    # The checkpoint's own block shows the difficulty that the depth counts.
    needed = [vault.checkpoint] + ([] if refund is None else [refund[1]])
    if deposit.anchor not in (None, HELD):
        needed.append(deposit.anchor_height)
    start = min(needed)
    work = int(rpc.call("getblockheader", block_hash(vault.checkpoint))["chainwork"], 16)
    whole = () if refund is None else {refund[1]}
    return View(Chain.from_rpc(rpc, start, tip, headers=True, whole=whole), work, refund)


def _hash(value):
    data = bytes.fromhex(value)
    require(len(data) == 32, "Expected a 32-byte hash")
    return data


def _state(text):
    """The vault, the deposit and the refunds from the caller's JSON."""
    state = json.loads(text)
    vault, deposit = state["vault"], state["deposit"]
    known = lambda value, read: None if value is None else read(value)
    number = lambda value: int(value, 16)
    named = state.get("parameters", {})
    parameters, delays = REGTEST, Delays()
    if named:
        parameters = Parameters(most=named["maxHeaders"], depth=named["depth"])
        delays = Delays(named["confirmations"], named["deliveryDelay"], named["claimLife"], named["moveDelay"])
    require(0 < delays.delivery < delays.life and 0 < delays.confirmations <= parameters.depth,
            "A vault cannot have these parameters")
    return (
        Vault(vault["checkpoint"], known(vault["checkpointHash"], _hash), int(vault["momentum"]),
              known(vault["bestHash"], _hash), known(vault["bestWork"], number), known(vault["moved"], int),
              known(vault["reorganized"], int), vault.get("firstCheckpoint", 0), parameters, delays),
        Deposit(deposit["registered"], deposit["funded"], known(deposit["recorded"], _hash),
                known(deposit["anchor"], _hash), known(deposit["anchorHeight"], int),
                known(deposit["anchorWork"], number), known(deposit["revision"], int), known(deposit["claim"], int),
                known(deposit["claimed"], int), deposit["delivered"]),
        [_hash(txid)[::-1] for txid in state["refunds"]],
    )


def main():
    parser = argparse.ArgumentParser(description="Decide the next step towards a deposit's refund from the vault.")
    parser.add_argument("--rpc-port", type=int, required=True)
    parser.add_argument("--cookie", type=Path, required=True)
    parser.add_argument("state", help="the vault's state, the deposit's and its refunds as JSON")
    args = parser.parse_args()
    vault, deposit, refunds = _state(args.state)
    require(refunds, "Expected at least one refund")
    try:
        view = None if deposit.delivered else read_view(BitcoinRPC(args.rpc_port, args.cookie), vault, deposit, refunds)
    except OSError as error:
        raise RegtestError(f"The Bitcoin node did not answer: {error}") from error
    print(json.dumps(decide(view, vault, deposit).to_json()))


if __name__ == "__main__":
    main()
