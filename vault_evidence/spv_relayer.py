"""Decide a standing relayer's next call to the SPV-checked vault.

Each round, the relayer reads the vault's proven state: its checkpoint, the
best tip that any call has presented, and the pending checkpoint with the
Momentum of its proposal. `decide` compares that state with the relayer's
Bitcoin node and returns one action:

- `finalize`: the node's chain holds the pending checkpoint and its delay has
  passed, so `finalize_checkpoint` makes it the checkpoint;
- `replace`: the node's chain does not hold the pending checkpoint and is
  heavier than the vault's best tip, so `advance_checkpoint` with that chain
  replaces the proposal and restarts its delay;
- `advance`: nothing is pending and the node's chain lets the checkpoint move
  at least `refresh` blocks, so `advance_checkpoint` proposes a checkpoint;
- `wait`: the node's chain holds the pending checkpoint but the delay has not
  passed (`wake_at` names the Momentum), or the node's chain does not hold it
  but is too short to advance;
- `behind`: the vault has seen a chain at least as heavy as the node's, so
  any evidence from the node would fail fork choice;
- `disconnected`: the node's chain does not hold the vault's checkpoint;
- `idle`: nothing needs a call.

`behind` and `disconnected` need the operator: the node is lagging, or the
vault's checkpoint is on a branch the node does not follow. A proposal that
the node does not hold, met by `behind`, becomes the checkpoint once its
delay passes unless a heavier chain reaches the vault first.

Fork choice in the vault compares chain work, so the decision computes the
work of the headers an advance would present, from the checkpoint's work.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
from pathlib import Path

from regtest import BitcoinRPC, require
from vault_evidence.spv_evidence import CHECKPOINT_DEPTH, MAX_ADVANCE, Chain, advance, advance_tip


# The vault's CHECKPOINT_DELAY: Momentums between a proposal and its
# finalization.
CHECKPOINT_DELAY = 30


def block_work(header):
    """The expected number of hashes for a header's target, as Bitcoin Core
    counts chain work."""
    bits = int.from_bytes(header[72:76], "little")
    exponent, mantissa = bits >> 24, bits & 0x007fffff
    if bits & 0x00800000 or mantissa == 0:
        return 0
    target = mantissa >> 8 * (3 - exponent) if exponent <= 3 else mantissa << 8 * (exponent - 3)
    if target == 0 or target >= 1 << 256:
        return 0
    return (1 << 256) // (target + 1)


@dataclass(frozen=True)
class Pending:
    height: int
    hash: bytes
    momentum: int


@dataclass(frozen=True)
class VaultState:
    """The vault's proven state. Hashes are in the header's own byte order.
    `best_hash` and `best_work` are None until a call presents a chain."""
    checkpoint: int
    checkpoint_hash: bytes
    checkpoint_work: int
    momentum: int
    best_hash: bytes | None = None
    best_work: int | None = None
    pending: Pending | None = None


@dataclass(frozen=True)
class Action:
    action: str
    reason: str
    method: str | None = None
    evidence: bytes | None = None
    checkpoint: int | None = None
    wake_at: int | None = None

    def to_json(self):
        return {
            "action": self.action, "method": self.method,
            "evidence": None if self.evidence is None else self.evidence.hex(),
            "checkpoint": self.checkpoint, "wakeAt": None if self.wake_at is None else str(self.wake_at),
            "reason": self.reason,
        }


def decide(chain, state, refresh=MAX_ADVANCE):
    """The relayer's next action. `chain` is the node's active chain from
    just above the checkpoint to its tip, or None when the node's tip is not
    above the checkpoint."""
    require(1 <= refresh <= MAX_ADVANCE, f"The refresh interval must be 1 to {MAX_ADVANCE} blocks")
    pending = state.pending
    if pending is not None:
        require(state.checkpoint < pending.height <= state.checkpoint + MAX_ADVANCE,
                "The proposal is not within one advance of the checkpoint")
        require(len(pending.hash) == 32, "Expected a 32-byte block hash")
    if chain is None or chain.tip_height <= state.checkpoint:
        if pending is None:
            return Action("idle", "The node has no block above the checkpoint")
        return Action("behind", "The node has no block above the checkpoint, but a checkpoint is pending")
    require(chain.start == state.checkpoint + 1, "Expected the node's chain from just above the checkpoint")
    if chain.block(state.checkpoint + 1).prev_hash != state.checkpoint_hash:
        return Action("disconnected", "The node's chain does not hold the vault's checkpoint")

    last = advance_tip(chain, state.checkpoint)
    tip_hash = chain.block(last).hash
    tip_work = state.checkpoint_work + sum(
        block_work(chain.block(height).header) for height in range(state.checkpoint + 1, last + 1))
    best_hash = state.checkpoint_hash if state.best_hash is None else state.best_hash
    best_work = state.checkpoint_work if state.best_work is None else state.best_work
    heavier = tip_work > best_work or (tip_work == best_work and tip_hash == best_hash)
    proposed = min(last - CHECKPOINT_DEPTH, state.checkpoint + MAX_ADVANCE)

    if pending is not None:
        held = pending.height <= chain.tip_height and chain.block(pending.height).hash == pending.hash
        if held:
            due = pending.momentum + CHECKPOINT_DELAY
            if state.momentum < due:
                return Action("wait", "The node's chain holds the pending checkpoint; its delay has not passed",
                              checkpoint=pending.height, wake_at=due)
            if not heavier:
                return Action("behind", "The vault has seen a chain at least as heavy as the node's")
            argument, _ = advance(chain, state.checkpoint)
            return Action("finalize", "The node's chain holds the pending checkpoint and its delay has passed",
                          "finalize_checkpoint", argument, pending.height)
        if not heavier:
            return Action("behind", "The node's chain does not hold the pending checkpoint and is not heavier "
                          "than the vault's best tip")
        if proposed <= state.checkpoint:
            return Action("wait", "The node's chain does not hold the pending checkpoint but is too short to "
                          "advance")
        argument, checkpoint = advance(chain, state.checkpoint)
        return Action("replace", "The node's chain does not hold the pending checkpoint and is heavier than "
                      "the vault's best tip", "advance_checkpoint", argument, checkpoint)

    if proposed - state.checkpoint < refresh:
        return Action("idle", f"The checkpoint can move {_blocks(max(proposed - state.checkpoint, 0))}, "
                      f"fewer than {refresh}")
    if not heavier:
        return Action("behind", "The vault has seen a chain at least as heavy as the node's")
    argument, checkpoint = advance(chain, state.checkpoint)
    return Action("advance", f"The checkpoint can move {_blocks(checkpoint - state.checkpoint)}",
                  "advance_checkpoint", argument, checkpoint)


def _blocks(count):
    return f"{count} block" if count == 1 else f"{count} blocks"


def _hash(value, name):
    data = bytes.fromhex(value)
    require(len(data) == 32, f"Expected a 32-byte {name}")
    return data


def main():
    parser = argparse.ArgumentParser(description="Decide a standing relayer's next call to the SPV-checked vault.")
    parser.add_argument("--rpc-port", type=int, required=True)
    parser.add_argument("--cookie", type=Path, required=True)
    parser.add_argument("--checkpoint", type=int, required=True, help="the vault's checkpoint height")
    parser.add_argument("--checkpoint-hash", help="the vault's stored checkpoint hash in hex; "
                        "absent before the first finalization")
    parser.add_argument("--momentum", type=int, required=True, help="the frontier Momentum's height")
    parser.add_argument("--best-hash", help="the vault's best tip hash in hex")
    parser.add_argument("--best-work", help="the vault's best tip chain work, 32 bytes in hex")
    parser.add_argument("--pending-height", type=int)
    parser.add_argument("--pending-hash")
    parser.add_argument("--pending-momentum", type=int)
    parser.add_argument("--refresh", type=int, default=MAX_ADVANCE,
                        help="the fewest blocks an advance must move the checkpoint")
    args = parser.parse_args()
    pending_flags = (args.pending_height, args.pending_hash, args.pending_momentum)
    require(all(flag is None for flag in pending_flags) or all(flag is not None for flag in pending_flags),
            "A pending checkpoint takes --pending-height, --pending-hash and --pending-momentum")
    require((args.best_hash is None) == (args.best_work is None), "The best tip takes --best-hash and --best-work")
    require(args.checkpoint >= 0 and args.momentum >= 0, "Expected a checkpoint and a Momentum height")

    rpc = BitcoinRPC(args.rpc_port, args.cookie)
    tip = rpc.call("getblockcount")
    require(args.checkpoint <= tip, "The node's chain is below the vault's checkpoint")
    node_hash = bytes.fromhex(rpc.call("getblockhash", args.checkpoint))[::-1]
    checkpoint_hash = node_hash if args.checkpoint_hash is None else _hash(args.checkpoint_hash, "checkpoint hash")
    if checkpoint_hash != node_hash:
        print(json.dumps(Action("disconnected", "The node's chain does not hold the vault's checkpoint").to_json()))
        return
    checkpoint_work = int(rpc.call("getblockheader", node_hash[::-1].hex())["chainwork"], 16)
    state = VaultState(
        checkpoint=args.checkpoint, checkpoint_hash=checkpoint_hash, checkpoint_work=checkpoint_work,
        momentum=args.momentum,
        best_hash=None if args.best_hash is None else _hash(args.best_hash, "best tip hash"),
        best_work=None if args.best_work is None else int.from_bytes(_hash(args.best_work, "chain work"), "big"),
        pending=None if args.pending_height is None else Pending(
            args.pending_height, _hash(args.pending_hash, "pending hash"), args.pending_momentum),
    )
    chain = Chain.from_rpc(rpc, args.checkpoint + 1, tip) if tip > args.checkpoint else None
    print(json.dumps(decide(chain, state, args.refresh).to_json()))


if __name__ == "__main__":
    main()
