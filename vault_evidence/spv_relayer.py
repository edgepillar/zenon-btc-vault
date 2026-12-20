"""Decide a standing relayer's next call to the SPV-checked vault.

Each round, the relayer reads the vault's proven state: its checkpoint, the
best tip that any call has presented, the pending checkpoint and the queued
one behind it, each with the Momentum of its proposal. `decide` compares
that state with the relayer's Bitcoin node and returns one action:

- `finalize`: the node's chain holds the pending checkpoint and its delay has
  passed, so `finalize_checkpoint` makes it the checkpoint, or the queued
  one if that one's delay has passed too;
- `replace`: the node's chain does not hold the pending checkpoint, or holds
  it but not the queued one, and is heavier than the vault's best tip, so
  `advance_checkpoint` with that chain replaces the proposal and restarts
  its delay, or queues the chain's own block in place of the queued one;
- `queue`: the node's chain holds the pending checkpoint, whose delay has
  not passed, and is heavier than the vault's best tip, and its block lies
  above the pending one, or above the queued one that the chain holds, by
  at least `refresh` blocks and at least as many as that one moves, or is
  the full move of `MAX_ADVANCE` blocks, so `advance_checkpoint` queues it;
- `overtake`: the node's chain does not hold the vault's best tip and is
  heavier, so that chain becomes the best tip and a chain that someone else
  presented can no longer pass fork choice. With nothing pending,
  `advance_checkpoint` presents it, however few blocks the checkpoint moves.
  With a pending checkpoint that the node's chain holds, `advance_checkpoint`
  presents it by queueing a higher block, or once the delay has passed,
  `finalize_checkpoint` does;
- `advance`: nothing is pending and the node's chain lets the checkpoint move
  at least `refresh` blocks, so `advance_checkpoint` proposes a checkpoint;
- `wait`: the node's chain holds the pending checkpoint but the delay has not
  passed (`wake_at` names the Momentum when the pending or queued checkpoint
  is the full move, above which nothing can queue; otherwise the relayer
  reads its node again), or the node's chain does not hold it, the queued
  one or the vault's best tip, but is too short to advance;
- `behind`: the vault has seen a chain at least as heavy as the node's, so
  any evidence from the node would fail fork choice, or the node has no block
  above the checkpoint while a checkpoint or the best tip is above it;
- `disconnected`: the node's chain does not hold the vault's checkpoint;
- `idle`: nothing needs a call.

`behind` and `disconnected` need the operator: the node is lagging, or the
vault's checkpoint is on a branch the node does not follow. A proposal that
the node does not hold, met by `behind`, becomes the checkpoint once its
delay passes unless a heavier chain reaches the vault first.

A best tip that the node's chain does not hold came from a chain that
someone presented in another call, such as a refund's record on a private
branch. That chain passes fork choice until a heavier one reaches the vault,
and the delivery delay counts on relayers to present one in time. While the
relayer's own proposal waits out its delay, an advance over a chain that
holds it presents that chain only by queueing a higher block. Without one,
its finalization presents the chain once the delay ends. Either is an
`overtake`, which a spent gas budget does not withhold.

A caller may cut the chain just above the checkpoint to propose a one-block
move. The vault leaves that proposal pending but queues a higher block on
the same chain behind it, and each waits out its own delay, so the short
move holds back no longer one. The relayer queues a block that lies at
least as far above the pending or queued one as that one moves, or the full
move, so it does not queue again over its own proposals for every new
block. A caller who replaces its queued block with a higher one restarts
only that block's delay, and the pending one still finalizes.

Fork choice in the vault compares chain work, so the decision computes the
work of the headers an advance would present, from the checkpoint's work.

A relayer can read several nodes. `decide_nodes` decides from the heaviest
chain among those that hold the vault's checkpoint, and raises an alert for
each other node that failed, is below the checkpoint, does not hold it,
follows a lighter branch, or lags the chosen node by `lag_alert` blocks or
more. A single node raises no alerts of its own: its action says it all.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, replace
import json
from pathlib import Path

from regtest import BitcoinRPC, RegtestError, require
from vault_evidence.spv_evidence import CHECKPOINT_DEPTH, MAX_ADVANCE, Chain, advance, advance_tip


# The vault's CHECKPOINT_DELAY: Momentums between a proposal and its
# finalization.
CHECKPOINT_DELAY = 30
# A node this many blocks behind the chosen node's tip raises an alert.
LAG_ALERT = 3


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
    `best_hash` and `best_work` are None until a call presents a chain. A
    checkpoint is queued only behind a pending one. `decide_nodes` takes the
    checkpoint's hash and work from the node it chooses."""
    checkpoint: int
    checkpoint_hash: bytes
    checkpoint_work: int
    momentum: int
    best_hash: bytes | None = None
    best_work: int | None = None
    pending: Pending | None = None
    queued: Pending | None = None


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
    pending, queued = state.pending, state.queued
    if pending is not None:
        require(state.checkpoint < pending.height <= state.checkpoint + MAX_ADVANCE,
                "The proposal is not within one advance of the checkpoint")
        require(len(pending.hash) == 32, "Expected a 32-byte block hash")
    if queued is not None:
        require(pending is not None, "A checkpoint is queued only behind a pending one")
        require(pending.height < queued.height <= state.checkpoint + MAX_ADVANCE,
                "The queued proposal is not between the pending one and one advance of the checkpoint")
        require(len(queued.hash) == 32, "Expected a 32-byte block hash")
    if chain is None or chain.tip_height <= state.checkpoint:
        if pending is not None:
            return Action("behind", "The node has no block above the checkpoint, but a checkpoint is pending")
        if state.best_hash not in (None, state.checkpoint_hash):
            return Action("behind", "The node has no block above the checkpoint, but the vault's best tip is above it")
        return Action("idle", "The node has no block above the checkpoint")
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
    full = state.checkpoint + MAX_ADVANCE
    proposed = min(last - CHECKPOINT_DEPTH, full)
    # A best tip that the node's chain does not hold came from a chain that
    # another call presented, such as a refund's record on a private branch.
    off_chain = state.best_hash not in (None, state.checkpoint_hash) and all(
        block.hash != state.best_hash for block in chain.blocks)

    def holds(proposal):
        return proposal.height <= chain.tip_height and chain.block(proposal.height).hash == proposal.hash

    if pending is not None:
        held = holds(pending)
        if held:
            due = pending.momentum + CHECKPOINT_DELAY
            queued_held = queued is not None and holds(queued)
            if state.momentum < due:
                if queued is not None and not queued_held:
                    # Another chain, such as a private branch, queued it.
                    if not heavier:
                        return Action("behind", "The node's chain does not hold the queued checkpoint and is not "
                                      "heavier than the vault's best tip")
                    if proposed <= pending.height:
                        return Action("wait", "The node's chain does not hold the queued checkpoint but is too "
                                      "short to queue its own", checkpoint=pending.height)
                    argument, checkpoint = advance(chain, state.checkpoint)
                    return Action("replace", "The node's chain holds the pending checkpoint but not the queued "
                                  "one and is heavier than the vault's best tip", "advance_checkpoint", argument,
                                  checkpoint)
                top = queued.height if queued_held else pending.height
                below = pending.height if queued_held else state.checkpoint
                if heavier and proposed > top:
                    if off_chain:
                        argument, checkpoint = advance(chain, state.checkpoint)
                        return Action("overtake", "The node's chain holds the pending checkpoint but not the "
                                      "vault's best tip, and is heavier", "advance_checkpoint", argument,
                                      checkpoint)
                    if proposed - top >= max(refresh, top - below) or proposed == full:
                        argument, checkpoint = advance(chain, state.checkpoint)
                        return Action("queue", f"The node's chain holds the pending checkpoint and a block "
                                      f"{_blocks(proposed - top)} above the {'queued' if queued_held else 'pending'} "
                                      "one", "advance_checkpoint", argument, checkpoint)
                return Action("wait", "The node's chain holds the pending checkpoint; its delay has not passed",
                              checkpoint=pending.height, wake_at=due if top == full and not off_chain else None)
            if not heavier:
                return Action("behind", "The vault has seen a chain at least as heavy as the node's")
            argument, _ = advance(chain, state.checkpoint)
            # The vault stores the queued checkpoint at once if its own delay
            # has passed too.
            target = queued.height if queued_held and state.momentum >= queued.momentum + CHECKPOINT_DELAY \
                else pending.height
            if off_chain:
                # Without a higher block to queue, no advance could present a
                # chain that holds the proposal, so the finalization is the
                # overtake.
                return Action("overtake", "The node's chain holds the pending checkpoint, whose delay has passed, "
                              "but not the vault's best tip, and is heavier", "finalize_checkpoint", argument,
                              target)
            return Action("finalize", "The node's chain holds the pending checkpoint and its delay has passed",
                          "finalize_checkpoint", argument, target)
        if not heavier:
            return Action("behind", "The node's chain does not hold the pending checkpoint and is not heavier "
                          "than the vault's best tip")
        if proposed <= state.checkpoint:
            return Action("wait", "The node's chain does not hold the pending checkpoint but is too short to "
                          "advance")
        argument, checkpoint = advance(chain, state.checkpoint)
        return Action("replace", "The node's chain does not hold the pending checkpoint and is heavier than "
                      "the vault's best tip", "advance_checkpoint", argument, checkpoint)

    if off_chain:
        if not heavier:
            return Action("behind", "The node's chain does not hold the vault's best tip and is not heavier")
        if proposed <= state.checkpoint:
            return Action("wait", "The node's chain does not hold the vault's best tip but is too short to advance")
        argument, checkpoint = advance(chain, state.checkpoint)
        return Action("overtake", "The node's chain does not hold the vault's best tip and is heavier",
                      "advance_checkpoint", argument, checkpoint)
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


@dataclass(frozen=True)
class NodeView:
    """What one node shows at and above the vault's checkpoint. `status` is
    `connected`; `below` when its tip is below the checkpoint; `disconnected`
    when its block at the checkpoint's height is another; or `failed` when its
    RPC failed. Only a connected node carries the checkpoint's hash and work
    and its chain above the checkpoint, which is None at the checkpoint."""
    status: str
    tip: int | None = None
    checkpoint_hash: bytes | None = None
    checkpoint_work: int | None = None
    chain: Chain | None = None

    @property
    def work(self):
        above = () if self.chain is None else self.chain.blocks
        return self.checkpoint_work + sum(block_work(block.header) for block in above)

    def tip_hash(self):
        return self.checkpoint_hash if self.chain is None else self.chain.block(self.tip).hash


@dataclass(frozen=True)
class Alert:
    key: str
    message: str


@dataclass(frozen=True)
class Report:
    action: Action
    nodes: tuple
    alerts: tuple

    def to_json(self):
        return {**self.action.to_json(), "nodes": list(self.nodes),
                "alerts": [{"key": alert.key, "message": alert.message} for alert in self.alerts]}


def read_node(rpc, checkpoint, checkpoint_hash=None):
    """One node's view. Without a stored hash, the node's own block at the
    checkpoint's height stands for the checkpoint. It reads the blocks above
    the checkpoint by their headers alone, which is all that its calls
    present."""
    try:
        tip = rpc.call("getblockcount")
        if tip < checkpoint:
            return NodeView("below", tip)
        node_hash = bytes.fromhex(rpc.call("getblockhash", checkpoint))[::-1]
        if checkpoint_hash is not None and node_hash != checkpoint_hash:
            return NodeView("disconnected", tip)
        work = int(rpc.call("getblockheader", node_hash[::-1].hex())["chainwork"], 16)
        chain = Chain.from_rpc(rpc, checkpoint + 1, tip, headers=True) if tip > checkpoint else None
    except (RegtestError, OSError, ValueError, KeyError, TypeError):
        return NodeView("failed")
    return NodeView("connected", tip, node_hash, work, chain)


def read_nodes(rpcs, checkpoint, checkpoint_hash=None):
    """Each node's view. Without a stored hash, the first node that reaches
    the checkpoint fixes it for the others."""
    views = []
    for rpc in rpcs:
        view = read_node(rpc, checkpoint, checkpoint_hash)
        if checkpoint_hash is None and view.status == "connected":
            checkpoint_hash = view.checkpoint_hash
        views.append(view)
    return views


def decide_nodes(views, state, refresh=MAX_ADVANCE, lag_alert=LAG_ALERT):
    """Decides from the heaviest connected node, the first of equals. The
    checkpoint's hash and work in `state` are taken from that node."""
    require(lag_alert >= 1, "The lag alert must be at least 1 block")
    connected = [(number, view) for number, view in enumerate(views, 1) if view.status == "connected"]
    chosen = None
    if connected:
        chosen, view = max(connected, key=lambda item: (item[1].work, -item[0]))
        state = replace(state, checkpoint_hash=view.checkpoint_hash, checkpoint_work=view.checkpoint_work)
        action = decide(view.chain, state, refresh)
    elif any(view.status == "disconnected" for view in views):
        action = Action("disconnected", "No node's chain holds the vault's checkpoint")
    elif any(view.status == "below" for view in views):
        action = Action("behind", "No node reaches the vault's checkpoint")
    else:
        raise RegtestError("No node answered")
    nodes = tuple({"node": number, "status": view.status, "tip": view.tip, "chosen": number == chosen}
                  for number, view in enumerate(views, 1))
    alerts = []
    if len(views) > 1:
        for number, view in enumerate(views, 1):
            if number == chosen:
                continue
            if view.status == "failed":
                alerts.append(Alert(f"node-{number}-failed", f"Node {number}'s RPC failed"))
            elif view.status == "below":
                alerts.append(Alert(f"node-{number}-below", f"Node {number}'s tip is below the vault's checkpoint"))
            elif view.status == "disconnected":
                alerts.append(Alert(f"node-{number}-disconnected",
                                    f"Node {number}'s chain does not hold the vault's checkpoint"))
            elif chosen is not None:
                best = views[chosen - 1]
                on_branch = view.tip <= best.tip and (
                    view.tip == state.checkpoint or best.chain.block(view.tip).hash == view.tip_hash())
                if not on_branch:
                    alerts.append(Alert(f"node-{number}-branch",
                                        f"Node {number} follows a branch no heavier than node {chosen}'s"))
                elif best.tip - view.tip >= lag_alert:
                    alerts.append(Alert(f"node-{number}-lagging",
                                        f"Node {number} is {_blocks(best.tip - view.tip)} behind node {chosen}"))
    return Report(action, nodes, tuple(alerts))


def _hash(value, name):
    data = bytes.fromhex(value)
    require(len(data) == 32, f"Expected a 32-byte {name}")
    return data


def main():
    parser = argparse.ArgumentParser(description="Decide a standing relayer's next call to the SPV-checked vault.")
    parser.add_argument("--rpc-port", type=int, action="append", required=True,
                        help="a node's RPC port; repeat with --cookie for each node")
    parser.add_argument("--cookie", type=Path, action="append", required=True)
    parser.add_argument("--checkpoint", type=int, required=True, help="the vault's checkpoint height")
    parser.add_argument("--checkpoint-hash", help="the vault's stored checkpoint hash in hex; "
                        "absent before the first finalization")
    parser.add_argument("--momentum", type=int, required=True, help="the frontier Momentum's height")
    parser.add_argument("--best-hash", help="the vault's best tip hash in hex")
    parser.add_argument("--best-work", help="the vault's best tip chain work, 32 bytes in hex")
    parser.add_argument("--pending-height", type=int)
    parser.add_argument("--pending-hash")
    parser.add_argument("--pending-momentum", type=int)
    parser.add_argument("--queued-height", type=int)
    parser.add_argument("--queued-hash")
    parser.add_argument("--queued-momentum", type=int)
    parser.add_argument("--refresh", type=int, default=MAX_ADVANCE,
                        help="the fewest blocks an advance must move the checkpoint")
    parser.add_argument("--lag-alert", type=int, default=LAG_ALERT,
                        help="the blocks behind the chosen node at which another node raises an alert")
    args = parser.parse_args()
    require(len(args.rpc_port) == len(args.cookie), "Each node takes one --rpc-port and one --cookie")
    pending_flags = (args.pending_height, args.pending_hash, args.pending_momentum)
    require(all(flag is None for flag in pending_flags) or all(flag is not None for flag in pending_flags),
            "A pending checkpoint takes --pending-height, --pending-hash and --pending-momentum")
    queued_flags = (args.queued_height, args.queued_hash, args.queued_momentum)
    require(all(flag is None for flag in queued_flags) or all(flag is not None for flag in queued_flags),
            "A queued checkpoint takes --queued-height, --queued-hash and --queued-momentum")
    require((args.best_hash is None) == (args.best_work is None), "The best tip takes --best-hash and --best-work")
    require(args.checkpoint >= 0 and args.momentum >= 0, "Expected a checkpoint and a Momentum height")

    stored = None if args.checkpoint_hash is None else _hash(args.checkpoint_hash, "checkpoint hash")
    rpcs = [BitcoinRPC(port, cookie) for port, cookie in zip(args.rpc_port, args.cookie)]
    state = VaultState(
        checkpoint=args.checkpoint, checkpoint_hash=stored, checkpoint_work=None, momentum=args.momentum,
        best_hash=None if args.best_hash is None else _hash(args.best_hash, "best tip hash"),
        best_work=None if args.best_work is None else int.from_bytes(_hash(args.best_work, "chain work"), "big"),
        pending=None if args.pending_height is None else Pending(
            args.pending_height, _hash(args.pending_hash, "pending hash"), args.pending_momentum),
        queued=None if args.queued_height is None else Pending(
            args.queued_height, _hash(args.queued_hash, "queued hash"), args.queued_momentum),
    )
    report = decide_nodes(read_nodes(rpcs, args.checkpoint, stored), state, args.refresh, args.lag_alert)
    print(json.dumps(report.to_json()))


if __name__ == "__main__":
    main()
