"""Decide a standing relayer's next call to the SPV-checked vault.

Each round, the relayer reads the vault's proven state: its checkpoint, the
best tip that any call has presented, and the proposed checkpoints, each
with the Momentum of its proposal. `decide` compares that state with the
relayer's Bitcoin node and returns one action:

- `finalize`: the node's chain holds every proposal and the lowest one's
  delay has passed, so `finalize_checkpoint` makes the highest proposal
  whose own delay has passed the checkpoint;
- `renew`: the node's chain holds every proposal, but each has waited for
  `PROPOSAL_LIFE`, so `finalize_checkpoint` only starts a second delay, in
  which others can answer. After it the relayer finalizes. A chain that
  reaches the edge, as many headers above the checkpoint as one call
  carries, needs no second delay;
- `replace`: the node's chain does not hold some proposals and is heavier
  than the vault's best tip, so that chain drops them. Once the lowest
  proposal that it holds has waited out its delay, `finalize_checkpoint`
  presents it; otherwise `advance_checkpoint` does, and proposes the
  chain's own block where the vault takes one;
- `queue`: the node's chain holds every proposal, none of whose delays has
  passed, and is heavier than the vault's best tip, and its block lies above
  the highest one by at least `refresh` blocks, `PROPOSAL_STEP` blocks and as
  many as that one lies above the one below it while fewer than
  `MAX_PROPOSALS` wait, or is the full move of `MAX_ADVANCE` blocks, so
  `advance_checkpoint` proposes it beside them;
- `overtake`: the node's chain does not hold the vault's best tip and is
  heavier, so that chain becomes the best tip and a chain that someone else
  presented can no longer pass fork choice. `advance_checkpoint` presents
  it, and proposes a block where the vault takes one, however few blocks
  the checkpoint moves. Once the lowest proposal's delay has passed,
  `finalize_checkpoint` does instead. It does so also when only the node's
  whole chain, beyond the edge, is heavier, with headers up to the
  proposal alone, and when the node's chain holds only the proposals up to
  the highest one whose delay has passed: the vault finalizes that proposal
  for a chain that holds it without fork choice, so a tie at the
  edge cannot keep the checkpoint, and with it the heavier chain, from
  moving;
- `advance`: nothing is proposed and the node's chain lets the checkpoint
  move at least `refresh` blocks, so `advance_checkpoint` proposes a
  checkpoint;
- `wait`: the node's chain holds every proposal and the vault's best tip,
  but no delay has passed. `wake_at` names the Momentum when the lowest
  proposal's delay ends, and `poll` says whether a block that the vault
  takes beside the proposals may come first, so the relayer reads its node
  again after each interval. Without it, the relayer still reads the vault
  after each interval and decides again once its best tip or proposals
  change. It also waits, with `poll`, while only the node's whole chain,
  beyond the edge, outweighs a best tip that it does not hold, and the
  lowest proposal, which it holds, has not waited out its delay: the
  finalization at the delay's end lets a call reach higher, and the
  vault's move delay then leaves the relayer one round to present its
  chain;
- `behind`: the vault has seen a chain at least as heavy as the node's, so
  any evidence from the node would fail fork choice, and no `overtake`
  applies, or the node has no block above the checkpoint while a checkpoint
  or the best tip is above it. The relayer decides again after each
  interval;
- `disconnected`: the node's chain does not hold the vault's checkpoint;
- `idle`: nothing needs a call.

`behind` and `disconnected` need the operator: the node is lagging, or the
vault's checkpoint is on a branch the node does not follow. A proposal that
the node does not hold, met by `behind`, becomes the checkpoint once its
delay passes unless a heavier chain reaches the vault first.

A best tip that the node's chain does not hold came from a chain that
someone presented in another call, such as a refund's record on a private
branch. That chain passes fork choice until a heavier one reaches the vault,
and the delivery delay counts on relayers to present one in time. An
advance over a heavier chain succeeds whether or not the vault takes a block
of it, so the relayer presents its chain at once with an `overtake`, which a
spent gas budget does not withhold.

A caller may cut the chain just above the checkpoint to propose a one-block
move, or propose a block just above another caller's. The vault keeps every
proposal on a chain until the checkpoint passes it, and each waits out its
own delay, so neither holds back a longer or earlier move. A proposal must
lie `PROPOSAL_STEP` blocks above the highest one, or make the full move, and
once `MAX_PROPOSALS` wait, only the full move is taken. The
relayer proposes beside others only a block that lies at least as far above
the highest one as that one lies above the one below it, so it does not
propose again for every new block.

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
from vault_evidence.spv_evidence import (
    CHECKPOINT_DEPTH, MAX_ADVANCE, MAX_HEADERS, Chain, advance, advance_tip, finalization, presentation)


# The vault's CHECKPOINT_DELAY: Momentums between a proposal and its
# finalization.
CHECKPOINT_DELAY = 30
# The vault's PROPOSAL_LIFE: a finalization this many Momentums after the
# proposal starts a second delay instead, unless its headers reach the edge.
PROPOSAL_LIFE = 60
# The vault's PROPOSAL_STEP: the fewest blocks by which a proposal must lie
# above the highest one, unless it is the full move.
PROPOSAL_STEP = 8
# The vault's MAX_PROPOSALS: once this many wait, it takes only the full move.
MAX_PROPOSALS = 7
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
class Proposal:
    height: int
    hash: bytes
    momentum: int


@dataclass(frozen=True)
class VaultState:
    """The vault's proven state. Hashes are in the header's own byte order.
    `best_hash` and `best_work` are None until a call presents a chain.
    `proposals` run from the lowest to the highest. `late` is the Momentum
    of the finalization that last started a second delay, or zero.
    `most` is the most headers above the checkpoint that the vault takes in
    one call. `decide_nodes` takes the checkpoint's hash and work from the
    node it chooses."""
    checkpoint: int
    checkpoint_hash: bytes
    checkpoint_work: int
    momentum: int
    best_hash: bytes | None = None
    best_work: int | None = None
    proposals: tuple[Proposal, ...] = ()
    late: int = 0
    most: int = MAX_HEADERS


@dataclass(frozen=True)
class Action:
    action: str
    reason: str
    method: str | None = None
    evidence: bytes | None = None
    checkpoint: int | None = None
    wake_at: int | None = None
    poll: bool = False
    # Whether the evidence presents a chain heavier than the vault's best
    # tip, so that `present_chain` with it moves the best tip.
    presents: bool = False

    def to_json(self):
        return {
            "action": self.action, "method": self.method,
            "evidence": None if self.evidence is None else self.evidence.hex(),
            "checkpoint": self.checkpoint, "wakeAt": None if self.wake_at is None else str(self.wake_at),
            "poll": self.poll, "presents": self.presents, "reason": self.reason,
        }


def decide(chain, state, refresh=MAX_ADVANCE):
    """The relayer's next action. `chain` is the node's active chain from
    just above the checkpoint to its tip, or None when the node's tip is not
    above the checkpoint. An action whose evidence presents the chain up to
    the tip that one call reaches, which is heavier than the vault's best
    tip, says so, so that a relayer can present that chain alone when the
    vault's storage quota cannot hold the call."""
    action = _decide(chain, state, refresh)
    if action.evidence is None or action.evidence != presentation(chain, state.checkpoint, state.most):
        return action
    last = advance_tip(chain, state.checkpoint, state.most)
    best_work = state.checkpoint_work if state.best_work is None else state.best_work
    return replace(action, presents=_work(chain, state, last) > best_work)


def _work(chain, state, last):
    """The chain work of the node's block at `last`."""
    return state.checkpoint_work + sum(
        block_work(chain.block(height).header) for height in range(state.checkpoint + 1, last + 1))


def _decide(chain, state, refresh):
    require(1 <= refresh <= MAX_ADVANCE, f"The refresh interval must be 1 to {MAX_ADVANCE} blocks")
    proposals = state.proposals
    below = state.checkpoint
    momentum = None
    for proposal in proposals:
        require(below < proposal.height <= state.checkpoint + MAX_ADVANCE,
                "The proposals must rise from the checkpoint to within one advance of it")
        require(momentum is None or proposal.momentum >= momentum,
                "A higher proposal cannot come before a lower one")
        require(len(proposal.hash) == 32, "Expected a 32-byte block hash")
        below, momentum = proposal.height, proposal.momentum
    if chain is None or chain.tip_height <= state.checkpoint:
        if proposals:
            return Action("behind", "The node has no block above the checkpoint, but a checkpoint is proposed")
        if state.best_hash not in (None, state.checkpoint_hash):
            return Action("behind", "The node has no block above the checkpoint, but the vault's best tip is above it")
        return Action("idle", "The node has no block above the checkpoint")
    require(chain.start == state.checkpoint + 1, "Expected the node's chain from just above the checkpoint")
    if chain.block(state.checkpoint + 1).prev_hash != state.checkpoint_hash:
        return Action("disconnected", "The node's chain does not hold the vault's checkpoint")

    last = advance_tip(chain, state.checkpoint, state.most)
    tip_hash = chain.block(last).hash
    tip_work = _work(chain, state, last)
    best_hash = state.checkpoint_hash if state.best_hash is None else state.best_hash
    best_work = state.checkpoint_work if state.best_work is None else state.best_work
    heavier = tip_work > best_work or (tip_work == best_work and tip_hash == best_hash)
    full = state.checkpoint + MAX_ADVANCE
    proposed = min(last - CHECKPOINT_DEPTH, full)
    # A best tip that the node's chain does not hold came from a chain that
    # another call presented, such as a refund's record on a private branch.
    off_chain = state.best_hash not in (None, state.checkpoint_hash) and all(
        block.hash != state.best_hash for block in chain.blocks)

    def presented():
        return presentation(chain, state.checkpoint, state.most)

    def proposal_of():
        return advance(chain, state.checkpoint, state.most)

    def holds(proposal):
        return proposal.height <= last and chain.block(proposal.height).hash == proposal.hash

    def beyond():
        # Whether the node's whole chain outweighs the best tip although the
        # headers that one call carries do not.
        return chain.tip_height > last and tip_work + sum(
            block_work(chain.block(height).header) for height in range(last + 1, chain.tip_height + 1)) > best_work

    # The proposals lie on one chain, so the ones the node's chain holds are
    # the lowest.
    held = 0
    while held < len(proposals) and holds(proposals[held]):
        held += 1
    top = proposals[held - 1].height if held else state.checkpoint
    # Whether the vault takes the node's block beside the proposals it keeps.
    takes = proposed > top and (held == 0 or proposed == full or (
        proposed - top >= PROPOSAL_STEP and held < MAX_PROPOSALS))

    def due_target(kept):
        # The vault stores the highest proposal whose own delay has passed.
        return max(proposal.height for proposal in kept if state.momentum >= proposal.momentum + CHECKPOINT_DELAY)

    def expired(proposal):
        return state.momentum >= proposal.momentum + PROPOSAL_LIFE

    def due(kept):
        # When a finalization with all the headers it can carry stores one of
        # these proposals, or None if it would only start a second delay.
        # That delay is shared, and serves only the proposals that expired.
        at_edge = last == state.checkpoint + state.most
        ends = [proposal.momentum + CHECKPOINT_DELAY for proposal in kept if at_edge or not expired(proposal)]
        if len(ends) < len(kept) and state.momentum < state.late + PROPOSAL_LIFE:
            ends.append(state.late + CHECKPOINT_DELAY)
        return min(ends, default=None)

    def held_headers(kept, target):
        # Headers up to the highest proposal finalize one without fork
        # choice, but one that expired takes a chain to the edge.
        if any(proposal.height == target and expired(proposal) for proposal in kept):
            return presented()
        return finalization(chain, state.checkpoint, top)

    if held < len(proposals):
        # Another chain, such as a private branch, proposed them.
        if not heavier:
            if held and off_chain and beyond():
                ready = due(proposals)
                if state.momentum < ready:
                    # The finalization at the delay's end lets a call reach
                    # higher; the vault's move delay leaves one round.
                    return Action("wait", "The node's chain does not hold every proposed checkpoint and is heavier "
                                  "only beyond the edge; no delay has passed",
                                  checkpoint=proposals[0].height, wake_at=ready, poll=True)
                if due_target(proposals) <= top:
                    # The headers reach the highest proposal it holds, so a
                    # call that lands after another's delay ends stores that.
                    target = due_target(proposals)
                    return Action("overtake", "The node's chain does not hold every proposed checkpoint and is "
                                  "heavier only beyond the edge; its finalization stores the highest one whose "
                                  "delay has passed, which it holds, without fork choice", "finalize_checkpoint",
                                  held_headers(proposals, target), target)
            return Action("behind", "The node's chain does not hold every proposed checkpoint and is not heavier "
                          "than the vault's best tip")
        ready = due(proposals[:held])
        if ready is not None and state.momentum >= ready:
            argument = presented()
            return Action("replace", "The node's chain does not hold every proposed checkpoint and is heavier than "
                          "the vault's best tip; its finalization drops them and stores the highest one it holds "
                          "whose delay has passed", "finalize_checkpoint", argument, due_target(proposals[:held]))
        if not takes:
            return Action("replace", "The node's chain does not hold every proposed checkpoint and is heavier "
                          "than the vault's best tip; its advance drops them and proposes nothing",
                          "advance_checkpoint", presented(), top)
        argument, checkpoint = proposal_of()
        return Action("replace", "The node's chain does not hold every proposed checkpoint and is heavier than "
                      "the vault's best tip", "advance_checkpoint", argument, checkpoint)

    if proposals:
        ready = due(proposals)
        if ready is None or state.momentum >= ready:
            target = due_target(proposals)
            if not heavier:
                if off_chain and beyond():
                    # A tie at the edge, for one: the finalization
                    # raises the checkpoint, and a later advance reaches past
                    # the best tip.
                    return Action("overtake", "The node's chain holds the proposed checkpoints, the lowest of which "
                                  "has waited out its delay, but not the vault's best tip, and is heavier only "
                                  "beyond the edge; its finalization moves the checkpoint without fork choice",
                                  "finalize_checkpoint", held_headers(proposals, target), target)
                return Action("behind", "The vault has seen a chain at least as heavy as the node's")
            argument = presented()
            if off_chain:
                return Action("overtake", "The node's chain holds the proposed checkpoints, the lowest of which "
                              "has waited out its delay, but not the vault's best tip, and is heavier",
                              "finalize_checkpoint", argument, target)
            if ready is None:
                return Action("renew", "The node's chain holds the proposed checkpoints, which have waited too long, "
                              "so its finalization starts a second delay", "finalize_checkpoint", argument, target)
            return Action("finalize", "The node's chain holds the proposed checkpoints and the lowest one's delay "
                          "has passed", "finalize_checkpoint", argument, target)
        under = proposals[-2].height if len(proposals) > 1 else state.checkpoint
        if heavier and takes:
            if off_chain:
                argument, checkpoint = proposal_of()
                return Action("overtake", "The node's chain holds the proposed checkpoints but not the vault's "
                              "best tip, and is heavier", "advance_checkpoint", argument, checkpoint)
            if proposed - top >= max(refresh, top - under) or proposed == full:
                argument, checkpoint = proposal_of()
                return Action("queue", f"The node's chain holds the proposed checkpoints and a block "
                              f"{_blocks(proposed - top)} above the highest", "advance_checkpoint", argument,
                              checkpoint)
        if off_chain:
            if not heavier:
                if beyond():
                    return Action("wait", "The node's chain holds the proposed checkpoints but not the vault's best "
                                  "tip, and is heavier only beyond the edge; no delay has passed",
                                  checkpoint=proposals[0].height, wake_at=ready, poll=True)
                return Action("behind", "The node's chain holds the proposed checkpoints but not the vault's best "
                              "tip, and is not heavier")
            return Action("overtake", "The node's chain holds the proposed checkpoints but not the vault's best "
                          "tip, and is heavier; its advance proposes nothing", "advance_checkpoint",
                          presented(), top)
        return Action("wait", "The node's chain holds the proposed checkpoints; no delay has passed",
                      checkpoint=proposals[0].height, wake_at=ready, poll=top < full)

    if off_chain:
        if not heavier:
            return Action("behind", "The node's chain does not hold the vault's best tip and is not heavier")
        if proposed <= state.checkpoint:
            return Action("overtake", "The node's chain does not hold the vault's best tip and is heavier; its "
                          "advance proposes nothing", "advance_checkpoint", presented(),
                          state.checkpoint)
        argument, checkpoint = proposal_of()
        return Action("overtake", "The node's chain does not hold the vault's best tip and is heavier",
                      "advance_checkpoint", argument, checkpoint)
    if proposed - state.checkpoint < refresh:
        return Action("idle", f"The checkpoint can move {_blocks(max(proposed - state.checkpoint, 0))}, "
                      f"fewer than {refresh}")
    if not heavier:
        return Action("behind", "The vault has seen a chain at least as heavy as the node's")
    argument, checkpoint = proposal_of()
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
    parser.add_argument("--proposal", nargs=3, action="append", default=[],
                        metavar=("HEIGHT", "HASH", "MOMENTUM"),
                        help="a proposed checkpoint's height, hash in hex and Momentum; repeat for each, lowest first")
    parser.add_argument("--late", type=int, default=0,
                        help="the Momentum of the finalization that last started a second delay")
    parser.add_argument("--max-headers", type=int, default=MAX_HEADERS,
                        help="the most headers above the checkpoint that the vault takes in one call")
    parser.add_argument("--refresh", type=int, default=MAX_ADVANCE,
                        help="the fewest blocks an advance must move the checkpoint")
    parser.add_argument("--lag-alert", type=int, default=LAG_ALERT,
                        help="the blocks behind the chosen node at which another node raises an alert")
    args = parser.parse_args()
    require(len(args.rpc_port) == len(args.cookie), "Each node takes one --rpc-port and one --cookie")
    proposals = []
    for height, value, momentum in args.proposal:
        require(height.isdigit() and momentum.isdigit(), "A proposal takes a height, a hash and a Momentum")
        proposals.append(Proposal(int(height), _hash(value, "proposal hash"), int(momentum)))
    require((args.best_hash is None) == (args.best_work is None), "The best tip takes --best-hash and --best-work")
    require(args.checkpoint >= 0 and args.momentum >= 0, "Expected a checkpoint and a Momentum height")
    require(0 <= args.late <= args.momentum, "A second delay cannot have started after the frontier Momentum")

    stored = None if args.checkpoint_hash is None else _hash(args.checkpoint_hash, "checkpoint hash")
    rpcs = [BitcoinRPC(port, cookie) for port, cookie in zip(args.rpc_port, args.cookie)]
    state = VaultState(
        checkpoint=args.checkpoint, checkpoint_hash=stored, checkpoint_work=None, momentum=args.momentum,
        best_hash=None if args.best_hash is None else _hash(args.best_hash, "best tip hash"),
        best_work=None if args.best_work is None else int.from_bytes(_hash(args.best_work, "chain work"), "big"),
        proposals=tuple(proposals), late=args.late, most=args.max_headers,
    )
    report = decide_nodes(read_nodes(rpcs, args.checkpoint, stored), state, args.refresh, args.lag_alert)
    print(json.dumps(report.to_json()))


if __name__ == "__main__":
    main()
