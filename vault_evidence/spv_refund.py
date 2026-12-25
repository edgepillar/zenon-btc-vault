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

[`spv_owner.py`](spv_owner.py) proves the refund, and says which chains the
vault takes. A delivery from above the checkpoint must also hold the vault's
best tip. The [standing relayer](spv_relayer.py) keeps the public chain that
tip, so the owner only waits for it.

The caller passes the state as one JSON object: `vault` with the checkpoint's
height and hash, the Momentum that stored it, the best tip's hash and work,
the Momentum of the last reorganization and the frontier Momentum, `deposit`
with the leaves of the deposit's output, `refunds`, the txids of every refund
that the owner has signed for it, as Bitcoin Core shows them, and `output` with
the output's own `txid` and `vout`.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
from pathlib import Path

from regtest import BitcoinRPC, RegtestError, require
from vault_evidence import spv_owner
from vault_evidence.spv_evidence import REGTEST, Parameters, prove, stored_checkpoints
from vault_evidence.spv_owner import Wait, hash_of, known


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
class Vault(spv_owner.Vault):
    """The vault's state with the Momentum that stored its checkpoint, None
    until a finalization has, and that of the last reorganization of its best
    tip, None until a call has presented a chain."""
    moved: int | None = None
    reorganized: int | None = None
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


def decide(view, vault, deposit):
    """The owner's next step."""
    try:
        return _decide(view, vault, deposit)
    except Wait as wait:
        return Step("wait", str(wait), wake_at=wait.wake_at)


def _decide(view, vault, deposit):
    if deposit.delivered:
        return Step("delivered", "The vault has paid the deposit out")
    if not deposit.registered:
        raise Wait("The vault holds no deposit for this output")
    spv_owner.check_view(view, vault)
    if deposit.anchor not in (None, HELD) and view.hash_at(deposit.anchor_height) != deposit.anchor:
        return _hold(view, vault, deposit)
    if view.found is None:
        raise Wait("The node's chain holds no refund of the deposit")
    txid, height = view.found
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
            raise Wait("The node's chain runs so far above the checkpoint that no call can deliver; the refund can be "
                       "claimed once the checkpoint has passed it")
        return Step("claim", "The refund is recorded" if deposit.claim is None else "The claim is too old",
                    "claim_refund", deposit.revision, deposit.anchor)
    ready = deposit.claimed + delays.delivery
    if now < ready:
        raise Wait("The claim waits out the delivery delay", ready)
    if height > vault.checkpoint:
        _check_tip(view, vault)
    return _prove("approve", view, vault, deposit.claim, "The claim has waited long enough")


def _check_tip(view, vault):
    """Waits while the vault delivers nothing from above the checkpoint."""
    now, delays = vault.momentum, vault.delays
    if vault.moved is not None and now < vault.moved + delays.move:
        raise Wait("The checkpoint has just moved", vault.moved + delays.move)
    if vault.reorganized is not None and now < vault.reorganized + delays.delivery:
        raise Wait("The vault's best tip has just been reorganized", vault.reorganized + delays.delivery)
    if vault.best_hash is not None and not view.holds(vault.best_hash):
        raise Wait("The node's chain does not hold the vault's best tip")


def _prove(step, view, vault, number, reason):
    """A call that proves the node's refund."""
    method, evidence = spv_owner.prove_found(view, vault, CALLS[step], vault.delays.confirmations, "refund")
    return Step(step, reason, method, number, evidence=evidence)


def _hold(view, vault, deposit):
    """The node's chain does not hold the recorded refund's block."""
    reason = "The node's chain does not hold the block in which the refund was recorded"
    stored = stored_checkpoints(vault.checkpoint, vault.first)
    chain = view.chain
    if deposit.anchor_height > vault.checkpoint:
        chain = spv_owner.presented(view, vault, CALLS["hold"])
        above = spv_owner.work_from(chain, vault.checkpoint + 1)
        if chain.tip_height <= vault.checkpoint or not spv_owner.passes(view, vault, chain) or (
                view.checkpoint_work + above <= deposit.anchor_work):
            raise Wait(reason + ", but is no heavier than one that the vault has seen")
    method, evidence = prove(chain, CALLS["hold"], stored, height=deposit.anchor_height, vault=vault.parameters)
    return Step("hold", reason, method, deposit.revision, evidence=evidence)


def read_view(rpc, vault, deposit, refunds, output=None):
    """What the node shows, or None while its tip is below the checkpoint. A
    recorded refund whose block the chain still holds is there, and another
    one is looked for. `output` is the txid and the index of the deposit's
    output, which every refund spends."""
    tip = rpc.call("getblockcount")
    if tip < vault.checkpoint:
        return None
    anchored = deposit.anchor not in (None, HELD)
    refund = None
    if anchored and deposit.anchor_height <= tip and (
            bytes.fromhex(rpc.call("getblockhash", deposit.anchor_height))[::-1] == deposit.anchor):
        refund = deposit.recorded, deposit.anchor_height
    if refund is None:
        refund = spv_owner.find(rpc, refunds, max(vault.first + 1, deposit.funded), tip, spends=output)
    return spv_owner.read_chain(rpc, vault, tip, refund, [deposit.anchor_height] if anchored else [])


def _state(text):
    """The vault, the deposit and the refunds from the caller's JSON."""
    state = json.loads(text)
    vault, deposit = state["vault"], state["deposit"]
    named = state.get("parameters", {})
    parameters, delays = REGTEST, Delays()
    if named:
        parameters = Parameters(most=named["maxHeaders"], depth=named["depth"])
        delays = Delays(named["confirmations"], named["deliveryDelay"], named["claimLife"], named["moveDelay"])
    require(0 < delays.delivery < delays.life and 0 < delays.confirmations <= parameters.depth,
            "A vault cannot have these parameters")
    return (
        Vault(**spv_owner.vault_fields(vault, parameters), moved=known(vault["moved"], int),
              reorganized=known(vault["reorganized"], int), delays=delays),
        Deposit(deposit["registered"], deposit["funded"], known(deposit["recorded"], hash_of),
                known(deposit["anchor"], hash_of), known(deposit["anchorHeight"], int),
                known(deposit["anchorWork"], lambda work: int(work, 16)), known(deposit["revision"], int),
                known(deposit["claim"], int), known(deposit["claimed"], int), deposit["delivered"]),
        [hash_of(txid)[::-1] for txid in state["refunds"]],
        known(state.get("output"), lambda output: (hash_of(output["txid"])[::-1], output["vout"])),
    )


def main():
    parser = argparse.ArgumentParser(description="Decide the next step towards a deposit's refund from the vault.")
    parser.add_argument("--rpc-port", type=int, required=True)
    parser.add_argument("--cookie", type=Path, required=True)
    parser.add_argument("state", help="the vault's state, the deposit's and its refunds as JSON")
    args = parser.parse_args()
    vault, deposit, refunds, output = _state(args.state)
    require(refunds, "Expected at least one refund")
    try:
        view = None if deposit.delivered else read_view(
            BitcoinRPC(args.rpc_port, args.cookie), vault, deposit, refunds, output)
    except OSError as error:
        raise RegtestError(f"The Bitcoin node did not answer: {error}") from error
    print(json.dumps(decide(view, vault, deposit).to_json()))


if __name__ == "__main__":
    main()
