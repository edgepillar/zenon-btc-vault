"""Decide the next step of a deposit's owner in the vault that holds a Bitcoin light client.

The owner locks bitcoin in an output whose key path takes the release's cooperative key and whose one leaf gives the
bitcoin back to the owner's refund key. A second output of the same transaction commits to the deposit's terms, as for
`contract-spv`. The vault takes the deposit with the proof of that output, once the client in its storage has held the
output's block deep enough for long enough. It pays the deposit back for a refund of the output on the same condition.
`Client.deep_for` reads that condition as the contract does, so a call goes out only when it will be paid.

`deposit` returns the next step towards a deposit:

- `pay`: what the owner's wallet has to pay, once the client follows the node's chain and a relayer keeps it running;
- `register`: the call that hands the deposit over, with the proof of its funding;
- `wait`: with the reason, and the Momentum `wake_at` when that is known;
- `registered`: the vault holds the deposit;
- `refused`: the transaction does not pay what the vault expects, or its block has a coinbase too long for the call.
  The owner takes the bitcoin back.

`refund` returns the next step towards the deposit's refund, once the owner has taken the bitcoin back:

- `coinbase`: a piece of the coinbase of the refund's block, from byte `at` on, which a long one needs first;
- `refund`: the call that pays the deposit back, with the proof of the refund;
- `wait`, as above;
- `refunded`: the vault has paid the deposit back;
- `unknown`: the vault holds no deposit of this owner for the output.

Each look at the vault's storage may need a value that the caller has not read yet. Both raise `Missing` for it, as
`light_relayer.decide` does.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from hashlib import sha3_256
import json
from pathlib import Path
import sys

from regtest import BitcoinRPC, RegtestError, require
from vault_evidence.light_relayer import FINAL, HEAD, PIECE, Client, Missing, apart, prove
from vault_evidence.spv_deposit import ALL, DUST, Terms, payment
from vault_evidence.spv_evidence import Chain, NotInBlocks, find_transaction, hash256
from vault_evidence.spv_owner import Wait, hash_of, known

# The states of a vault in the contract.
REGISTERED, AUTHORIZED, REFUNDED = 1, 2, 3
# A refund's proof carries its block's coinbase up to so many bytes, and leaves a longer one to `coinbase` calls. A
# deposit's proof always carries it, and the call does not fit beside a much longer one.
WHOLE, LONGEST_FUNDING = 2_048, 4_096
# What a vault keeps of a coinbase that came in pieces: the whole one, or SHA-256's state and where the next piece goes.
WHOLE_COINBASE, READING = 64, 76


@dataclass(frozen=True)
class Settled:
    """How deep a block must be in the client's best chain, and for how many Momentums of its clock."""
    depth: int
    delay: int


# The regtest fixture's, in contract-light-client/src/regtest.rs.
FUNDING, REFUND = Settled(2, 30), Settled(7, 60)


def vault_key(txid, vout):
    """The key of a vault's record, from the funding's txid in the contract's byte order."""
    return sha3_256(b"vault" + txid + vout.to_bytes(4, "big")).digest()


@dataclass(frozen=True)
class Vault:
    """A vault's record in the contract's storage."""
    depositor: bytes
    asset: bytes
    payout: int
    recipient: bytes
    refund_key: bytes
    state: int
    coinbase: bytes

    @classmethod
    def read(cls, record):
        require(len(record) in (111, 111 + WHOLE_COINBASE, 111 + READING), "Expected a vault's record")
        return cls(record[:20], record[20:30], int.from_bytes(record[30:38], "big"), record[38:70], record[70:102],
                   record[102], record[111:])


@dataclass(frozen=True)
class Step:
    step: str
    reason: str
    method: str | None = None
    evidence: bytes | None = None
    # For `coinbase`: the byte at which the piece starts.
    at: int | None = None
    wake_at: int | None = None

    def to_json(self):
        return {"step": self.step, "reason": self.reason, "method": self.method,
                "evidence": known(self.evidence, bytes.hex), "at": self.at, "wakeAt": known(self.wake_at, str)}


def _follows(client, node, momentum, patience):
    """Waits for a client that follows the node's chain, and that somebody keeps running."""
    tip = client.tip
    if node.height < tip.height or node.hash(tip.height) != tip.hash:
        raise Wait(f"The client's tip {tip.height} is not on the node's chain")
    if momentum - client.last > 2 * patience:
        raise Wait(f"No input has reached the client since Momentum {client.last}, so no relayer seems to keep it")


def _settled(client, node, height, settled, momentum):
    """Waits until the client has held the node's block at `height` deep enough for long enough."""
    root = client.root
    if height <= root.height:
        if node.hash(root.height) != root.hash:
            raise Wait(f"The client's root {root.height} is not on the node's chain")
        return
    if client.hash_at(height) != node.hash(height):
        raise Wait(f"The client's best chain does not hold the node's block {height} yet")
    deep = client.deep_for(height, settled.depth)
    if deep == FINAL or deep is not None and deep >= settled.delay:
        return
    if deep is None:
        raise Wait(f"Block {height} is not {settled.depth} blocks deep in the client's best chain yet")
    # The clock moves by one Momentum at most.
    raise Wait(f"Block {height} has been deep enough for {deep} of the {settled.delay} Momentums",
               wake_at=momentum + settled.delay - deep)


def deposit(client, record, node, terms, txid, momentum, patience, settled=FUNDING):
    """The owner's next step towards a deposit. `record` is the vault's record for the output, `txid` the funding's
    in the contract's byte order, or None before the owner's wallet has made it, and `patience` the client's."""
    if record is not None:
        return Step("registered", "The vault holds the deposit")
    try:
        _follows(client, node, momentum, patience)
        if txid is None:
            return Step("pay", "The client follows the node's chain, so the bitcoin can go out")
        found = node.find(txid)
        if found is None:
            raise Wait("The node's chain does not hold the transaction yet")
        height, transaction = found
        if not terms.paid_by(transaction):
            return Step("refused", "The transaction does not pay the deposit's output first and commit to its terms, "
                        "so the vault cannot take the deposit. Take the bitcoin back")
        _settled(client, node, height, settled, momentum)
        evidence, coinbase = node.prove(txid, client.root.height, witness=False)
        if len(coinbase) > LONGEST_FUNDING:
            return Step("refused", f"The funding's block has a coinbase of {len(coinbase)} bytes, too long for the "
                        "vault's call. Take the bitcoin back")
        return Step("register", f"The client has settled the funding's block {height}", "register", evidence)
    except Wait as wait:
        return Step("wait", str(wait), wake_at=wait.wake_at)


def refund(client, record, node, owner, refunds, momentum, settled=REFUND):
    """The owner's next step towards the deposit's refund. `refunds` are the txids, in the contract's byte order, of
    every refund of the output that the owner has signed."""
    if record is None or record.depositor != owner:
        return Step("unknown", "The vault holds no deposit of this owner for the output")
    if record.state == REFUNDED:
        return Step("refunded", "The vault has paid the deposit back")
    try:
        found = next(((txid, place) for txid in refunds if (place := node.find(txid)) is not None), None)
        if found is None:
            raise Wait("None of the refunds is in the node's chain yet")
        txid, (height, _) = found
        _settled(client, node, height, settled, momentum)
        evidence, coinbase = node.prove(txid, client.root.height, witness=True)
        if len(coinbase) <= WHOLE:
            return Step("refund", f"The client has settled the refund's block {height}", "refund", evidence)
        kept = record.coinbase
        if len(kept) == WHOLE_COINBASE and kept[:32] == hash256(coinbase):
            return Step("refund", f"The vault has the coinbase of the refund's block {height}", "refund",
                        node.without_coinbase(evidence))
        # A reading of another coinbase leads to the wrong one, and then the next starts again.
        at = int.from_bytes(kept[32:36], "big") if len(kept) == READING else 0
        return Step("coinbase", f"The refund's block {height} has a coinbase of {len(coinbase)} bytes, which goes "
                    f"first, from byte {at}", "coinbase", coinbase[at:at + PIECE], at)
    except Wait as wait:
        return Step("wait", str(wait), wake_at=wait.wake_at)


class Node:
    """The owner's Bitcoin node: its best chain, the transactions in it from the height `low` up, and their proofs."""

    def __init__(self, rpc, low=0, kept=8):
        self.rpc, self.low, self.kept = rpc, low, kept
        self.height = rpc.call("getblockcount")

    def hash(self, height):
        return bytes.fromhex(self.rpc.call("getblockhash", height))[::-1]

    def find(self, txid):
        """The height of the block that holds a transaction, and the transaction, or None."""
        try:
            height = find_transaction(self.rpc, txid, self.low, self.height)
        except NotInBlocks:
            return None
        block = Chain.from_rpc(self.rpc, height, height).block(height)
        return height, next(transaction for transaction in block.transactions if transaction.txid == txid)

    def prove(self, txid, root, witness):
        """The evidence for a transaction as the contract takes it while the client's root is at `root`, and the
        coinbase of its block."""
        _, evidence = prove(self.rpc, txid, root, self.kept, witness)
        headers = 6 + 80 * int.from_bytes(evidence[4:6], "big")
        if witness:
            return evidence, apart(evidence[headers:])[1]
        # A txid proof carries the coinbase in the same place, without the reserved value.
        at = headers + 9 + 64 * evidence[headers + 8]
        return evidence, evidence[at + 2:at + 2 + int.from_bytes(evidence[at:at + 2], "big")]

    @staticmethod
    def without_coinbase(evidence):
        headers = 6 + 80 * int.from_bytes(evidence[4:6], "big")
        return evidence[:headers] + apart(evidence[headers:])[0]


def _terms(named):
    terms = Terms(
        *(hash_of(named[key]) for key in ("chain", "contract")), bytes.fromhex(named["owner"]), hash_of(named["asset"]),
        named["amount"], *(hash_of(named[key]) for key in ("recipient", "refundKey", "cooperativeKey")))
    require(len(terms.owner) == 20 and any(terms.recipient) and DUST <= terms.amount <= ALL,
            "The vault takes no deposit with these terms")
    return terms


def main():
    parser = argparse.ArgumentParser(description="Decide the next step of a deposit's owner in the vault that holds a "
                                     "light client. Standard input holds the Momentum, the values that the decision "
                                     "has asked for by key, in hex, and the deposit.")
    parser.add_argument("--rpc-port", type=int, required=True)
    parser.add_argument("--cookie", type=Path, required=True)
    parser.add_argument("way", choices=("deposit", "refund"))
    args = parser.parse_args()
    asked = json.load(sys.stdin)
    values = {bytes.fromhex(key): known(value, bytes.fromhex) for key, value in asked["values"].items()}
    rules = asked.get("rules", {})
    settled = Settled(**rules["settled"]) if "settled" in rules else (FUNDING if args.way == "deposit" else REFUND)
    held = asked["deposit"]
    txid = known(held.get("txid"), lambda shown: hash_of(shown)[::-1])
    try:
        if values.get(HEAD, b"") is None:
            raise RegtestError("The vault holds no light client yet")
        client, record = Client(values), None
        if txid is not None:
            key = vault_key(txid, 0)
            if key not in values:
                raise Missing(key)
            record = known(values[key], Vault.read)
        node = Node(BitcoinRPC(args.rpc_port, args.cookie), asked.get("from", 0), rules.get("kept", 8))
        momentum = asked["momentum"]
        if args.way == "deposit":
            terms = _terms(asked["terms"])
            step = deposit(client, record, node, terms, txid, momentum, rules.get("patience", 10), settled)
            answer = {**step.to_json(), "outputKey": terms.output_key.hex(),
                      "payment": payment(node.rpc, terms) if step.step == "pay" else None}
        else:
            refunds = [hash_of(shown)[::-1] for shown in held["refunds"]]
            answer = refund(client, record, node, bytes.fromhex(asked["owner"]), refunds, momentum, settled).to_json()
    except Missing as missing:
        print(json.dumps({"missing": missing.key.hex()}))
        return
    except OSError as error:
        raise RegtestError(f"The Bitcoin node did not answer: {error}") from error
    print(json.dumps(answer))


if __name__ == "__main__":
    main()
