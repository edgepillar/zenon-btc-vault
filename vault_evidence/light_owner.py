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
- `authorize`: the call that allows the payout, for an owner who wants that, and `authorized` once the vault has it;
- `refused`: the transaction does not pay what the vault expects, or its block has a coinbase too long for the call.
  The owner takes the bitcoin back. Or the vault has paid the deposit back, and authorizes nothing any more.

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

from regtest import BitcoinRPC, RegtestError, RPCError, require, unanswered
from vault_evidence.light_relayer import FINAL, HEAD, LEVEL, PIECE, Client, Missing, prove
from vault_evidence.spv_deposit import ALL, DUST, Terms, payment
from vault_evidence.spv_evidence import Chain, hash256, parse_transaction
from vault_evidence.spv_owner import Wait, find, hash_of, known

# The states of a vault in the contract.
REGISTERED, AUTHORIZED, REFUNDED = 1, 2, 3
# A refund's proof carries its block's coinbase up to so many bytes, and leaves a longer one to `coinbase` calls. A
# deposit's proof always carries it. Each byte takes about 100 gas. Beside so many, in a block with 14 levels, the call
# leaves some 80,000 of its 2 million gas for the two blocks more that it reads after a fall of the difficulty.
WHOLE, LONGEST_FUNDING = 2_048, 2_816
# What a vault keeps of a coinbase that came in pieces: the whole one, or SHA-256's state and where the next piece goes.
WHOLE_COINBASE, READING = 64, 76
# The length of a vault's record without that.
RECORD = 119
# What it takes of the storage quota, with its key and the room for a coinbase that comes in pieces.
SPACE = 64 + RECORD + 1 + READING


@dataclass(frozen=True)
class Settled:
    """How deep a block must be in the client's best chain, and for how many Momentums of its clock."""
    depth: int
    delay: int


# The regtest fixture's, in contract-light-client/src/regtest.rs. ROOM is for how many blocks to come the vault has to
# have room before it takes a deposit.
FUNDING, REFUND, CSV_DELAY, ROOM = Settled(2, 30), Settled(7, 60), 6, 96
# Two hours without an input: twice the longest that a relayer leaves mainnet's rules without one.
QUIET = 720


@dataclass(frozen=True)
class LightTerms(Terms):
    """The terms of a deposit in this vault, which names the bitcoin apart from the deposit: `amount` is the deposit in
    the asset's smallest unit, and `sats` the bitcoin in the output."""
    sats: int = 0

    @property
    def commitment(self):
        return sha3_256(
            b"zenon-btc-vault/light-admission/v1\0" + self.chain + self.contract + (0).to_bytes(4, "big") + self.owner
            + self.asset + self.amount.to_bytes(8, "big") + self.sats.to_bytes(8, "big") + self.recipient
            + self.refund_key + self.csv_delay.to_bytes(2, "big")).digest()

    @property
    def outputs(self):
        return (self.sats, b"\x51\x20" + self.output_key), (0, b"\x6a\x20" + self.commitment)


def vault_key(txid, vout):
    """The key of a vault's record, from the funding's txid in the contract's byte order."""
    return sha3_256(b"vault" + txid + vout.to_bytes(4, "big")).digest()


@dataclass(frozen=True)
class Vault:
    """A vault's record in the contract's storage."""
    depositor: bytes
    asset: bytes
    # The deposit in the asset's smallest unit, and the bitcoin in the output.
    amount: int
    sats: int
    recipient: bytes
    refund_key: bytes
    state: int
    coinbase: bytes

    @classmethod
    def read(cls, record):
        """What the contract writes: the fields and the input that wrote them last, and while the vault holds the
        deposit the length of what it has read of a coinbase, with room for the longest."""
        ended = record[RECORD - 9:RECORD - 8] == bytes([REFUNDED])
        require(len(record) == RECORD + (0 if ended else 1 + READING), "Expected a vault's record")
        read = record[RECORD + 1:RECORD + 1 + record[RECORD]] if len(record) > RECORD else b""
        require(len(read) in (0, WHOLE_COINBASE, READING), "Expected a coinbase or a part of one")
        return cls(record[:20], record[20:30], *(int.from_bytes(record[at:at + 8], "big") for at in (30, 38)),
                   record[46:78], record[78:110], record[110], read)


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


def _silence(client, momentum, quiet):
    """What an owner has to know once no input has reached the client for more than `quiet` Momentums, or None."""
    return None if momentum - client.last <= quiet else (
        f"No input has reached the client since Momentum {client.last}. Unless Settlement is paused, no relayer seems "
        "to keep it")


def _follows(client, node, momentum, quiet):
    """Waits for a client that follows the node's chain, and that has had an input within `quiet` Momentums. The state
    that the caller reads can lie some minutes behind."""
    tip = client.tip
    if node.height < tip.height:
        raise Wait(f"The node's chain ends at block {node.height} and the client's at {tip.height}, so the node lags")
    if node.hash(tip.height) != tip.hash:
        raise Wait(f"The client's tip {tip} is not on the node's chain")
    if silence := _silence(client, momentum, quiet):
        raise Wait(silence)


def _settled(client, node, height, settled, momentum):
    """Waits until the client has held the node's block at `height` deep enough for long enough."""
    root = client.root
    if height <= root.height:
        if node.hash(root.height) != root.hash:
            raise Wait(f"The client's root {root} is not on the node's chain")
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


# A wallet that raises the fee of a payment can also move its outputs.
UNFIT = ("The payment does not pay the deposit's output first and commit to its terms, so the vault cannot take the "
         "deposit")


def _since(node):
    """Where the node has looked for a transaction whose first output somebody has spent."""
    return f". It has looked from block {node.low} on" if node.low else ""


def missing_payment(node, txid):
    """Why the node's chain does not hold a payment. A wallet that raises its fee makes another one."""
    if node.waiting(txid):
        return "The payment waits in the node's mempool for a block"
    return ("Neither the node's chain nor its mempool holds the payment. If its fee was raised, name its new txid "
            f"instead{_since(node)}")


def _missing_refund(node, funding, refunds):
    """Why the node's chain holds none of the refunds of a deposit's output."""
    if any(map(node.waiting, refunds)):
        return "A refund waits in the node's mempool for a block"
    if node.unspent(funding, 0):
        return "Nothing has spent the payment's output, so no refund has gone out yet"
    return ("Another transaction than the refunds has spent the payment's output. If it is a refund whose fee was "
            f"raised, its txid has to be named too. If it is the payout, the vault pays nothing back{_since(node)}")


def _roomy(client, room, spare):
    """Waits for a vault that takes a deposit now, and that has the storage quota for its record."""
    if spare is not None and spare < SPACE:
        raise Wait(f"The vault has {spare} bytes of storage quota left, and a deposit takes {SPACE}. Anyone can buy it "
                   "more")
    if client.room < LEVEL * room:
        raise Wait(f"The vault has room for {client.room // LEVEL} blocks to come and takes no deposit below {room}. "
                   "Its relayer makes more once somebody has bought it the storage quota")


def deposit(client, record, node, terms, txid, momentum, quiet, settled=FUNDING, authorize=False, room=ROOM,
            spare=None):
    """The owner's next step towards a deposit. `record` is the vault's record for the output, and `txid` the funding's
    in the contract's byte order, or None before the owner's wallet has made it. After `quiet` Momentums without an
    input nobody seems to keep the client running. With `authorize` the owner also allows the payout. `spare` is the
    vault's storage quota left, where its domain keeps one."""
    if record is not None:
        if not authorize:
            return Step("registered", "The vault holds the deposit")
        if record.state == AUTHORIZED:
            return Step("authorized", "The vault has the owner's authorization. If the payout comes, it keeps the "
                        "deposit for good")
        if record.state == REFUNDED:
            return Step("refused", "The vault has paid the deposit back, so it authorizes no payout")
        return Step("authorize", "The vault holds the deposit", "authorize")
    try:
        _follows(client, node, momentum, quiet)
        if txid is None:
            _roomy(client, room, spare)
            return Step("pay", "The client follows the node's chain, so the bitcoin can go out")
        found = node.find([txid])
        waiting = node.waiting(txid) if found is None else None
        if waiting is not None and not terms.paid_by(waiting):
            return Step("refused", f"{UNFIT}. No block has it yet, so `light_wallet.py pay` can still replace it")
        if found is None:
            raise Wait(missing_payment(node, txid))
        _, height, transaction, coinbase = found
        if not terms.paid_by(transaction):
            return Step("refused", f"{UNFIT}. Take the bitcoin back")
        if len(coinbase) > LONGEST_FUNDING:
            return Step("refused", f"The funding's block has a coinbase of {len(coinbase)} bytes, too long for the "
                        "vault's call. Take the bitcoin back")
        # Without a payout to come a deposit only costs its fee, and comes back a day later at best.
        if not node.unspent(txid, 0):
            return Step("refused", "Something has spent the payment's output, or waits in the mempool to do so. A "
                        "deposit would stand for nothing")
        if node.height + 1 >= height + terms.csv_delay:
            return Step("refused", f"The bitcoin can go back since block {height + terms.csv_delay}, so nobody lets a "
                        "payout out any more. Take it back")
        _settled(client, node, height, settled, momentum)
        _roomy(client, room, spare)
        return Step("register", f"The client has settled the funding's block {height}", "register",
                    node.prove(txid, height, client.root.height, witness=False))
    except Wait as wait:
        return Step("wait", str(wait), wake_at=wait.wake_at)


def refund(client, record, node, owner, funding, refunds, momentum, quiet=QUIET, settled=REFUND):
    """The owner's next step towards the deposit's refund. `funding` is the txid of the deposit's transaction, and
    `refunds` are those of every refund of its output that the owner has signed, all in the contract's byte order. After
    `quiet` Momentums without an input a wait may never end by itself, so its reason says that too."""
    if record is None or record.depositor != owner:
        return Step("unknown", "The vault holds no deposit of this owner for the output")
    if record.state == REFUNDED:
        return Step("refunded", "The vault has paid the deposit back")
    try:
        found = node.find(refunds, spends=(funding, 0))
        if found is None:
            raise Wait(_missing_refund(node, funding, refunds))
        txid, height, _, coinbase = found
        _settled(client, node, height, settled, momentum)
        if len(coinbase) <= WHOLE:
            return Step("refund", f"The client has settled the refund's block {height}", "refund",
                        node.prove(txid, height, client.root.height, witness=True))
        kept = record.coinbase
        if len(kept) == WHOLE_COINBASE and kept[:32] == hash256(coinbase):
            return Step("refund", f"The vault has the coinbase of the refund's block {height}", "refund",
                        node.prove(txid, height, client.root.height, witness=True, apart=True))
        # A reading of another coinbase leads to the wrong one, and then the next starts again.
        at = int.from_bytes(kept[32:36], "big") if len(kept) == READING else 0
        return Step("coinbase", f"The refund's block {height} has a coinbase of {len(coinbase)} bytes, which goes "
                    f"first, from byte {at}", "coinbase", coinbase[at:at + PIECE], at)
    except Wait as wait:
        silence = _silence(client, momentum, quiet)
        return Step("wait", f"{wait}. {silence}" if silence else str(wait), wake_at=wait.wake_at)


class Node:
    """The owner's Bitcoin node: its best chain, the transactions in it from the height `low` up, and their proofs."""

    def __init__(self, rpc, low=0, kept=8):
        self.rpc, self.low, self.kept = rpc, low, kept
        self.height = rpc.call("getblockcount")

    def hash(self, height):
        return bytes.fromhex(self.rpc.call("getblockhash", height))[::-1]

    def newest(self):
        """The header of its newest block, as Core shows it."""
        return self.rpc.call("getblockheader", self.hash(self.height)[::-1].hex())

    def find(self, txids, spends=None):
        """The one of these transactions that the chain holds, by its txid, the height of its block, the transaction,
        and the block's coinbase without its witness, or None. `spends` is the output that each of them spends."""
        found = find(self.rpc, txids, self.low, self.height, spends)
        if found is None:
            return None
        txid, height = found
        # Since the node named the height, another branch can have taken the place of the block.
        block = Chain.from_rpc(self.rpc, height, height)
        transactions = block.block(height).transactions
        return txid, height, transactions[block.locate(txid)[1]], transactions[0].stripped

    def unspent(self, txid, vout):
        """Whether nothing has spent an output, in the chain or in the mempool."""
        return bool(self.rpc.call("gettxout", txid[::-1].hex(), vout, True))

    def waiting(self, txid):
        """A transaction that the mempool holds, or None."""
        try:
            self.rpc.call("getmempoolentry", txid[::-1].hex())
            return parse_transaction(bytes.fromhex(self.rpc.call("getrawtransaction", txid[::-1].hex(), 0)))[0]
        except RPCError as error:
            if error.code != -5:
                raise
        return None

    def prove(self, txid, height, root, witness, apart=False):
        """The evidence for a transaction in the block at `height`, as the contract takes it while the client's root is
        at `root`."""
        return prove(self.rpc, txid, root, self.kept, witness, apart, height)[1]


def agreed(named, csv_delay):
    """The terms of a deposit from a program's JSON."""
    terms = LightTerms(
        *(hash_of(named[key]) for key in ("chain", "contract")), bytes.fromhex(named["owner"]), hash_of(named["asset"]),
        named["amount"], *(hash_of(named[key]) for key in ("recipient", "refundKey", "cooperativeKey")), csv_delay,
        named["sats"])
    require(len(terms.owner) == 20 and any(terms.recipient) and 0 < terms.amount < 1 << 64 and
            DUST <= terms.sats <= ALL, "The vault takes no deposit with these terms")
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
    # Those of the vault's module, as light-rules.ts reads them.
    rules = asked["rules"]
    settled = Settled(**rules["settled"])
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
        node = Node(BitcoinRPC(args.rpc_port, args.cookie), asked.get("from", 0), rules["kept"])
        momentum = asked["momentum"]
        if args.way == "deposit":
            terms = agreed(asked["terms"], rules["csvDelay"])
            step = deposit(client, record, node, terms, txid, momentum, asked.get("quiet", QUIET), settled,
                           held.get("authorize", False), rules["room"], asked.get("spare"))
            answer = {**step.to_json(), "outputKey": terms.output_key.hex(),
                      "payment": payment(node.rpc, terms) if step.step == "pay" else None}
        else:
            refunds = [hash_of(shown)[::-1] for shown in held["refunds"]]
            owner = bytes.fromhex(asked["owner"])
            answer = refund(client, record, node, owner, txid, refunds, momentum, asked.get("quiet", QUIET),
                            settled).to_json()
    except Missing as missing:
        print(json.dumps({"missing": missing.key.hex()}))
        return
    except OSError as error:
        raise RegtestError(unanswered(error)) from error
    print(json.dumps(answer))


if __name__ == "__main__":
    main()
