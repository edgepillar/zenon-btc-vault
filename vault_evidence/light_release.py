"""Decide whether a payout from the vault on a light client may go out.

The bitcoin of a deposit lies in an output that the key of the cooperative release can spend at any time, and the
depositor's refund key once the CSV delay has passed. Whoever signs with the first key pays the agreed recipient, and
cannot take that back. So the payout may go out only for a deposit that the vault holds and whose depositor has
authorized it, in a batch that Settlement has finalized, and only while no refund can come before it.

`decide` takes the vault's record from such a batch, what the parties have agreed on, and the signer's own Bitcoin
node. The vault's client may follow another chain than that node, and then the node counts. It returns

- `release`: the payout may be signed and sent now. The caller learns the output, the recipient, and `before`, the
  height of the first block that can hold a refund instead;
- `wait`: with the reason. A node that has seen no block for hours may have lost its network and may count too many
  blocks left, so nothing goes out on its word;
- `refused`: the payment or the vault's record is not what the parties have agreed on;
- `late`: fewer than `blocks` blocks are left in which only the payout fits. The depositor takes the bitcoin back;
- `over`: something has spent the output, or is about to, or the vault has paid the deposit back.

Nothing here signs. An answer holds for the block that the node was at, so whoever waits before signing asks again.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import sys
import time

from regtest import BitcoinRPC, RegtestError, require, unanswered
from vault_evidence.light_owner import REFUNDED, REGISTERED, Node, Vault, agreed, missing_payment
from vault_evidence.spv_owner import Wait, hash_of, known


# For how many minutes a node may have seen no block. By chance three hours pass without one once in years.
AGE = 180
# For how many minutes a block may be ahead of the network's time. Nodes refuse one that is further ahead.
AHEAD = 120


@dataclass(frozen=True)
class Step:
    step: str
    reason: str
    # The height of the first block that can hold the depositor's refund.
    before: int | None = None


def silence(newest, age):
    """Why no payout may go out on the word of a node whose newest block has this header, as Core shows it, or None.
    The network may be further on, and then the payout has fewer blocks left than the node knows."""
    minutes = int(time.time() - newest["time"]) // 60
    if minutes < -AHEAD:
        return (f"The node's newest block is {-minutes} minutes ahead of this machine's clock, so that is late. It would "
                "hide that the node has lost its network")
    return None if minutes < age else (f"The node has seen no block for {minutes} minutes, so it may have lost its "
                                          "network. See whether it has peers, and whether this machine's clock is "
                                          "right")


def decide(record, node, terms, txid, depth, blocks, age=AGE):
    """Whether the payout may go out. `record` is the vault's record for the output, `txid` the payment's in the
    contract's byte order, and `depth` the depth that the module asks of the payment's block. `blocks` is how many of
    the coming blocks have to be left to the payout alone, and `age` for how many minutes the node may have seen no
    block."""
    if record is not None and record.state == REFUNDED:
        return Step("over", "The vault has paid the deposit back")
    try:
        found = node.find([txid])
        if found is None:
            raise Wait(missing_payment(node, txid))
        _, height, transaction, _ = found
        if not terms.paid_by(transaction):
            return Step("refused", "The payment does not pay the agreed output first and commit to the agreed terms")
        # The mempool counts: a transaction there may be in the next block.
        if not node.unspent(txid, 0):
            return Step("over", "Something has spent the output, or waits in the mempool to do so")
        before = height + terms.csv_delay
        # The next block is the first that can hold the payout.
        left = before - node.height - 1
        if left < blocks:
            return Step("late", f"The depositor can take the bitcoin back from block {before} on, so {max(left, 0)} "
                        f"blocks are left for the payout alone, and it needs {blocks}", before)
        deep = node.height - height + 1
        if deep < depth:
            raise Wait(f"The payment is {deep} of {depth} blocks deep")
        if record is None:
            raise Wait("The vault does not hold the deposit")
        if (record.depositor, record.asset, record.amount, record.sats, record.recipient, record.refund_key) != (
                terms.owner, terms.asset[-10:], terms.amount, terms.sats, terms.recipient, terms.refund_key):
            return Step("refused", "The vault's record differs from what the parties have agreed on")
        if record.state == REGISTERED:
            raise Wait("The depositor has not authorized the payout")
        newest = node.newest()
        silent = silence(newest, age)
        if silent is not None:
            raise Wait(silent)
        if newest["confirmations"] != 1:
            # Then fewer blocks may be left than the height says that the node gave first.
            raise Wait("The node's chain has changed in the middle of this look at it")
        return Step("release", f"The payout is authorized, and only it fits the next {left} blocks", before)
    except Wait as wait:
        return Step("wait", str(wait))


def payout(rpc, terms, txid, height):
    """The output that the payout spends, with the height of its block, and the recipient's script and address."""
    script = "5120" + terms.recipient.hex()
    return {"txid": txid[::-1].hex(), "vout": 0, "height": height, "sats": terms.sats, "script": script,
            "address": rpc.call("decodescript", script)["address"]}


def main():
    parser = argparse.ArgumentParser(description="Decide whether a payout may go out. Standard input holds the vault's "
                                     "record, in hex, and what the parties have agreed on.")
    parser.add_argument("--rpc-port", type=int, required=True)
    parser.add_argument("--cookie", type=Path, required=True)
    args = parser.parse_args()
    asked = json.load(sys.stdin)
    depth, csv_delay = (asked["rules"][name] for name in ("depth", "csvDelay"))
    terms, txid = agreed(asked["terms"], csv_delay), hash_of(asked["txid"])[::-1]
    blocks, age = asked["blocks"], asked.get("age", AGE)
    require(blocks > 0 and depth + blocks < terms.csv_delay, "The CSV delay leaves no time for such a payout")
    require(age > 0, "Expected for how many minutes the node may have seen no block")
    try:
        node = Node(BitcoinRPC(args.rpc_port, args.cookie), asked.get("from", 0))
        record = known(asked["record"], lambda value: Vault.read(bytes.fromhex(value)))
        step = decide(record, node, terms, txid, depth, blocks, age)
        found = None if step.step != "release" else payout(node.rpc, terms, txid, step.before - terms.csv_delay)
        answer = {"step": step.step, "reason": step.reason, "method": None, "evidence": None, "wakeAt": None,
                  "before": step.before, "payout": found}
    except OSError as error:
        raise RegtestError(unanswered(error)) from error
    print(json.dumps(answer))


if __name__ == "__main__":
    main()
