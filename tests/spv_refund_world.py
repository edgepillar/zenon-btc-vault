"""Random worlds for a depositor's refund: the owner's program against the contract, beside the standing relayer.

They are the worlds of `spv_vault_world.py` with an honest owner. The public chain comes to hold the refund of its
deposit. `vault_evidence.spv_refund` then decides each of the owner's steps from a node of its own, which lags or fails
now and then. The miner's branch may hold the refund in another block, or another refund of the deposit, and strangers
take every step with it that is open to anyone. The deposit goes out only for the block that the public chain holds, no
call of the owner fails unless something changed before it landed, and soon after the others stop the owner is paid.

    python3 -B -m tests.spv_refund_world <work>/zeno-exec <work>/sdk/examples/multi_asset_vault_spv
"""

import argparse
from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import sys
from unittest.mock import patch

from regtest import RegtestError
from tests.spv_vault_world import CLAIM_LIFE, GENESIS, MOMENTUM, OWNER, RELAYER, STRANGER, Node, World
from vault_evidence import spv_refund
from vault_evidence.spv_evidence import (
    WITNESS_COMMITMENT, Block, Chain, _merkle_root, evidence, hash256, parse_transaction, tx_proof, witness_proof)

SPV = Path(__file__).parents[1] / "research/zeno-multi-asset-vault"
# The deposit's output is in block 102 and can be refunded from block 108 on.
FUNDED, MATURE = 102, 108
CLAIM_EXPIRED = 35


def lines(path):
    return [line.split(" ", 1) for line in path.read_text(encoding="ascii").splitlines() if not line.startswith("#")]


class CoreFixture(dict):
    """The deposit that Bitcoin Core mined for the vault's tests, with the blocks below its refund, and two refunds of
    it. Core confirmed the first. The second pays a higher fee and carries the first one's signature, which the vault
    leaves to Bitcoin to check."""

    def __init__(self):
        super().__init__(lines(SPV / "contract-spv/core-fixture.txt"))
        chain = lines(SPV / "vault-spv/tests/core-regtest.txt")
        mined = [Block(bytes.fromhex(raw)) for kind, raw in chain if kind == "main"]
        self.blocks = [GENESIS, *mined[:MATURE - 1]]
        headers = b"".join(block.header for block in mined[:FUNDED + 1])
        self["admit"] = evidence(headers, self.raw("funding_proof")).hex()
        coinbase, refund = mined[MATURE - 1].transactions
        self.transactions = [[coinbase, refund], self.dearer(coinbase, refund)]
        self["replacement_txid"] = self.transactions[1][1].txid.hex()
        self.refunds = [self.proofs(*pair) for pair in self.transactions]

    def raw(self, name):
        return bytes.fromhex(self[name])

    @staticmethod
    def dearer(coinbase, refund):
        """The refund with 1,000 satoshis less for its owner, and the coinbase that commits to it."""
        (value, script), = refund.outputs
        output = lambda amount: amount.to_bytes(8, "little") + bytes([len(script)]) + script
        assert refund.raw.count(output(value)) == 1
        other, _ = parse_transaction(refund.raw.replace(output(value), output(value - 1_000)))
        commitment = lambda transaction: WITNESS_COMMITMENT + hash256(
            _merkle_root([bytes(32), transaction.wtxid]) + coinbase.witnesses[0][0])
        assert coinbase.raw.count(commitment(refund)) == 1
        return [parse_transaction(coinbase.raw.replace(commitment(refund), commitment(other)))[0], other]

    @staticmethod
    def proofs(coinbase, refund):
        """The Merkle root of the refund's block, and its two proofs without the height that they start with."""
        root = _merkle_root([coinbase.txid, refund.txid])
        chain = Chain(0, [Block(bytes(36) + root + bytes(12) + b"\x02" + coinbase.raw + refund.raw)])
        return root, witness_proof(chain, refund.txid)[4:], tx_proof(chain, refund.txid)[4:]


class OwnerNode(Node):
    """The owner's node, which also knows the transactions of the refund's block. It finds them by an index, by the
    refund's output while that is unspent, or by reading block after block."""

    def __init__(self, world, finds):
        super().__init__(world)
        self.finds, self.heights = finds, {}

    def call(self, method, *params, limit=None):
        chain = self.world.public
        if not self.up:
            raise RegtestError("The node is down")
        while len(self.heights) <= chain.tip:
            self.heights[chain.block(len(self.heights)).hash[::-1].hex()] = len(self.heights)
        if method in ("getrawtransaction", "gettxout"):
            height, number = chain.refund or (None, 0)
            known = self.world.fixture.transactions[number][1].txid[::-1].hex()
            there = method == self.finds and height is not None and height <= self.tip and params[0] == known
            if method == "gettxout":
                best = chain.block(self.tip).hash[::-1].hex()
                return {"bestblock": best, "confirmations": self.tip - height + 1} if there else None
            if not there:
                raise RegtestError("No such transaction")
            return {"blockhash": chain.block(height).hash[::-1].hex()}
        if method in ("getblockcount", "getblockhash"):
            return super().call(method, *params)
        height = self.heights[params[0]]
        if method == "getblockheader":
            if params[1:] == (False,):
                return chain.block(height).header.hex()
            return {"height": height, "confirmations": self.tip - height + 1, "chainwork": f"{chain.work(height):064x}"}
        assert method == "getblock", method
        holds = chain.refund is not None and chain.refund[0] == height
        inside = self.world.fixture.transactions[chain.refund[1]] if holds else []
        if params[1] == 1:
            return {"tx": [transaction.txid[::-1].hex() for transaction in inside]}
        return (chain.block(height).header + bytes([len(inside)]) + b"".join(each.raw for each in inside)).hex()


class RefundWorld(World):
    forging = STRANGER

    def __init__(self, seed, program, directory):
        super().__init__(seed, program, directory, CoreFixture())
        self.names[OWNER] = "owner"
        self.node = OwnerNode(self, self.random.choice(["gettxout", "getrawtransaction", None]))
        self.pause_between, self.delivered, self.steps = self.random.choice([30, 60, 300]), None, []
        self.at(self.random.uniform(0, 3_600), self.confirm)
        self.at(self.random.uniform(0, 600), self.look)
        self.often(self.owner_trouble, 1_200)

    def confirm(self):
        """The public chain confirms one of the refunds."""
        self.mine(self.public, self.random.randrange(2))
        self.note("the public chain holds the refund at", self.public.tip)

    def owner_trouble(self):
        self.node.up, self.node.lag = self.random.random() < 0.7, self.random.randrange(0, 4)

        def end():
            self.node.up, self.node.lag = True, 0
        self.at(self.random.expovariate(1 / 600), end)

    def check(self):
        self.check_checkpoint()
        if self.delivered is None and self.vault.refund_leaf(0x0c) is not None:
            height, _ = self.public.refund or (0, None)
            assert height and self.vault.refund_leaf(0x0d) == self.public.block(height).hash, \
                "a deposit went out for a block that the public chain does not hold"
            self.delivered = self.now
            self.note("the deposit goes out")

    def state(self):
        """What the owner's program reads from the vault."""
        leaf, vault = self.vault.refund_leaf, self.vault
        text = lambda value: None if value is None else value.hex()
        number = lambda value: None if value is None else str(int.from_bytes(value, "big"))
        fields, height = vault.leaf(0x12), leaf(0x18)
        return {
            "vault": {
                **{key: self.read[key] for key in ("checkpoint", "checkpointHash", "bestHash", "bestWork")},
                "momentum": str(vault.momentum), "moved": None if fields is None else number(fields[20:24]),
                "reorganized": number(vault.leaf(0x20))},
            "deposit": {
                "registered": leaf(0x06) is not None, "funded": int.from_bytes(leaf(0x16), "big"),
                "recorded": text(leaf(0x08)), "anchor": text(leaf(0x0a)),
                "anchorHeight": None if height is None else int.from_bytes(height, "big"),
                "anchorWork": text(leaf(0x19)), "revision": number(leaf(0x0b)), "claim": number(leaf(0x09)),
                "claimed": number(leaf(0x1b)), "delivered": leaf(0x0c) is not None},
            "refunds": [refund.txid[::-1].hex() for _, refund in self.fixture.transactions],
        }

    def look(self):
        """A round of the owner's program, which reads, decides and calls, or waits."""
        if self.delivered is not None:
            return
        argv = ["spv_refund", "--rpc-port", "0", "--cookie", "-", json.dumps(self.state())]
        wait = self.pause_between
        try:
            with patch.object(sys, "argv", argv), redirect_stdout(StringIO()) as output, \
                    patch.object(spv_refund, "BitcoinRPC", lambda port, cookie: self.node):
                spv_refund.main()
            step = json.loads(output.getvalue())
        except RegtestError:
            self.at(wait, self.look)
            return
        if step["method"] is None:
            if step["wakeAt"] is not None:
                wait = min(wait, max(0, int(step["wakeAt"]) * MOMENTUM - self.now))
            self.at(wait + 1, self.look)
            return
        seen = self.read
        self.at(self.random.uniform(5, 40), lambda: self.take(step, seen))

    def take(self, step, seen):
        arguments = self.vault.txid + bytes(4) + bytes.fromhex(step["block"] or "")
        if step["number"] is not None:
            arguments += int(step["number"]).to_bytes(8, "big")
        proof = None if step["evidence"] is None else bytes.fromhex(step["evidence"])
        receipt = self.call(OWNER, step["method"], arguments, proof)
        if receipt is not None:
            done = receipt["status"] == "SUCCESS"
            changed = self.read is not seen or receipt["abortCode"] == CLAIM_EXPIRED
            assert done or changed or receipt["status"] == "STORAGE_QUOTA_EXCEEDED", \
                f"the vault refused {step['step']}: {receipt['abortCode']}, {receipt['returnData']}: {step['reason']}"
            self.steps += [step["step"]] if done else []
        self.at(self.random.uniform(5, 40), self.look)

    def catch_up(self):
        super().catch_up()
        # The last claim may have run out just now.
        end = self.now + CLAIM_LIFE * MOMENTUM + 1_200
        while self.delivered is None and self.now < end:
            self.step()
        assert self.delivered is not None, f"nobody disturbs, and the owner is not paid after {self.steps}"


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("program", type=Path, help="the zeno-exec that check.sh builds")
    parser.add_argument("contract", type=Path, help="the directory with the contract's artifacts")
    parser.add_argument("--worlds", type=int, default=6)
    parser.add_argument("--first", type=int, default=1, help="the number of the first world")
    args = parser.parse_args()
    for seed in range(args.first, args.first + args.worlds):
        world = RefundWorld(seed, args.program, args.contract)
        try:
            world.play(hours=2)
        except AssertionError as error:
            print("\n".join(world.story[-60:]))
            raise SystemExit(f"refund world {seed}: {error}")
        print(f"REFUND world {seed}: paid after {world.delivered:.0f} s and {' '.join(world.steps)}, "
              f"{world.pauses} pauses, shortage of {world.shortage}, checkpoint {world.read['checkpoint']} of "
              f"{world.public.tip}, {len(world.calls[RELAYER])} calls by the relayer, {len(world.calls[STRANGER])} by "
              f"strangers and {len(world.calls[OWNER])} by the owner", flush=True)


if __name__ == "__main__":
    main()
