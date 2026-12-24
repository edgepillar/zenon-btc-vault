"""Replays the committed Bitcoin Core chain through the generator's mining
calls, so the `main` and `fork` stages that the devnet run uses are checked
against the blocks that the Rust tests read."""

from contextlib import redirect_stdout
import hashlib
import io
from pathlib import Path
import unittest

from regtest import RegtestError
from vault_evidence.spv_evidence import Block, parse_transaction
from withdrawal_authorization import REGTEST_GENESIS

from tests import regtest_vault_spv_core as generator

ROOT = Path(__file__).resolve().parent.parent
SPV = ROOT / "research" / "zeno-multi-asset-vault"
CORE_CHAIN = SPV / "vault-spv" / "tests" / "core-regtest.txt"
CORE_ARGUMENTS = SPV / "contract-spv" / "core-fixture.txt"


def lines(kind):
    return [line.split(" ", 1)[1] for line in CORE_CHAIN.read_text(encoding="ascii").splitlines()
            if line.startswith(kind + " ")]


MAIN = [Block(bytes.fromhex(raw)) for raw in lines("main")]
FORK = MAIN[:generator.REFUND_HEIGHT - 1] + [Block(bytes.fromhex(raw)) for raw in lines("fork")]
ARGUMENTS = dict(line.split(" ", 1) for line in CORE_ARGUMENTS.read_text(encoding="ascii").splitlines()
                 if line and not line.startswith("#"))


def display(block):
    return block.hash[::-1].hex()


class ReplayRPC:
    """Answers the generator's RPC calls from the committed blocks, as
    Bitcoin Core did when it mined them. Each generated block must carry the
    committed block's time and transactions."""

    def __init__(self):
        self.branch = MAIN
        self.active = []
        self.heights = {}
        self.mocktime = None

    def call(self, method, *params):
        if method == "getblockhash":
            return REGTEST_GENESIS if params[0] == 0 else display(self.active[params[0] - 1])
        if method == "getblockcount":
            return len(self.active)
        if method == "getbestblockhash":
            return display(self.active[-1])
        if method == "decodescript":
            assert params == (generator.MINER_SCRIPT.hex(),)
            return {"address": "miner"}
        if method == "setmocktime":
            self.mocktime = params[0]
            return None
        if method == "generateblock":
            assert params[0] == "miner"
            block = self.branch[len(self.active)]
            if int.from_bytes(block.header[68:72], "little") != self.mocktime:
                raise RegtestError("The block time differs from the committed block")
            if params[1] != [tx.raw.hex() for tx in block.transactions[1:]]:
                raise RegtestError("The transactions differ from the committed block")
            self.active.append(block)
            self.heights[display(block)] = len(self.active)
            return {"hash": display(block)}
        if method == "getblockheader":
            return {"height": self.heights[params[0]]}
        if method == "getblock":
            block = self.active[self.heights[params[0]] - 1]
            txids = [tx.txid[::-1].hex() for tx in block.transactions]
            if params[1] == 0:
                return block.raw.hex()
            if params[1] == 1:
                return {"tx": txids}
            script = block.transactions[0].outputs[0][1]
            return {"tx": [{"txid": txids[0], "vout": [{"scriptPubKey": {"hex": script.hex()}}]}]}
        if method == "invalidateblock":
            height = self.heights[params[0]]
            assert self.branch is MAIN and height == generator.REFUND_HEIGHT
            self.branch = FORK
            self.active = self.active[:height - 1]
            return None
        if method == "getnetworkinfo":
            return {"subversion": CORE_CHAIN.read_text(encoding="ascii").split("\ncore ", 1)[1].split("\n", 1)[0]}
        raise AssertionError(method)


def quietly(function, *args):
    with redirect_stdout(io.StringIO()):
        return function(*args)


class GeneratorTests(unittest.TestCase):
    def test_mines_the_committed_chain(self):
        self.assertEqual(quietly(generator.build, ReplayRPC()), CORE_CHAIN.read_text(encoding="ascii"))

    def test_live_stages_report_the_contract_arguments(self):
        rpc = ReplayRPC()
        main = quietly(generator.mine_live, rpc, generator.Vault(), "main")
        for name, field in [("fundingTxid", "funding_txid"), ("recipient", "recipient"),
                            ("outputKey", "output_key"), ("refundKey", "refund_key"),
                            ("refundBlock", "refund_block")]:
            self.assertEqual(main[name], ARGUMENTS[field], name)
        self.assertEqual(main["payoutSats"], int(ARGUMENTS["payout_sats"]))
        self.assertEqual(bytes.fromhex(main["fundingTxidRpc"])[::-1].hex(), main["fundingTxid"])
        refund = MAIN[generator.REFUND_HEIGHT - 1].transactions[1]
        self.assertEqual(main["refundTxidRpc"], refund.txid[::-1].hex())
        self.assertEqual(main["commitment"], MAIN[generator.FUNDING_HEIGHT - 1].transactions[1].outputs[1][1][2:].hex())
        self.assertEqual(main["tip"], generator.MAIN_TIP)

        fork = quietly(generator.mine_live, rpc, generator.Vault(), "fork")
        self.assertEqual(fork, {"reanchorHeight": generator.REFUND_HEIGHT + 1,
                                "reanchorBlock": ARGUMENTS["reanchor_block"], "tip": generator.FORK_TIP})

    def test_mines_another_depositors_output_and_its_refund(self):
        class RecordingRPC(ReplayRPC):
            """Takes any block and keeps its transactions."""

            def __init__(self):
                super().__init__()
                self.mined = []

            def call(self, method, *params):
                if method == "generateblock":
                    self.mined.append(params[1])
                    return {"hash": f"{len(self.mined):064x}"}
                height = int(params[0], 16) if params and isinstance(params[0], str) and len(params[0]) == 64 else None
                if method == "getblockcount":
                    return len(self.mined)
                if method in ("getblockhash", "getbestblockhash"):
                    height = len(self.mined) if method == "getbestblockhash" else params[0]
                    return f"{height:064x}" if height else REGTEST_GENESIS
                if method == "getblockheader":
                    return {"height": height}
                if method == "invalidateblock":
                    del self.mined[height - 1:]
                    return None
                if method == "getblock" and params[1] == 1:
                    raws = [bytes.fromhex(raw) for raw in self.mined[height - 1]]
                    return {"tx": [parse_transaction(raw)[0].txid[::-1].hex() for raw in raws]}
                if method == "getblock":
                    output = {"scriptPubKey": {"hex": generator.MINER_SCRIPT.hex()}}
                    return {"tx": [{"txid": f"{height:064x}", "vout": [output]}]}
                return super().call(method, *params)

        rpc, other = RecordingRPC(), generator.Vault(depositor=bytes(20))
        txids = lambda height: rpc.call("getblock", f"{height:064x}", 1)["tx"]
        main = quietly(generator.mine_live, rpc, generator.Vault(), "main", other)
        self.assertEqual(txids(generator.FUNDING_HEIGHT), [main["fundingTxidRpc"]])
        self.assertEqual(txids(generator.FUNDING_HEIGHT + 1), [main["other"]["fundingTxidRpc"]])
        self.assertNotEqual(main["other"]["fundingTxidRpc"], main["fundingTxidRpc"])
        # Only the fork confirms its refund.
        self.assertEqual(sum(len(block) for block in rpc.mined), 3)
        fork = quietly(generator.mine_live, rpc, generator.Vault(), "fork", other)
        self.assertEqual(txids(generator.REFUND_HEIGHT + 1), [main["refundTxidRpc"]])
        self.assertEqual(fork["other"]["refundHeight"], generator.REFUND_HEIGHT + 2)
        self.assertEqual(txids(fork["other"]["refundHeight"]), [main["other"]["refundTxidRpc"]])

    def test_the_commitment_binds_the_chain_contract_and_depositor(self):
        chain_id, depositor = bytes(range(32)), b"\x00" + bytes(range(1, 20))
        contract_id = bytes(range(32, 64))
        vault = generator.Vault(chain_id, depositor, contract_id)
        expected = hashlib.sha3_256(
            b"zenon-btc-vault/spv-admission/v2\0" + chain_id + contract_id + bytes(4) + depositor + generator.ZNN
            + generator.VAULT_SATS.to_bytes(8, "big") + generator.RECIPIENT + vault.refund_key
            + generator.CSV_DELAY.to_bytes(2, "big")
        ).digest()
        self.assertEqual(vault.commitment(), expected)
        self.assertNotEqual(vault.commitment(), generator.Vault().commitment())
        # Another contract alone changes the commitment.
        self.assertNotEqual(generator.Vault(contract_id=contract_id).commitment(), generator.Vault().commitment())
        # The contract tests' ID: account 0xA1 deploys at input 20.
        self.assertEqual(generator.CONTRACT_ID.hex(), ARGUMENTS["contract_id"])
        # Another chain ID changes the funding, so the committed blocks no
        # longer match from the funding block on.
        rpc = ReplayRPC()
        with self.assertRaisesRegex(RegtestError, "transactions differ"):
            quietly(generator.mine_live, rpc, vault, "main")
        self.assertEqual(rpc.call("getblockcount"), generator.FUNDING_HEIGHT - 1)
        with self.assertRaisesRegex(RegtestError, "32-byte chain ID and contract ID"):
            generator.Vault(chain_id[:20], depositor)
        with self.assertRaisesRegex(RegtestError, "32-byte chain ID and contract ID"):
            generator.Vault(chain_id, depositor, contract_id[:20])

    def test_stages_refuse_a_node_at_another_height(self):
        rpc = ReplayRPC()
        with self.assertRaisesRegex(RegtestError, "main branch's tip"):
            quietly(generator.mine_live, rpc, generator.Vault(), "fork")
        quietly(generator.mine_live, rpc, generator.Vault(), "main")
        with self.assertRaisesRegex(RegtestError, "without blocks above genesis"):
            quietly(generator.mine_live, rpc, generator.Vault(), "main")

    def test_extends_the_fork_past_the_committed_blocks(self):
        class ExtendingRPC(ReplayRPC):
            def call(self, method, *params):
                # Past the committed tip, record the block instead of replaying it.
                if method == "generateblock" and len(self.active) >= len(self.branch):
                    self.extra.append((self.mocktime, params))
                    self.active.append(self.active[-1])
                    return {"hash": f"{len(self.active):064x}"}
                if method == "getblockheader" and params[0] == f"{len(self.active):064x}":
                    return {"height": len(self.active)}
                return super().call(method, *params)

        rpc = ExtendingRPC()
        rpc.extra = []
        with self.assertRaisesRegex(RegtestError, "fork's tip"):
            generator.extend(rpc, 1)
        quietly(generator.mine_live, rpc, generator.Vault(), "main")
        quietly(generator.mine_live, rpc, generator.Vault(), "fork")
        tip = generator.FORK_TIP + 2
        self.assertEqual(generator.extend(rpc, 2), {"tip": tip, "block": generator.contract_hash(f"{tip:064x}")})
        # Fork blocks are one second later than main-chain times at their heights.
        self.assertEqual(rpc.extra, [(generator.GENESIS_TIME + 600 * height + 1, ("miner", []))
                                     for height in (generator.FORK_TIP + 1, generator.FORK_TIP + 2)])
        with self.assertRaisesRegex(RegtestError, "at least one block"):
            generator.extend(rpc, 0)

    def test_mines_a_private_branch_and_restores_the_public_one(self):
        class Node:
            """One active chain of named blocks. An invalidated block takes its
            descendants with it; once reconsidered, they return when the
            active chain ends at their parent again, as Core picks them."""

            def __init__(self, tip):
                self.active = [f"public-{height}" for height in range(1, tip + 1)]
                self.removed = {}
                self.valid_again = []
                self.mocktime = None

            def call(self, method, *params):
                if method == "getblockcount":
                    return len(self.active)
                if method == "getblockhash":
                    return self.active[params[0] - 1]
                if method == "getbestblockhash":
                    return self.active[-1]
                if method == "decodescript":
                    return {"address": "miner"}
                if method == "setmocktime":
                    self.mocktime = params[0]
                    return None
                if method == "generateblock":
                    height = len(self.active) + 1
                    branch = ("main", "public", "private")[self.mocktime - generator.GENESIS_TIME - 600 * height]
                    self.active.append(f"{branch}-{height}")
                    return {"hash": self.active[-1]}
                if method == "getblockheader":
                    return {"height": int(params[0].split("-")[1])}
                if method == "invalidateblock":
                    index = self.active.index(params[0])
                    self.removed[params[0]] = self.active[index:]
                    self.active = self.active[:index]
                    for segment in self.valid_again:
                        if int(segment[0].split("-")[1]) == len(self.active) + 1:
                            self.active += segment
                    return None
                if method == "reconsiderblock":
                    self.valid_again.append(self.removed.pop(params[0]))
                    return None
                raise AssertionError(method)

        tip = generator.FORK_TIP + 1
        base = tip - 7
        node = Node(tip)
        with self.assertRaisesRegex(RegtestError, "outgrows the active chain"):
            generator.mine_private(node, base, 7)
        with self.assertRaisesRegex(RegtestError, "above the fork point"):
            generator.mine_private(node, generator.REFUND_HEIGHT, 20)
        result = generator.mine_private(node, base, 8)
        self.assertEqual(result, {"tip": tip + 1, "public": f"public-{base + 1}", "private": f"private-{base + 1}"})
        self.assertEqual(node.active[base:], [f"private-{height}" for height in range(base + 1, tip + 2)])
        self.assertEqual(generator.restore_public(node, result["public"], result["private"], 2), {"tip": tip + 2})
        self.assertEqual(node.active[base:], [f"public-{height}" for height in range(base + 1, tip + 3)])
        with self.assertRaisesRegex(RegtestError, "at least one block"):
            generator.restore_public(node, result["public"], result["private"], 0)


if __name__ == "__main__":
    unittest.main()
