"""Checks how the programs of both vaults' owners find a transaction. They ask once a minute, for a week or more, so a
node without a transaction index must not have to read its blocks each time."""

import unittest

from regtest import RegtestError
from tests.test_spv_evidence import MAIN, FakeRPC, argument
from vault_evidence.spv_owner import find

FUNDING, REFUND = argument("funding_txid"), MAIN[107].transactions[1].txid
OTHER = b"\x07" * 32


class Node(FakeRPC):
    """A node without an index, whose chain has the funding in block 102 and its refund in block 108. `spent` are the
    outputs that something else has spent, and `waiting` are in the mempool."""

    def __init__(self, tip, spent=(), waiting=()):
        super().__init__(MAIN[:tip], index=False)
        self.spent, self.waiting = spent, waiting

    def call(self, method, *params, limit=None):
        if method == "gettxout":
            self.calls.append((method, *params))
            # An output that only the mempool holds has no block yet.
            assert params[1:] == (0, False), params
            txid = bytes.fromhex(params[0])[::-1]
            held = next((height for height, block in enumerate(self.hashes, 1) if params[0] in self.txids[block]), None)
            spent = self.spent if len(self.hashes) < 108 else (*self.spent, FUNDING)
            if held is None or txid in spent:
                return None
            return {"bestblock": self.hashes[-1], "confirmations": len(self.hashes) - held + 1}
        if method == "getrawtransaction" and bytes.fromhex(params[0])[::-1] in self.waiting:
            return {"txid": params[0]}
        return super().call(method, *params, limit=limit)


class FindTests(unittest.TestCase):
    def found(self, node, txids, blocks, **more):
        """What `find` returns after it has read so many blocks."""
        found = find(node, txids, 1, len(node.hashes), **more)
        self.assertEqual(len(node.read(1)), blocks)
        return found

    def test_an_unspent_output_tells_where_its_transaction_is(self):
        self.assertEqual(self.found(Node(106), [FUNDING], 0), (FUNDING, 102))
        self.assertEqual(self.found(Node(114), [OTHER, REFUND], 0, spends=(FUNDING, 0)), (REFUND, 108))
        self.assertEqual(find(Node(106), [FUNDING], 1, 102), (FUNDING, 102))
        # The block came after the tip was read.
        self.assertIsNone(find(Node(106), [FUNDING], 1, 101))

    def test_no_refund_is_in_a_block_while_the_deposits_output_is_unspent(self):
        self.assertIsNone(self.found(Node(107), [OTHER, REFUND], 0, spends=(FUNDING, 0)))
        # Without that every block is read.
        self.assertIsNone(self.found(Node(107), [OTHER, REFUND], 107))

    def test_a_waiting_transaction_is_in_no_block(self):
        self.assertIsNone(self.found(Node(101, waiting=[FUNDING]), [FUNDING], 0))
        self.assertIsNone(self.found(Node(101), [FUNDING], 101))

    def test_a_spent_refund_is_found_in_one_pass(self):
        node = Node(114, spent=[REFUND])
        self.assertEqual(self.found(node, [OTHER, REFUND], 7, spends=(FUNDING, 0)), (REFUND, 108))
        with self.assertRaises(RegtestError):
            node.call("getrawtransaction", REFUND[::-1].hex(), True)


if __name__ == "__main__":
    unittest.main()
