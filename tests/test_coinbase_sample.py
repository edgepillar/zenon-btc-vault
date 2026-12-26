"""Checks the coinbase sample's arithmetic against the Core chain and the
figures that `registrar-spv.md` quotes from the committed sample."""

import importlib.util
import json
from pathlib import Path
import unittest
from unittest import mock

from vault_evidence.light_owner import LONGEST_FUNDING
from vault_evidence.spv_evidence import Block

ROOT = Path(__file__).resolve().parent.parent
SPV = ROOT / "research" / "zeno-multi-asset-vault"
SPEC = importlib.util.spec_from_file_location("coinbase_sample", SPV / "coinbase-sample" / "sample.py")
sample = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(sample)


class CoinbaseSampleTests(unittest.TestCase):
    def test_the_proof_size_matches_the_core_refund(self):
        lines = (SPV / "vault-spv" / "tests" / "core-regtest.txt").read_text(encoding="ascii").splitlines()
        block = Block(bytes.fromhex([line for line in lines if line.startswith("main ")][107].split(" ", 1)[1]))
        coinbase, refund = block.transactions
        self.assertEqual(len(refund.raw), sample.REFUND_BYTES)
        # The 485-byte witness proof that the contract tests pass to the vault.
        self.assertEqual(sample.witness_proof_bytes(len(block.transactions), len(coinbase.stripped)), 485)

    def test_depth_and_room(self):
        self.assertEqual([sample.depth(n) for n in (1, 2, 3, 4, 5, 4096, 4097, 5742)], [0, 1, 2, 2, 3, 12, 13, 13])
        # The largest coinbase that fits next to a 48-header final link in a
        # 13-level block, which the open item quotes as about 3.2 KB.
        largest = max(size for size in range(4000) if sample.header_room(5742, size, True) >= sample.FINAL_LINK)
        self.assertEqual(largest, 3192)

    def test_the_committed_sample_gives_the_documented_figures(self):
        data = json.loads((SPV / "coinbase-sample" / "sample.json").read_text(encoding="ascii"))
        heights = [record[0] for record in data["records"]]
        self.assertEqual(heights, list(range(979560 - 2012, 979561, 4)))
        self.assertTrue(all(len(record[1]) == 64 and record[3] < record[4] for record in data["records"]))
        self.assertEqual(sample.summarize(data), {
            "blocks": 504, "heights": [977548, 979560],
            "coinbase_median": 401, "coinbase_p90": 472, "coinbase_p99": 1013, "coinbase_max": 1878,
            "depth_max": 14, "final_room_min": 64, "below_final_link": 0, "below_recent_link": 0,
            "below_final_link_pools": [], "large_coinbases": 6, "large_coinbase_pools": ["OCEAN"],
            "deepest_blocks": 11,
        })
        # At 14 levels a 48-header link leaves room for 3,128 bytes of coinbase.
        largest = max(size for size in range(4000) if sample.header_room(8193, size, True) >= sample.FINAL_LINK)
        self.assertEqual(largest, 3128)

    def test_the_pool_with_the_longest_coinbases_gives_the_documented_figures(self):
        data = json.loads((SPV / "coinbase-sample" / "ocean-sample.json").read_text(encoding="ascii"))
        found = sample.summarize(data)
        self.assertEqual((data["pool"], data["tip"], found["blocks"]), ("ocean", 981463, 200))
        self.assertEqual(found["heights"], [975230, 981463])
        self.assertEqual([found[f"coinbase_{each}"] for each in ("median", "p99", "max")], [750, 2223, 2379])
        self.assertEqual((found["below_final_link"], found["large_coinbase_pools"]), (0, ["OCEAN"]))
        self.assertLess(found["coinbase_max"], LONGEST_FUNDING)
        self.assertEqual(sorted(record[0] for record in data["records"]), [record[0] for record in data["records"]])

    def test_a_pools_blocks_come_from_the_newest_down(self):
        blocks = {height: {"height": height, "extras": {"pool": {"name": "A pool"}}} for height in (3, 5, 8, 9, 12)}

        def fetch(path):
            below = int(path.removeprefix("/v1/mining/pool/a/blocks/"))
            return [blocks[height] for height in sorted(blocks, reverse=True) if height < below][:2]

        def measured(block, pace):
            return [block["height"], "", 1, 1001 if block["height"] == 8 else 1000, 1]

        with mock.patch.multiple(sample, fetch=fetch, measured=measured):
            found = sample.pool_sample("a", 9, 3, 0)
            self.assertEqual([record[0] for record in found["records"]], [5, 8, 9])
            self.assertEqual(found["large_coinbase_pools"], {"8": "A pool"})
            with self.assertRaisesRegex(ValueError, "Expected 5 blocks, found 4"):
                sample.pool_sample("a", 9, 5, 0)
