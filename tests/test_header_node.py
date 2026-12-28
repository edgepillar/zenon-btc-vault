"""Checks the node of headers alone against the first blocks of mainnet and headers made up here."""

from pathlib import Path
from tempfile import TemporaryDirectory
import threading
from types import SimpleNamespace
import unittest
from unittest import mock

from regtest import BitcoinRPC, RegtestError
from tests import header_node
from tests.header_node import ABOVE_FIRST, AGE_SECONDS, DEEP, Headers, pick, root_below, server
from tests.test_mainnet_headers import FIRST
from vault_evidence.light_relayer import Node, look
from vault_evidence.spv_evidence import hash256

GENESIS = hash256(FIRST[0])


def header(made, number=0):
    """A header that says when it was made and has a number, and nothing else."""
    return bytes(68) + made.to_bytes(4, "little") + bytes(4) + number.to_bytes(4, "little")


class HeaderTests(unittest.TestCase):
    def test_it_takes_a_chain_with_more_work_and_no_other(self):
        headers = Headers(0, bytes(32), b"".join(FIRST[:2]))
        asked = []

        def peer(answer):
            return SimpleNamespace(headers_after=lambda block: asked.append(block) or b"".join(answer))

        self.assertFalse(headers.look(peer(FIRST[1:2])))
        self.assertTrue(headers.look(peer(FIRST[1:])))
        self.assertEqual((headers.tip, asked), (2, [GENESIS, GENESIS]))
        for answer, reason in (((), "does not know"), (FIRST[2:], "does not know"),
                               ((FIRST[1], FIRST[2][:-1] + b"\0"), "lacks its work")):
            with self.assertRaisesRegex(RegtestError, reason):
                headers.look(peer(answer))
        self.assertEqual(headers.tip, 2)

    def test_a_relayer_reads_it_as_it_reads_bitcoin_core(self):
        headers = Headers(0, bytes(32), b"".join(FIRST))
        with TemporaryDirectory() as directory, server(headers, 0, "__cookie__:secret") as listener:
            threading.Thread(target=listener.serve_forever, daemon=True).start()
            cookie = Path(directory, ".cookie")
            cookie.write_text("__cookie__:secret")
            rpc = BitcoinRPC(listener.server_port, cookie)
            node = Node(rpc)
            self.assertEqual((node.height, node.hash(1), node.header(2)), (2, hash256(FIRST[1]), FIRST[2]))
            seen = look(rpc, SimpleNamespace(height=1, hash=hash256(FIRST[1])))
            # Three blocks at the least difficulty.
            self.assertEqual((seen.status, seen.work), ("connected", 3 * 0x100010001))
            self.assertEqual(look(rpc, SimpleNamespace(height=1, hash=GENESIS)).status, "disconnected")
            for question in (("getblockhash", 3), ("getblockheader", "00" * 32), ("getblock", "00" * 32)):
                with self.assertRaises(RegtestError):
                    rpc.call(*question)
            cookie.write_text("__cookie__:other")
            with self.assertRaisesRegex(RegtestError, "401"):
                rpc.call("getblockcount")
            listener.shutdown()

    def test_the_root_lies_deep_enough_and_after_its_periods_first_block(self):
        for tip in range(2_016 * 470, 2_016 * 471, 7):
            root = root_below(tip)
            self.assertLessEqual(DEEP, tip - root)
            self.assertLessEqual(tip - root, DEEP + 2_016 - ABOVE_FIRST)
            self.assertLessEqual(root - ABOVE_FIRST, root - root % 2_016)
        tip = 2_016 * 471 + 1_990
        calls = {"getblockcount": lambda: tip, "getblockhash": lambda height: f"{height:064x}",
                 "getblockheader": lambda block, _: header(1_800_000_000, int(block, 16)).hex()}
        rpc = SimpleNamespace(call=lambda method, *params: calls[method](*params))
        with TemporaryDirectory() as directory:
            file = Path(directory, "headers.bin")
            # A node that still catches up would give a root from long ago.
            with mock.patch("time.time", lambda: 1_800_000_000 + AGE_SECONDS), \
                    self.assertRaisesRegex(RegtestError, f"newest block, {tip}, is 3 hours old. Wait until the "):
                pick(rpc, file)
            self.assertFalse(file.exists())
            with mock.patch("time.time", lambda: 1_800_000_000 + AGE_SECONDS - 1):
                found = pick(rpc, file)
            self.assertEqual((found["root"], found["first"]), (tip - DEEP, tip - DEEP - ABOVE_FIRST))
            self.assertEqual(len(file.read_bytes()), 80 * (DEEP + ABOVE_FIRST + 1))
            # Somebody else gets the same headers for that root later, but not for one that no deployment would have.
            kept, tip = file.read_bytes(), tip + 5_000
            with mock.patch("time.time", lambda: 1_800_000_000):
                self.assertEqual(pick(rpc, file, found["root"]), {**found, "tip": tip})
                self.assertEqual(file.read_bytes(), kept)
                self.assertEqual(pick(rpc, file, tip - DEEP)["root"], tip - DEEP)
                for root, reason in ((tip - DEEP + 1, "lies 589 blocks below the node's tip, and a root at least 590"),
                                     (2_016 * 472 + ABOVE_FIRST + 1, "too late in its difficulty period")):
                    with self.assertRaisesRegex(RegtestError, f"Block {root} .*{reason}"):
                        pick(rpc, file, root)

    def test_it_asks_one_node_after_another(self):
        waits, dialed = [], []

        class Enough(Exception):
            pass

        def wait(seconds):
            waits.append(seconds)
            if len(waits) == 3:
                raise Enough

        def dial(address, timeout):
            dialed.append(address)
            raise OSError("nobody there")

        with mock.patch.object(header_node.socket, "create_connection", dial), self.assertRaises(Enough):
            header_node.follow(None, lambda: [("a", 1), ("b", 1)], wait)
        self.assertEqual((dialed, waits), ([("a", 1), ("b", 1)], [3, 3, 30]))

    def test_it_catches_up_before_it_answers(self):
        now = 1_800_000_000
        chain = SimpleNamespace(tip=0, headers=[header(now - 10 * AGE_SECONDS)], hashes=[bytes(32)])
        waits = []

        def look(_):
            chain.tip += 1
            chain.headers.append(header(now - (4 - chain.tip) * AGE_SECONDS))
            return True

        chain.look = look
        with mock.patch.object(header_node.socket, "create_connection"), mock.patch.object(header_node, "Peer"), \
                mock.patch("time.time", lambda: now):
            header_node.follow(chain, lambda: [("a", 1), ("b", 1)], waits.append, level=True)
        # The fourth look brings a block of now, and nobody waits between two of them but after a round.
        self.assertEqual((chain.tip, waits), (4, [0, 0, 30, 0, 0, 30]))


if __name__ == "__main__":
    unittest.main()
