"""Checks the node of headers alone against the first blocks of mainnet and headers made up here."""

from pathlib import Path
from tempfile import TemporaryDirectory
import threading
from types import SimpleNamespace
import unittest
from unittest import mock

from regtest import BitcoinRPC, RegtestError
from tests import header_node
from tests.header_node import ABOVE_FIRST, DEEP, Headers, pick, root_below, server
from tests.test_mainnet_headers import FIRST
from vault_evidence.light_relayer import Node, look
from vault_evidence.spv_evidence import hash256

GENESIS = hash256(FIRST[0])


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
                 "getblockheader": lambda block, _: f"{int(block, 16):0160x}"}
        with TemporaryDirectory() as directory:
            file = Path(directory, "headers.bin")
            found = pick(SimpleNamespace(call=lambda method, *params: calls[method](*params)), file)
            self.assertEqual((found["root"], found["first"]), (tip - DEEP, tip - DEEP - ABOVE_FIRST))
            self.assertEqual(len(file.read_bytes()), 80 * (DEEP + ABOVE_FIRST + 1))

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


if __name__ == "__main__":
    unittest.main()
