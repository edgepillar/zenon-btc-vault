from pathlib import Path
import socket
from struct import pack
import threading
import unittest

from regtest import RegtestError
from vault_evidence.mainnet_headers import EASIEST, MAGIC, check, fetch, next_bits, target
from vault_evidence.spv_evidence import hash256

# Mainnet's genesis block and the two that follow it.
FIRST = [bytes.fromhex(header) for header in (
    "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3"
    "888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c",
    "010000006fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000982051fd1e4ba744bbbe680e1fee14677ba1a3c3"
    "540bf7b1cdb606e857233e0e61bc6649ffff001d01e36299",
    "010000004860eb18bf1b1620e37e9490fc8a427514416fd75159ab86688e9a8300000000d5fdcc541e25de1c7a5addedf24858b8bb665c9f"
    "36ef744ee42c316022c90f9bb0bc6649ffff001d08d2bd61")]
RETARGET = Path(__file__).parents[1] / "research/zeno-multi-asset-vault/vault-spv/tests/mainnet-retarget.txt"


class CheckTests(unittest.TestCase):
    def test_it_accepts_the_first_blocks_of_mainnet(self):
        self.assertEqual(check(b"".join(FIRST), 0, bytes(32)), {})
        self.assertEqual(check(b"".join(FIRST[1:]), 1, hash256(FIRST[0])), {})

    def test_the_difficulty_changes_as_it_did_in_july_2021(self):
        headers = {int(line.split()[0]): bytes.fromhex(line.split()[2])
                   for line in RETARGET.read_text(encoding="ascii").splitlines() if not line.startswith("#")}
        def field(height, at):
            return int.from_bytes(headers[height][at:at + 4], "little")
        seconds = field(689_471, 68) - field(687_456, 68)
        self.assertEqual(next_bits(field(689_471, 72), seconds), field(689_472, 72))
        self.assertAlmostEqual(target(field(689_471, 72)) / target(field(689_472, 72)) - 1, -0.279, 3)

    def test_the_difficulty_changes_at_most_fourfold_and_has_a_floor(self):
        for seconds, times in (1, 1 / 4), (14 * 86_400, 1), (10**8, 4):
            self.assertAlmostEqual(target(next_bits(0x17034219, seconds)) / target(0x17034219), times, 5)
        self.assertEqual(target(next_bits(0x1d00ffff, 10**8)), EASIEST)

    def test_it_refuses_what_mainnet_would_refuse(self):
        def changed(number, at, value):
            headers = [bytearray(header) for header in FIRST]
            headers[number][at:at + len(value)] = value
            return b"".join(headers)
        for headers, reason in (
                (changed(1, 76, bytes(4)), "Block 1 lacks its work"),
                (changed(0, 76, bytes(4)), "Block 0 lacks its work"),
                (changed(0, 72, pack("<I", 0x1d01ffff)), "Block 0 lacks its work"),
                (changed(1, 4, bytes(4)), "Block 1 does not follow the one before"),
                (changed(2, 72, pack("<I", 0x1d00fffe)), "Block 2 has another target"),
                (b"".join(FIRST)[:-1], "Expected whole headers"), (b"", "Expected whole headers")):
            with self.subTest(reason=reason), self.assertRaisesRegex(RegtestError, reason):
                check(headers, 0, bytes(32))


class FetchTests(unittest.TestCase):
    """A node that gives one header at a time."""

    def fetch(self, answers, number=2):
        headers, listener = bytearray(), socket.create_server(("127.0.0.1", 0))
        with listener:
            node = threading.Thread(target=self.serve, args=(listener, answers), daemon=True)
            node.start()
            try:
                fetch(listener.getsockname(), hash256(FIRST[0]), number, headers, seconds=5)
            finally:
                node.join(5)
        return bytes(headers)

    @staticmethod
    def serve(listener, answers):
        def message(command, payload=b"", magic=MAGIC):
            return magic + command.ljust(12, b"\0") + pack("<I", len(payload)) + bytes(4) + payload
        connection, _ = listener.accept()
        with connection, connection.makefile("rb") as asked:
            def question():
                head = asked.read(24)
                return head[4:16].rstrip(b"\0"), asked.read(int.from_bytes(head[16:20], "little"))
            assert question()[0] == b"version"
            connection.sendall(message(b"version", bytes(86)) + message(b"wtxidrelay") + message(b"verack"))
            assert question()[0] == b"verack"
            for answer in answers:
                command, payload = question()
                assert command == b"getheaders" and payload[4:5] == b"\1"
                after = next((n for n, header in enumerate(FIRST) if hash256(header) == payload[5:37]), None)
                if answer == "leave":
                    return
                connection.sendall(message(b"ping", b"12345678"))
                assert question() == (b"pong", b"12345678")
                block = FIRST[after + 1] if answer == "next" else FIRST[1]
                connection.sendall(message(b"headers", b"\1" + block + b"\0"))

    def test_it_asks_until_it_has_all(self):
        self.assertEqual(self.fetch(["next", "next"]), FIRST[1] + FIRST[2])
        self.assertEqual(self.fetch(["next"], number=1), FIRST[1])

    def test_it_gives_up_on_a_node_that_leaves_or_repeats_itself(self):
        for answers, reason in (["next", "leave"], "closed the connection"), (["next", "again"], "no headers after"):
            with self.subTest(answers=answers), self.assertRaisesRegex(OSError, reason):
                self.fetch(answers)


if __name__ == "__main__":
    unittest.main()
