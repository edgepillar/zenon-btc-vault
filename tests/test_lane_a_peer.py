import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import unittest

from vault_evidence.lane_a_peer import MAX_LINE

ROOT = Path(__file__).resolve().parents[1]

# Answers each request with its operation, the line it read and how many lines it has read.
FAKE_SIGNER = """\
import json, sys
seen = 0
for line in sys.stdin:
    seen += 1
    request = json.loads(line)
    if request["op"] == "stop":
        sys.exit(3)
    shown = line.rstrip("\\n") if len(line) < 1_000 else len(line)
    print(json.dumps({"result": {"op": request["op"], "line": shown, "seen": seen}}), flush=True)
"""


class PartyTests(unittest.TestCase):
    def setUp(self):
        self.start()

    def start(self, *options):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        signer = Path(directory.name) / "signer"
        signer.write_text(f"#!{sys.executable}\n" + FAKE_SIGNER)
        signer.chmod(0o700)
        self.party = subprocess.Popen(
            [sys.executable, "-B", "-m", "vault_evidence.lane_a_peer", str(signer), "counterparty",
             directory.name, *options], cwd=ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        )
        self.addCleanup(self.stop, self.party)
        self.port = json.loads(self.party.stdout.readline())["port"]

    @staticmethod
    def stop(party):
        if party.poll() is None:
            party.kill()
        party.wait()
        party.stdin.close()
        party.stdout.close()

    def operator(self, request):
        self.party.stdin.write(json.dumps(request).encode() + b"\n")
        self.party.stdin.flush()
        return json.loads(self.party.stdout.readline())

    def connect(self):
        connection = socket.create_connection(("127.0.0.1", self.port), timeout=10)
        self.addCleanup(connection.close)
        reader, writer = connection.makefile("rb"), connection.makefile("wb")
        self.addCleanup(reader.close)
        self.addCleanup(writer.close)

        def send(line):
            try:
                writer.write(line)
                writer.flush()
                response = reader.readline()
            except (BrokenPipeError, ConnectionResetError):
                return None
            return json.loads(response) if response else None

        def close():
            reader.close()
            writer.close()
            connection.close()
        send.close = close
        return send

    def test_the_peer_reaches_only_the_signing_round(self):
        peer = self.connect()
        for op in ("public_key", "begin", "sign", "combine", "discard"):
            self.assertEqual(peer(json.dumps({"op": op}).encode() + b"\n")["result"]["op"], op)
        for op in ("new_secret", "adapt", "abort", "verify", "extract", "unknown"):
            self.assertEqual(peer(json.dumps({"op": op}).encode() + b"\n"), {"error": "not_offered_to_peer"})
        # The signer read only the five requests of the round; the operator reaches every request.
        self.assertEqual(self.operator({"op": "adapt", "pubnonce": "00"})["result"],
                         {"op": "adapt", "line": '{"op":"adapt","pubnonce":"00"}', "seen": 6})
        self.party.stdin.close()
        self.assertEqual(self.party.wait(timeout=10), 0)

    def test_the_signer_reads_the_request_that_was_checked(self):
        peer = self.connect()
        self.assertEqual(peer(b'{ "op" : "sign",  "pubnonce": "\\u0061b" }\n')["result"]["line"],
                         '{"op":"sign","pubnonce":"ab"}')
        for line in (b'{"op":"begin","op":"adapt"}\n', b'{"op":"adapt","op":"begin"}\n', b'["begin"]\n',
                     b'{"op":1}\n', b'{"pubnonce":"ab"}\n', b'{"op":"begin"\n', b'{"op":"\xff"}\n'):
            self.assertEqual(peer(line), {"error": "invalid_request"})
        self.assertEqual(self.operator({"op": "public_key"})["result"]["seen"], 2)

    def test_an_oversize_request_ends_the_connection(self):
        def line(spend):
            return json.dumps({"op": "begin", "spend": spend}, separators=(",", ":"), ensure_ascii=False).encode() + b"\n"
        peer = self.connect()
        field = "a" * (MAX_LINE - len(line("")))
        self.assertEqual(len(line(field)), MAX_LINE)
        self.assertEqual(peer(line(field))["result"], {"op": "begin", "line": MAX_LINE, "seen": 1})
        self.assertEqual(peer(line(field + "a")), {"error": "oversize_request"})
        self.assertIsNone(peer(b'{"op":"public_key"}\n'))
        # A line whose compact form would be too long for the signer is refused, and the connection goes on.
        peer = self.connect()
        self.assertEqual(peer(line("\u00e9" * 1_400)), {"error": "oversize_request"})
        self.assertEqual(peer(b'{"op":"public_key"}\n')["result"]["seen"], 2)
        peer.close()
        # The party then serves the next connection.
        self.assertEqual(self.connect()(b'{"op":"public_key"}\n')["result"]["seen"], 3)

    def test_a_silent_peer_loses_its_connection(self):
        self.stop(self.party)
        self.start("--peer-timeout", "0.5")
        stalled = socket.create_connection(("127.0.0.1", self.port), timeout=10)
        self.addCleanup(stalled.close)
        # A request without its newline never reaches the signer.
        stalled.sendall(b'{"op":"public_key"')
        started = time.monotonic()
        # The party closes the stalled connection and then serves the next one.
        self.assertEqual(self.connect()(b'{"op":"public_key"}\n')["result"]["seen"], 1)
        self.assertGreaterEqual(time.monotonic() - started, 0.4)
        try:
            self.assertEqual(stalled.recv(1), b"")
        except ConnectionResetError:
            pass

    def test_the_party_ends_with_its_operator(self):
        self.connect()
        self.party.stdin.close()
        self.assertEqual(self.party.wait(timeout=10), 0)

    def test_the_party_ends_when_its_signer_stops(self):
        peer = self.connect()
        self.assertEqual(peer(b'{"op":"public_key"}\n')["result"]["seen"], 1)
        self.party.stdin.write(b'{"op":"stop"}\n')
        self.party.stdin.flush()
        # The signer stopped without an answer, so the party ends without one.
        self.assertEqual(self.party.stdout.readline(), b"")
        self.assertEqual(self.party.wait(timeout=10), 1)


if __name__ == "__main__":
    unittest.main()
