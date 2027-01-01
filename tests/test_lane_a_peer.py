import argparse
from contextlib import suppress
import errno
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from lane_a.peer import (
    MAX_CONNECTIONS, MAX_LINE, PinnedTls, listen_for_peers, open_listener, parse_address, request_peer,
)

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
            [sys.executable, "-B", "-m", "lane_a.peer", str(signer), "counterparty",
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

    def dial(self):
        return socket.create_connection(("127.0.0.1", self.port), timeout=10)

    def connect(self):
        connection = self.dial()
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
        stalled = self.dial()
        self.addCleanup(stalled.close)
        # A request without its newline never reaches the signer.
        stalled.sendall(b'{"op":"public_key"')
        started = time.monotonic()
        with suppress(ConnectionResetError):
            self.assertEqual(stalled.recv(1), b"")
        self.assertTrue(0.4 <= time.monotonic() - started < 5)
        self.assertEqual(self.connect()(b'{"op":"public_key"}\n')["result"]["seen"], 1)

    def test_a_peer_cannot_spread_one_request_over_many_timeouts(self):
        self.stop(self.party)
        self.start("--peer-timeout", "1")
        dripping = self.dial()
        self.addCleanup(dripping.close)
        started = time.monotonic()
        closed = None
        # Every byte arrives well within the timeout, but the line does not.
        for byte in b'{"op":"public_key","pubnonce":"' + b"0" * 100:
            try:
                dripping.sendall(bytes([byte]))
                dripping.settimeout(0.1)
                if dripping.recv(1) == b"":
                    closed = time.monotonic() - started
            except socket.timeout:
                continue
            except OSError:
                closed = time.monotonic() - started
            if closed is not None:
                break
        self.assertIsNotNone(closed, "The party kept a peer that never finished its request")
        self.assertGreaterEqual(closed, 0.9)
        self.assertLess(closed, 5)
        self.assertEqual(self.connect()(b'{"op":"public_key"}\n')["result"]["seen"], 1)

    def test_requests_sent_together_are_answered_in_turn(self):
        with self.dial() as connection:
            connection.sendall(b'{"op":"begin"}\n{"op":"sign"}\n{"op":"adapt"}\n')
            with connection.makefile("rb") as responses:
                self.assertEqual([json.loads(responses.readline()) for _ in range(3)], [
                    {"result": {"op": "begin", "line": '{"op":"begin"}', "seen": 1}},
                    {"result": {"op": "sign", "line": '{"op":"sign"}', "seen": 2}},
                    {"error": "not_offered_to_peer"},
                ])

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


def refused_options(*options):
    """What the party prints when it refuses its options."""
    party = subprocess.run([sys.executable, "-B", "-m", "lane_a.peer", "signer", "counterparty",
                            "state", *map(str, options)], cwd=ROOT, stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=30)
    return party.returncode, party.stdout, party.stderr


class ListenTests(unittest.TestCase):
    def test_outside_loopback_the_party_needs_tls(self):
        for address in ("0.0.0.0:0", "192.0.2.1:0", "[::]:0", "[2001:db8::1]:0", "party.example:0"):
            status, output, error = refused_options("--listen", address)
            self.assertEqual((status, output), (2, ""), address)
            self.assertIn("outside loopback the party listens only with", error)

    def test_an_address_has_a_host_and_a_port(self):
        for text, address in (("192.0.2.1:9737", ("192.0.2.1", 9_737)), ("[2001:db8::1]:0", ("2001:db8::1", 0)),
                              ("party.example:65535", ("party.example", 65_535))):
            self.assertEqual(parse_address(text), address)
        for text in ("9737", ":9737", "[]:9737", "party.example", "party.example:", "party.example:x",
                     "party.example:65536"):
            with self.subTest(text=text), self.assertRaisesRegex(argparse.ArgumentTypeError, "expected HOST:PORT"):
                parse_address(text)

    def test_a_party_listens_on_either_kind_of_address(self):
        for host, family in (("192.0.2.1", socket.AF_INET), ("2001:db8::1", socket.AF_INET6)):
            with patch("lane_a.peer.socket.create_server") as create:
                open_listener((host, 9_737))
            create.assert_called_once_with((host, 9_737), family=family)

    def test_a_failed_accept_does_not_end_the_listener(self):
        stopped, failures = threading.Event(), [OSError(errno.EMFILE, "Too many open files")]

        class Listener(socket.socket):
            def accept(self):
                if failures:
                    raise failures.pop()
                return super().accept()

        with Listener() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            thread = threading.Thread(target=listen_for_peers, args=(lambda line: (line, True), listener, stopped))
            thread.start()
            try:
                self.assertEqual(request_peer(listener.getsockname(), b"answered\n", timeout=10), b"answered\n")
            finally:
                stopped.set()
                # The listener looks at `stopped` after each connection.
                socket.create_connection(listener.getsockname(), timeout=10).close()
                thread.join(10)
        self.assertFalse(thread.is_alive())

    def test_a_partial_identity_is_refused(self):
        status, output, error = refused_options("--tls-certificate", "certificate.pem")
        self.assertEqual((status, output), (2, ""))
        self.assertIn("go together", error)


@unittest.skipUnless(ssl.HAS_TLSv1_3 and shutil.which("openssl"), "needs TLS 1.3 and openssl")
class MutualTlsTests(PartyTests):
    """The party behaves the same for its authenticated peer and serves nobody else."""

    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        cls.keys = Path(directory.name)
        for name in ("party", "peer", "stranger"):
            cls.openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                        "-days", "2", "-subj", f"/CN={name}", "-keyout", f"{name}.key", "-out", f"{name}.pem")
        # A second certificate that the peer's own key signed.
        cls.openssl("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                    "-subj", "/CN=issued", "-keyout", "issued.key", "-out", "issued.csr")
        cls.openssl("x509", "-req", "-in", "issued.csr", "-CA", "peer.pem", "-CAkey", "peer.key",
                    "-set_serial", "7", "-days", "2", "-out", "issued.pem")

    @classmethod
    def openssl(cls, *arguments):
        subprocess.run(["openssl", *arguments], cwd=cls.keys, check=True, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL)

    def start(self, *options):
        super().start("--tls-certificate", str(self.keys / "party.pem"), "--tls-key", str(self.keys / "party.key"),
                      "--tls-peer", str(self.keys / "peer.pem"), *options)

    def identity(self, name, peer="party"):
        return PinnedTls(self.keys / f"{name}.pem", self.keys / f"{name}.key", self.keys / f"{peer}.pem",
                         server_side=False)

    def dial(self):
        return self.identity("peer").wrap(super().dial())

    def ask(self, tls):
        try:
            return request_peer(("127.0.0.1", self.port), b'{"op":"public_key"}\n', tls, timeout=10)
        except OSError:
            return b""

    def test_only_the_peer_certificate_is_served(self):
        for name in ("stranger", "issued"):
            self.assertEqual(self.ask(self.identity(name)), b"", name)
        # Neither a plain connection nor one without a certificate reaches the signer.
        self.assertNotIn(b"result", self.ask(None))
        anonymous = self.identity("peer")
        anonymous.context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        anonymous.context.check_hostname = False
        anonymous.context.load_verify_locations(cafile=str(self.keys / "party.pem"))
        self.assertEqual(self.ask(anonymous), b"")
        old = self.identity("peer")
        old.context.minimum_version = ssl.TLSVersion.TLSv1_2
        old.context.maximum_version = ssl.TLSVersion.TLSv1_2
        self.assertEqual(self.ask(old), b"")
        # The signer has read nothing before the peer's first request.
        self.assertEqual(json.loads(self.ask(self.identity("peer")))["result"]["seen"], 1)

    def test_the_peer_refuses_another_party(self):
        with self.assertRaises(OSError):
            request_peer(("127.0.0.1", self.port), b'{"op":"public_key"}\n', self.identity("peer", "stranger"))
        self.assertEqual(self.operator({"op": "public_key"})["result"]["seen"], 1)

    def test_a_stranger_does_not_take_the_peers_turn(self):
        # These never start a handshake, and the party would give each ten seconds.
        for _ in range(8):
            silent = socket.create_connection(("127.0.0.1", self.port), timeout=10)
            self.addCleanup(silent.close)
        started = time.monotonic()
        self.assertEqual(json.loads(self.ask(self.identity("peer")))["result"]["seen"], 1)
        self.assertLess(time.monotonic() - started, 5)

    def test_nobody_can_open_any_number_of_connections(self):
        for _ in range(MAX_CONNECTIONS):
            silent = socket.create_connection(("127.0.0.1", self.port), timeout=10)
            self.addCleanup(silent.close)
        with self.assertRaises(OSError):
            self.dial()

    def test_a_newer_connection_of_the_peer_ends_the_one_before(self):
        # Their network breaks off within a request, and nothing tells the party so.
        dead = [self.dial() for _ in range(MAX_CONNECTIONS + 4)]
        for connection in dead:
            self.addCleanup(connection.close)
        dead[-1].sendall(b'{"op":')
        started = time.monotonic()
        self.assertEqual(json.loads(self.ask(self.identity("peer")))["result"]["seen"], 1)
        self.assertLess(time.monotonic() - started, 5)
        for connection in dead:
            with suppress(ConnectionResetError):
                self.assertEqual(connection.recv(1), b"")

    def test_a_closed_connection_leaves_its_place_to_the_next(self):
        for _ in range(MAX_CONNECTIONS + 1):
            self.assertIn(b"result", self.ask(self.identity("peer")))

    def test_a_readable_key_is_refused(self):
        shared = self.keys / "shared.key"
        shared.write_bytes((self.keys / "party.key").read_bytes())
        shared.chmod(0o640)
        status, output, error = refused_options(
            "--tls-certificate", self.keys / "party.pem", "--tls-key", shared, "--tls-peer", self.keys / "peer.pem")
        self.assertEqual((status, output), (2, ""))
        self.assertIn("the TLS key must be private to its owner", error)


if __name__ == "__main__":
    unittest.main()
