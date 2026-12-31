from contextlib import suppress
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest import mock

from regtest import RPC_LIMIT, BitcoinRPC, RegtestError, RPCError, refusal, unanswered


class LimitTests(unittest.TestCase):
    def setUp(self):
        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                self.rfile.read(int(self.headers["Content-Length"]))
                body = json.dumps({"result": "00" * (3 * 1024 * 1024 // 2), "error": None, "id": "vault"}).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                # The client leaves in the middle of a body that is too long for it.
                with suppress(ConnectionError):
                    self.wfile.write(body)

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.directory = tempfile.TemporaryDirectory()
        cookie = Path(self.directory.name) / ".cookie"
        cookie.write_text("__cookie__:secret")
        self.rpc = BitcoinRPC(self.server.server_address[1], cookie)

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.directory.cleanup()

    def test_refuses_a_result_beyond_its_limit(self):
        # The 3 MiB result passes only a limit that allows it.
        with self.assertRaisesRegex(RegtestError, "exceeded its byte limit"):
            self.rpc.call("getblock", "00", 0)
        self.assertEqual(len(self.rpc.call("getblock", "00", 0, limit=4 * 1024 * 1024)), 3 * 1024 * 1024)
        self.assertGreater(3 * 1024 * 1024, RPC_LIMIT)


class UnansweredTests(unittest.TestCase):
    def test_says_why_a_node_gave_no_answer(self):
        def why(cookie):
            try:
                return BitcoinRPC(1, cookie).call("getblockcount")
            except (OSError, RegtestError) as error:
                return unanswered(error)

        with tempfile.TemporaryDirectory() as directory:
            cookie = Path(directory) / ".cookie"
            self.assertEqual(why(cookie), f"The Bitcoin node does not run, or its cookie is not {cookie}")
            cookie.write_text("__cookie__:secret")
            # Nothing listens at this port.
            self.assertRegex(why(cookie), r"^The Bitcoin node did not answer: .*Connection refused$")
            denied = PermissionError(13, "Permission denied", str(cookie))
            with mock.patch.object(Path, "read_bytes", side_effect=denied):
                self.assertEqual(why(cookie), f"This user may not read the Bitcoin node's cookie {cookie}")
        self.assertEqual([unanswered(error) for error in (RPCError("getblockcount", -28), RPCError("getblock", -5))],
                         ["The Bitcoin node is still starting", "getblock: RPC error -5"])


class RefusalTests(unittest.TestCase):
    def test_an_older_node_says_with_another_status_what_it_refuses(self):
        def answers(status, body):
            response = mock.Mock(status=status)
            response.read.return_value = body.encode()
            with mock.patch("regtest.HTTPConnection") as connection, tempfile.TemporaryDirectory() as directory:
                connection.return_value.getresponse.return_value = response
                cookie = Path(directory) / ".cookie"
                cookie.write_text("__cookie__:secret")
                return BitcoinRPC(8332, cookie).call("getblock", "00")

        error = '{"result": null, "error": {"code": -5, "message": "Block not found"}, "id": "vault"}'
        for status in (200, 404, 500):
            with self.subTest(status=status), self.assertRaisesRegex(RPCError, "^getblock: RPC error -5$") as raised:
                answers(status, error)
            self.assertEqual(raised.exception.code, -5)
        # Nothing of what else an answer holds counts, as of a node that is too busy or wants another password.
        for status, body, why in (
                (401, "", r"The Bitcoin node at port 8332 refuses the login in /.*/\.cookie"),
                (503, "Work queue depth exceeded", "The Bitcoin node has more calls to answer than it takes at once"),
                (403, "", "getblock: HTTP 403"), (500, '{"error": {"code": "-5"}}', "getblock: HTTP 500")):
            with self.subTest(status=status):
                with self.assertRaisesRegex(RegtestError, f"^getblock: HTTP {status}$") as raised:
                    answers(status, body)
                self.assertRegex(unanswered(raised.exception), f"^{why}$")
        for body in ("[]", "null", '{"error": null}', '{"error": {"code": true}}'):
            self.assertIsNone(refusal(body))


if __name__ == "__main__":
    unittest.main()
