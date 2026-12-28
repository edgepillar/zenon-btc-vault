from contextlib import suppress
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import tempfile
import threading
import unittest

from regtest import RPC_LIMIT, BitcoinRPC, RegtestError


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


if __name__ == "__main__":
    unittest.main()
