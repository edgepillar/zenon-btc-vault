"""The webhook command that delivers the standing relayer's alerts."""
import functools
import io
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stderr
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from vault_evidence import spv_alert

ROOT = Path(__file__).resolve().parents[1]
ALERT = {"key": "node-2-failed", "state": "raised", "message": "Node 2's RPC failed"}


class Webhook:
    """A loopback HTTP server that answers each POST with the next status in
    `answers` (the last one repeats) and records the requests."""

    def __init__(self, answers, location=None):
        self.answers, self.requests = list(answers), []
        webhook = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", 0))
                webhook.requests.append({"path": self.path, "headers": dict(self.headers),
                                         "body": self.rfile.read(length)})
                status = webhook.answers.pop(0) if len(webhook.answers) > 1 else webhook.answers[0]
                self.send_response(status)
                if location is not None:
                    self.send_header("Location", location)
                self.send_header("Content-Length", "0")
                self.end_headers()

            do_GET = do_POST

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/hooks/relayer"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()


class ConfigTest(unittest.TestCase):
    def test_accepts_https_and_loopback_http(self):
        for url in ("https://alerts.example/hooks/relayer", "http://127.0.0.1:8080/x", "http://localhost/x",
                    "http://[::1]:9/x"):
            config = spv_alert.load_config(json.dumps({"url": url, "source": "spv-relayer"}))
            self.assertEqual(config["url"], url)

    def test_refuses_what_it_cannot_use(self):
        broken = [
            ("[]", "must be a JSON object"),
            ("{", "is not JSON"),
            ({"url": "https://a.example/x"}, "needs a URL and a source"),
            ({"url": "http://alerts.example/x", "source": "s"}, "must use HTTPS off the loopback"),
            ({"url": "ftp://a.example/x", "source": "s"}, "is not an HTTP URL"),
            ({"url": "https://a.example:https/x", "source": "s"}, "is not an HTTP URL"),
            ({"url": "https://a.example:65536/x", "source": "s"}, "is not an HTTP URL"),
            ({"url": "https://[::1/x", "source": "s"}, "is not an HTTP URL"),
            ({"url": "https://a.example/x y", "source": "s"}, "is not an HTTP URL"),
            ({"url": "https://a.example/ü", "source": "s"}, "is not an HTTP URL"),
            ({"url": "https://a.example/x\n", "source": "s"}, "is not an HTTP URL"),
            ({"url": "https://user:pass@a.example/x", "source": "s"}, "cannot hold credentials"),
            ({"url": "https://a.example/x", "source": "s", "tokenCredential": "a", "tokenFile": "/t"}, "both"),
            ({"url": "https://a.example/x", "source": "s", "tokenCredential": "a/b"}, "cannot be empty or hold"),
            ({"url": "https://a.example/x", "source": "s", "tokenCredential": ".."}, "cannot be empty or hold"),
            ({"url": "https://a.example/x", "source": "s", "token": "secret"}, "unknown fields: token"),
        ]
        for config, message in broken:
            text = config if isinstance(config, str) else json.dumps(config)
            with self.subTest(config=text), self.assertRaisesRegex(spv_alert.ConfigError, message):
                spv_alert.load_config(text)


class TokenTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)

    def write(self, name, text, mode):
        path = self.root / name
        path.write_text(text)
        path.chmod(mode)
        return path

    def test_reads_a_token_file_its_owner_alone_can_read(self):
        path = self.write("token", "s3cret\n", 0o600)
        self.assertEqual(spv_alert.read_token({"tokenFile": str(path)}, {}), "s3cret")
        path.chmod(0o640)
        with self.assertRaisesRegex(spv_alert.ConfigError, "readable by others"):
            spv_alert.read_token({"tokenFile": str(path)}, {})
        self.assertIsNone(spv_alert.read_token({}, {}))

    def test_reads_the_credential_that_systemd_places(self):
        # systemd lets the service's user read its credential through an ACL,
        # whose mask shows as the group's bits: 0440.
        path = self.write("alert-token", "s3cret", 0o440)
        env = {"CREDENTIALS_DIRECTORY": str(self.root)}
        self.assertEqual(spv_alert.read_token({"tokenCredential": "alert-token"}, env), "s3cret")
        path.chmod(0o444)
        with self.assertRaisesRegex(spv_alert.ConfigError, "readable by others"):
            spv_alert.read_token({"tokenCredential": "alert-token"}, env)
        with self.assertRaisesRegex(spv_alert.ConfigError, "needs CREDENTIALS_DIRECTORY"):
            spv_alert.read_token({"tokenCredential": "alert-token"}, {})
        with self.assertRaisesRegex(spv_alert.ConfigError, "cannot be read"):
            spv_alert.read_token({"tokenCredential": "other"}, env)

    def test_refuses_an_empty_or_multi_word_token(self):
        for text in (b"", b"\n", b"two words", b"one\ntwo", b"\xfcber", "über".encode()):
            path = self.write("token", "", 0o600)
            path.write_bytes(text)
            with self.subTest(text=text), self.assertRaisesRegex(spv_alert.ConfigError, "printable ASCII"):
                spv_alert.read_token({"tokenFile": str(path)}, {})


class AlertTest(unittest.TestCase):
    def test_reads_one_alert(self):
        # Node.js writes a text's own ends of a line as they are, but for those that JSON escapes.
        for alert in (ALERT, {**ALERT, "message": "one\u2028two\u0085three\nfour"}):
            for end in ("\n", ""):
                self.assertEqual(spv_alert.parse_alert(json.dumps(alert, ensure_ascii=False) + end), alert)
        for text in ("", json.dumps(ALERT) + "\n" + json.dumps(ALERT), json.dumps({**ALERT, "extra": 1}),
                     json.dumps({**ALERT, "state": "unknown"}), json.dumps({**ALERT, "key": ""}), "[1]"):
            with self.subTest(text=text), self.assertRaises(spv_alert.ConfigError):
                spv_alert.parse_alert(text)

    def test_builds_the_failed_unit_alert_from_systemds_variables(self):
        env = {"MONITOR_UNIT": "spv-relayer@first.service", "MONITOR_SERVICE_RESULT": "exit-code",
               "MONITOR_EXIT_CODE": "exited", "MONITOR_EXIT_STATUS": "78"}
        self.assertEqual(spv_alert.unit_failed_alert(env), {
            "key": "unit-failed", "state": "raised",
            "message": "spv-relayer@first.service failed with exit-code, exited 78"})
        self.assertEqual(spv_alert.unit_failed_alert({})["message"], "The relayer's unit failed with unknown")

    def test_body_adds_the_source_and_a_line_of_text(self):
        self.assertEqual(json.loads(spv_alert.body(ALERT, "devnet")), {
            "source": "devnet", **ALERT, "text": "devnet: node-2-failed raised: Node 2's RPC failed"})


class PostTest(unittest.TestCase):
    def post(self, webhook, token=None):
        self.sleeps = []
        return spv_alert.post(webhook.url, b"{}", token, timeout=5, sleep=self.sleeps.append)

    def test_retries_a_5xx_and_a_429_then_succeeds(self):
        with Webhook([503, 429, 204]) as webhook:
            self.assertEqual(self.post(webhook, "s3cret"), 3)
        self.assertEqual(self.sleeps, [1, 2])
        self.assertEqual(len(webhook.requests), 3)
        for request in webhook.requests:
            self.assertEqual(request["headers"]["Authorization"], "Bearer s3cret")
            self.assertEqual(request["headers"]["Content-Type"], "application/json")
            self.assertEqual(request["body"], b"{}")

    def test_gives_up_after_three_attempts(self):
        with Webhook([500]) as webhook, self.assertRaisesRegex(spv_alert.DeliveryError, "in 3 attempts; the last answered 500"):
            self.post(webhook)
        self.assertEqual(len(webhook.requests), 3)

    def test_stops_at_once_on_another_answer(self):
        with Webhook([403]) as webhook, self.assertRaisesRegex(spv_alert.DeliveryError, "answered 403"):
            self.post(webhook)
        self.assertEqual(len(webhook.requests), 1)
        self.assertNotIn("Authorization", webhook.requests[0]["headers"])

    def test_follows_no_redirect(self):
        with Webhook([200]) as target:
            # urllib's own handler would follow a 302 to the target as a GET,
            # with the token.
            with Webhook([302], location=target.url) as webhook, \
                    self.assertRaisesRegex(spv_alert.DeliveryError, "answered 302"):
                self.post(webhook, "s3cret")
            self.assertEqual(target.requests, [])
        self.assertEqual(len(webhook.requests), 1)

    def test_retries_when_nothing_listens(self):
        with Webhook([200]) as webhook:
            url = webhook.url
        self.sleeps = []
        with self.assertRaisesRegex(spv_alert.DeliveryError, "in 3 attempts; the last failed"):
            spv_alert.post(url, b"{}", None, timeout=5, sleep=self.sleeps.append)
        self.assertEqual(self.sleeps, [1, 2])

    def test_retries_when_something_else_than_a_web_server_answers(self):
        with socket.create_server(("127.0.0.1", 0)) as server:
            def answer():
                for _ in range(3):
                    with server.accept()[0] as connection:
                        connection.recv(4096)
                        connection.sendall(b"220 ready\r\n")
            thread = threading.Thread(target=answer, daemon=True)
            thread.start()
            self.sleeps = []
            with self.assertRaisesRegex(spv_alert.DeliveryError, "in 3 attempts; the last failed: 220 ready"):
                spv_alert.post(f"http://127.0.0.1:{server.getsockname()[1]}/", b"{}", None, timeout=5,
                               sleep=self.sleeps.append)
            thread.join(5)
        self.assertEqual(self.sleeps, [1, 2])


class MainTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.credentials = self.root / "credentials"
        self.credentials.mkdir()
        token = self.credentials / "alert-token"
        token.write_text("s3cret")
        token.chmod(0o440)
        self.env = {"CREDENTIALS_DIRECTORY": str(self.credentials)}

    def config(self, url):
        path = self.root / "webhook.json"
        path.write_text(json.dumps({"url": url, "source": "devnet", "tokenCredential": "alert-token"}))
        return str(path)

    def main(self, argv, stdin="", env=None):
        stderr = io.StringIO()
        post = functools.partial(spv_alert.post, sleep=lambda seconds: None)
        with redirect_stderr(stderr):
            code = spv_alert.main(argv, io.BytesIO(stdin.encode()), self.env if env is None else env, post)
        return code, stderr.getvalue()

    def test_posts_an_alert_from_standard_input(self):
        with Webhook([200]) as webhook:
            self.assertEqual(self.main([self.config(webhook.url)], json.dumps(ALERT) + "\n"), (0, ""))
        (request,) = webhook.requests
        self.assertEqual(request["headers"]["Authorization"], "Bearer s3cret")
        self.assertEqual(json.loads(request["body"]), {
            "source": "devnet", **ALERT, "text": "devnet: node-2-failed raised: Node 2's RPC failed"})

    def test_exits_with_78_for_a_wrong_configuration_or_input_and_1_for_a_failed_delivery(self):
        with Webhook([200]) as webhook:
            code, stderr = self.main([self.config(webhook.url)], "not json")
            self.assertEqual((code, stderr.split(" ")[0]), (78, "SPV_ALERT_FAILED"))
            code, stderr = self.main([self.config(webhook.url)], json.dumps(ALERT), env={})
            self.assertEqual(code, 78)
            self.assertIn("needs CREDENTIALS_DIRECTORY", stderr)
            self.assertEqual(webhook.requests, [])
        self.assertEqual(self.main([str(self.root / "missing.json")], json.dumps(ALERT))[0], 78)
        other = self.root / "other.json"
        other.write_bytes('{"url": "https://a.example/x", "source": "Zürich"}'.encode("latin-1"))
        code, stderr = self.main([str(other)], json.dumps(ALERT))
        self.assertEqual(code, 78)
        self.assertIn("is not UTF-8", stderr)
        with Webhook([502]) as webhook:
            code, stderr = self.main([self.config(webhook.url)], json.dumps(ALERT))
        self.assertEqual(code, 1)
        self.assertIn("the last answered 502", stderr)

    def test_reads_utf_8_on_a_machine_with_another_encoding(self):
        env = {**self.env, "PATH": os.environ.get("PATH", ""), "LC_ALL": "C", "PYTHONCOERCECLOCALE": "0",
               "PYTHONUTF8": "0"}
        with Webhook([200]) as webhook:
            path = self.root / "webhook.json"
            path.write_text(json.dumps({"url": webhook.url, "source": "vault №1", "tokenCredential": "alert-token"},
                                       ensure_ascii=False), encoding="utf-8")
            done = subprocess.run(
                [sys.executable, "-B", str(ROOT / "vault_evidence" / "spv_alert.py"), str(path)], env=env,
                cwd=self.root, input=json.dumps({**ALERT, "message": "“no answer”"}, ensure_ascii=False).encode(),
                capture_output=True, timeout=60)
        self.assertEqual((done.returncode, done.stderr), (0, b""))
        (request,) = webhook.requests
        self.assertEqual(json.loads(request["body"])["text"], "vault №1: node-2-failed raised: “no answer”")

    def test_reports_a_failed_unit_when_run_as_a_script(self):
        # As the failure unit runs it: in isolated mode, from any directory.
        env = {**self.env, "PATH": os.environ.get("PATH", ""), "MONITOR_UNIT": "spv-relayer@first.service",
               "MONITOR_SERVICE_RESULT": "exit-code", "MONITOR_EXIT_CODE": "exited", "MONITOR_EXIT_STATUS": "78"}
        with Webhook([200]) as webhook:
            done = subprocess.run(
                [sys.executable, "-I", "-B", str(ROOT / "vault_evidence" / "spv_alert.py"), "--unit-failed",
                 self.config(webhook.url)], env=env, cwd=self.root, stdin=subprocess.DEVNULL,
                capture_output=True, text=True, timeout=60)
        self.assertEqual((done.returncode, done.stderr), (0, ""))
        (request,) = webhook.requests
        self.assertEqual(json.loads(request["body"])["message"], "spv-relayer@first.service failed with exit-code, exited 78")


if __name__ == "__main__":
    unittest.main()
