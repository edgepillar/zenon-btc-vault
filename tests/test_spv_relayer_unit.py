"""The systemd unit for the standing relayer agrees with the service it runs."""
import configparser
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VAULT = ROOT / "research" / "zeno-multi-asset-vault"


def unit():
    parser = configparser.ConfigParser(interpolation=None, strict=True, empty_lines_in_values=False)
    parser.optionxform = str
    parser.read_string((VAULT / "spv-relayer.service").read_text())
    return parser


def seconds(value):
    """A systemd time span of whole minutes or seconds, in seconds."""
    match = re.fullmatch(r"(\d+)(min|s)", value)
    if match is None:
        raise ValueError(value)
    return int(match[1]) * (60 if match[2] == "min" else 1)


class RelayerUnitTest(unittest.TestCase):
    def setUp(self):
        self.service = unit()["Service"]
        self.source = (VAULT / "spv-relayer-service.ts").read_text()

    def test_does_not_restart_what_cannot_start(self):
        status = re.search(r"^export const EXIT_CONFIG = (\d+)$", self.source, re.M)
        self.assertIsNotNone(status)
        self.assertEqual(self.service["Restart"], "on-failure")
        self.assertEqual(self.service["RestartPreventExitStatus"], status[1])

    def test_lets_the_round_in_progress_finish(self):
        # The service stops between rounds on SIGTERM, and a round waits at
        # most RECEIPT_TIMEOUT_MS for its call's receipt.
        self.assertIn('for (const signal of ["SIGTERM", "SIGINT"] as const)', self.source)
        self.assertEqual(self.service["KillSignal"], "SIGTERM")
        # Only the service gets SIGTERM; it waits for its Python and alert
        # commands before it exits.
        self.assertEqual(self.service["KillMode"], "mixed")
        timeout = re.search(r"^const RECEIPT_TIMEOUT_MS = (\d+) \* 60 \* 1000$", self.source, re.M)
        self.assertIsNotNone(timeout)
        self.assertGreater(seconds(self.service["TimeoutStopSec"]), int(timeout[1]) * 60)

    def test_reads_the_password_from_an_encrypted_credential(self):
        name, path = self.service["LoadCredentialEncrypted"].split(":", 1)
        self.assertEqual(name, "relayer-password")
        self.assertTrue(path.endswith(".cred"))
        text = (VAULT / "spv-relayer.service").read_text()
        self.assertIn(f"systemd-creds encrypt --name={name} - {path}", text)
        self.assertIn(f'"passwordCredential": "{name}"', text)
        self.assertIn("env.CREDENTIALS_DIRECTORY", self.source)


if __name__ == "__main__":
    unittest.main()
