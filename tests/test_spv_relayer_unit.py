"""The systemd template units for the standing relayer agree with the commands they run."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VAULT = ROOT / "research" / "zeno-multi-asset-vault"


class Section(dict):
    """A unit file's section: each key's values in order. `section[key]` is
    the one value of a key that appears once."""

    def __getitem__(self, key):
        values = super().__getitem__(key)
        if len(values) != 1:
            raise KeyError(f"{key} appears {len(values)} times")
        return values[0]

    def all(self, key):
        return super().get(key, [])


RELAYER = "spv-relayer@.service"
FAILURE = "spv-relayer-failure@.service"


def unit(name=RELAYER):
    sections, current = {}, None
    for line in (VAULT / name).read_text().splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        if line.startswith("["):
            current = sections.setdefault(line.strip("[]"), Section())
            continue
        key, value = line.split("=", 1)
        dict.setdefault(current, key, []).append(value)
    return sections


def seconds(value):
    """A systemd time span of whole minutes or seconds, in seconds."""
    match = re.fullmatch(r"(\d+)(min|s)", value)
    if match is None:
        raise ValueError(value)
    return int(match[1]) * (60 if match[2] == "min" else 1)


class RelayerUnitTest(unittest.TestCase):
    def setUp(self):
        self.service = unit()["Service"]
        self.source = "".join((VAULT / name).read_text() for name in ("spv-client.ts", "spv-relayer-service.ts"))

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

    def test_waits_for_the_round_and_the_alert_command_when_stopped(self):
        receipt = re.search(r"^const RECEIPT_TIMEOUT_MS = (\d+) \* 60 \* 1000$", self.source, re.M)
        alert = re.search(r"^export const ALERT_TIMEOUT_MS = (\d+)_000$", self.source, re.M)
        self.assertIsNotNone(alert)
        self.assertGreater(seconds(self.service["TimeoutStopSec"]), int(receipt[1]) * 60 + int(alert[1]))

    def test_reads_the_password_and_the_alert_token_from_encrypted_credentials(self):
        credentials = dict(entry.split(":", 1) for entry in self.service.all("LoadCredentialEncrypted"))
        self.assertEqual(sorted(credentials), ["alert-token", "relayer-password"])
        text = (VAULT / RELAYER).read_text()
        for name, path in credentials.items():
            self.assertTrue(path.endswith(".cred"))
            self.assertIn(f"systemd-creds encrypt --tpm2-pcrs= --name={name} - {path.replace('%i', 'NAME')}", text)
        self.assertIn('"passwordCredential": "relayer-password"', text)
        self.assertIn('"tokenCredential": "alert-token"', text)
        self.assertIn("env.CREDENTIALS_DIRECTORY", self.source)

    def test_keeps_each_instances_files_apart(self):
        # The configuration, the key's password and the budget's state are the
        # instance's own; the webhook's token is shared.
        self.assertEqual(self.service["ExecStart"].split()[-1], "/etc/spv-relayer/%i/relayer.json")
        credentials = dict(entry.split(":", 1) for entry in self.service.all("LoadCredentialEncrypted"))
        self.assertEqual(credentials["relayer-password"], "/etc/spv-relayer/%i/password.cred")
        self.assertEqual(credentials["alert-token"], "/etc/spv-relayer/alert-token.cred")
        self.assertEqual(self.service["StateDirectory"], "spv-relayer/%i")
        self.assertEqual(self.service["ProtectSystem"], "strict")
        text = (VAULT / RELAYER).read_text()
        self.assertIn("/usr/bin/node --import tsx flows/spv-relayer-service.ts --check /etc/spv-relayer/NAME/relayer.json",
                      text)
        self.assertIn("an account of its own", text)


class FailureUnitTest(unittest.TestCase):
    """spv-relayer-failure@.service alerts when an instance of the relayer's unit fails."""

    def setUp(self):
        self.relayer = unit()
        self.failure = unit(FAILURE)["Service"]

    def test_is_started_when_the_relayer_fails(self):
        # Each instance has its own, so two that fail together both alert.
        self.assertEqual(self.relayer["Unit"]["OnFailure"], "spv-relayer-failure@%i.service")
        # Only when systemd will not restart the relayer: an automatic restart
        # skips OnFailure=.
        self.assertEqual(self.relayer["Service"]["RestartMode"], "direct")
        self.assertEqual(self.failure["Type"], "oneshot")
        self.assertEqual(self.failure["User"], self.relayer["Service"]["User"])

    def test_posts_the_alert_with_the_relayers_webhook_and_token(self):
        command = self.failure["ExecStart"].split()
        self.assertEqual(command[:3], ["/usr/bin/python3", "-I", "-B"])
        self.assertTrue(command[3].endswith("/vault_evidence/spv_alert.py"))
        self.assertEqual(command[4:], ["--unit-failed", "/etc/spv-relayer/%i/webhook.json"])
        self.assertTrue((ROOT / "vault_evidence" / "spv_alert.py").is_file())
        relayer_text = (VAULT / RELAYER).read_text()
        self.assertIn(f'"{command[3]}",\n#    "{command[5].replace("%i", "NAME")}"]', relayer_text)
        self.assertIn(self.failure["LoadCredentialEncrypted"], self.relayer["Service"].all("LoadCredentialEncrypted"))
        # Three attempts, one and two seconds apart, of at most ten seconds each.
        alert = (ROOT / "vault_evidence" / "spv_alert.py").read_text()
        self.assertIn("ATTEMPTS = 3\nTIMEOUT_SECONDS = 10\n", alert)
        self.assertGreater(seconds(self.failure["TimeoutStartSec"]), 3 * 10 + 1 + 2)

    def test_shares_the_relayers_sandbox(self):
        relayer = self.relayer["Service"]
        for key in ("NoNewPrivileges", "CapabilityBoundingSet", "PrivateTmp", "PrivateDevices", "ProtectSystem",
                    "ProtectHome", "ProtectKernelTunables", "ProtectKernelModules", "ProtectKernelLogs",
                    "ProtectControlGroups", "ProtectClock", "ProtectHostname", "RestrictNamespaces",
                    "RestrictRealtime", "RestrictSUIDSGID", "LockPersonality", "SystemCallArchitectures",
                    "SystemCallFilter", "SystemCallErrorNumber", "UMask"):
            with self.subTest(key=key):
                self.assertEqual(self.failure[key], relayer[key])


if __name__ == "__main__":
    unittest.main()
