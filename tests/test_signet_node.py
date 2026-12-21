import contextlib
import io
import unittest
from pathlib import Path

from signet_node import MIN_PEERS, command, report, synced


def info(**fields):
    return {"chain": "signet", "initialblockdownload": False, "blocks": 300_000, "headers": 300_000, **fields}


class SignetNodeTest(unittest.TestCase):
    def test_synced_needs_every_known_header_validated_on_signet(self):
        self.assertTrue(synced(info(), MIN_PEERS))
        self.assertFalse(synced(info(blocks=299_999), MIN_PEERS))
        self.assertFalse(synced(info(initialblockdownload=True), MIN_PEERS))
        self.assertFalse(synced(info(chain="test"), MIN_PEERS))
        self.assertFalse(synced(info(blocks=0, headers=0), MIN_PEERS))

    def test_synced_needs_enough_peers(self):
        self.assertFalse(synced(info(), MIN_PEERS - 1))

    def test_command_connects_out_only_and_prunes_by_hand(self):
        args = command(Path("/bin/bitcoind"), Path("/data"), 18443, 8000)
        self.assertEqual(args[:2], ["/bin/bitcoind", "-signet"])
        for flag in ("-listen=0", "-rpcbind=127.0.0.1", "-rpcallowip=127.0.0.1", "-prune=1", "-dbcache=8000"):
            self.assertIn(flag, args)
        self.assertNotIn("-networkactive=0", args)
        self.assertIn("-disablewallet=1", args)

    def test_command_keeps_wallets_in_their_own_directory(self):
        args = command(Path("/bin/bitcoind"), Path("/data"), 18443, 450, Path("/wallets"))
        self.assertIn("-walletdir=/wallets", args)
        self.assertNotIn("-disablewallet=1", args)

    def test_progress_stays_off_stdout(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            report("PROGRESS", blocks=1)
        self.assertEqual(out.getvalue(), "")
        self.assertEqual(err.getvalue(), 'SIGNET_PROGRESS {"blocks": 1}\n')


if __name__ == "__main__":
    unittest.main()
