from contextlib import redirect_stdout
import importlib.util
from io import StringIO
from pathlib import Path
import unittest
from unittest.mock import patch


_path = Path(__file__).resolve().parents[1] / "research" / "zeno-withdrawal" / "bootstrap.py"
_spec = importlib.util.spec_from_file_location("devnet_bootstrap", _path)
bootstrap = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bootstrap)


class BootstrapRecoveryTests(unittest.TestCase):
    def test_advancing_nodes_can_finish_the_switch_after_restart(self):
        probes = [(False, 2, 11), (False, 9, 28), (True, 11, 30)]
        with patch.object(bootstrap, "wait_for_transport_switch", side_effect=probes) as wait, \
                patch.object(bootstrap, "restart_bootstrap_services") as restart, redirect_stdout(StringIO()):
            bootstrap.bootstrap_transport()
        self.assertEqual(wait.call_count, 3)
        restart.assert_called_once()

    def test_a_stalled_node_does_not_extend_the_wait(self):
        for heights in ((9, 11), (2, 28)):
            with self.subTest(heights=heights), \
                    patch.object(bootstrap, "wait_for_transport_switch",
                                 side_effect=[(False, 2, 11), (False, *heights)]) as wait, \
                    patch.object(bootstrap, "restart_bootstrap_services"), self.assertRaises(SystemExit):
                bootstrap.bootstrap_transport()
            self.assertEqual(wait.call_count, 2)
