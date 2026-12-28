"""Checks the wrapper around rustc that lets every machine build the same module of the vault on a light client."""

import os
from pathlib import Path
import subprocess
import unittest

HARNESS = Path(__file__).resolve().parents[1] / "research/zeno-multi-asset-vault/contract-light-client/harness"
CRATE = ["--crate-name", "sha3", "--crate-type", "lib", "--cfg", 'feature="std"', "--check-cfg",
         'cfg(feature, values("asm", "std"))', "-C", "metadata=0f3a", "-C", "extra-filename=-0f3a"]


class WrapperTests(unittest.TestCase):
    def called(self, *args, **crate):
        """What rustc gets, with a program in its place that prints it."""
        done = subprocess.run([HARNESS / "rustc-any-host.sh", "printf", "%s\\n", *args], env={**os.environ, **crate},
                              capture_output=True, check=True, text=True)
        return done.stdout.splitlines()

    def test_a_crate_of_the_module_is_known_by_itself_and_not_by_the_machine(self):
        crate = {"CARGO_PKG_NAME": "sha3", "CARGO_PKG_VERSION": "0.10.8"}
        module = [*CRATE, "--target", "wasm32v1-none"]
        expected = ['metadata=sha3 0.10.8 lib feature="std"' if arg == "metadata=0f3a" else arg for arg in module]
        self.assertEqual(self.called(*module, **crate), expected)
        self.assertNotEqual(self.called(*module, **{**crate, "CARGO_PKG_VERSION": "0.10.9"}), expected)

    def test_other_builds_and_questions_stay_as_they_are(self):
        question = ["-", "--crate-name", "___", "--print=file-names", "--target", "wasm32v1-none", "--crate-type", "lib"]
        for args in (CRATE, ["-vV"], question):
            self.assertEqual(self.called(*args), args)


if __name__ == "__main__":
    unittest.main()
