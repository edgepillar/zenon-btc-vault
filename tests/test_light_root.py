"""Checks the constants for the light vault's root against headers made up here. In CI `contract-light-client/check.sh`
runs a module with the constants that it derives from mainnet's headers."""

from pathlib import Path
from struct import pack
import unittest

from regtest import RegtestError
from vault_evidence.light_root import constants, derive, pin
from vault_evidence.spv_evidence import hash256

SOURCE = (Path(__file__).resolve().parents[1] /
          "research/zeno-multi-asset-vault/contract-light-client/src/mainnet.rs").read_text(encoding="utf-8")


def chain(first, count):
    """Headers from a height on, each with ten times its height as its time."""
    headers, parent = [], bytes(32)
    for height in range(first, first + count):
        headers.append(pack("<I", 4) + parent + bytes(32) + pack("<III", 10 * height, 0x1d00ffff, 0))
        parent = hash256(headers[-1])
    return headers


class RootTests(unittest.TestCase):
    def test_it_reads_what_the_contract_pins(self):
        headers = chain(2_006, 40)
        root, times = derive(b"".join(headers), 2_006, 2_030)
        self.assertEqual(root[:32], hash256(headers[24]))
        # The height, the bits, the time, that of the period's first block, and the work.
        self.assertEqual(root[32:], pack(">IIII", 2_030, 0x1d00ffff, 20_300, 20_160) + (1).to_bytes(32, "big"))
        self.assertEqual(times, [10 * height for height in range(2_020, 2_030)])

    def test_the_headers_have_to_reach_back_and_link(self):
        headers = chain(2_006, 40)
        for first, height in ((2_006, 2_015), (2_006, 2_046), (2_017, 2_030), (2_007, 2_016)):
            with self.assertRaises(RegtestError):
                derive(b"".join(headers[first - 2_006:]), first, height)
        headers[20] = headers[20][:-1] + b"\x01"
        with self.assertRaises(RegtestError):
            derive(b"".join(headers), 2_006, 2_030)
        derive(b"".join(headers), 2_006, 2_026)

    def test_it_puts_the_constants_into_the_source(self):
        root, times = derive(b"".join(chain(2_006, 40)), 2_006, 2_030)
        text = pin(SOURCE, 2_030, root, times)
        self.assertIn("\n".join(constants(root, times)[:1]), text)
        self.assertIn("/// Block 2,030. The headers prove no work below it", text)
        self.assertNotIn("689,300", text)
        # Nothing else changes, and doing it again changes nothing.
        kept = [line for line in SOURCE.splitlines() if "0x" not in line and "_" not in line and "/// " not in line]
        self.assertTrue(all(line in text.splitlines() for line in kept))
        self.assertEqual(pin(text, 2_030, root, times), text)


if __name__ == "__main__":
    unittest.main()
