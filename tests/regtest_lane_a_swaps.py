"""Random swaps between the two operators' own programs, on real nodes of Bitcoin Core and with real signers.

Programs, nodes and connections fail, prices jump, and both chains drop their last blocks, as in
`tests.test_lane_a_world`. Each seed is another swap, and a failure tells its story.
"""

import argparse
from itertools import product
from pathlib import Path
import sys
import tempfile
import time

from tests.lane_a_core_world import CoreWorld, make_template
from tests.test_lane_a_world import AwayTests, HardLuckTests, HonestTests


KINDS = {"honest": HonestTests, "away": AwayTests, "hard_luck": HardLuckTests}


def play(kind, world):
    """One swap, which the other world's tests disturb and judge. Returns who has what in the end, what the two programs
    said, and why one of them ended without an outcome."""
    KINDS[kind]().play(world)
    parties = world.parties.values()
    return world.btc(), world.contract.holder, *(
        party.status or (str(party.process.error) if party.process.error else None) for party in parties)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("signer", type=Path)
    parser.add_argument("bitcoind", type=Path)
    parser.add_argument("--swaps", default="1:20", help="the first seed and the number of swaps of each kind")
    parser.add_argument("--kinds", nargs="+", choices=KINDS, default=list(KINDS))
    args = parser.parse_args()
    first, count = map(int, args.swaps.split(":"))
    ends, failed = {}, 0
    with tempfile.TemporaryDirectory(prefix="lane-a-swaps-") as directory:
        template = make_template(args.bitcoind.resolve(), Path(directory) / "template")
        for seed, kind in product(range(first, first + count), args.kinds):
            began = time.monotonic()
            with tempfile.TemporaryDirectory(dir=directory) as own, \
                    CoreWorld(seed, Path(own), args.bitcoind.resolve(), args.signer.resolve(), template) as world:
                try:
                    end = kind, *play(kind, world)
                except Exception as error:
                    failed += 1
                    print(f"FAIL: {kind} swap {seed}: {type(error).__name__}: {error}\n{world.story()}", flush=True)
                    continue
            ends[end] = ends.get(end, 0) + 1
            print(f"swap {seed}: {end} in {time.monotonic() - began:.1f} s", flush=True)
    for end, number in sorted(ends.items(), key=lambda item: -item[1]):
        print(f"{number:6} {end}")
    sys.exit(failed > 0)


if __name__ == "__main__":
    main()
