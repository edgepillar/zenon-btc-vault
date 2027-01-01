"""Random swaps between the two operators' own programs, on real nodes of Bitcoin Core and with real signers.

Programs, nodes and connections fail, prices jump, and both chains drop their last blocks, as in
`tests.test_lane_a_world`. Each seed is another swap, and a failure tells its story.
"""

import argparse
from collections import Counter
from itertools import product
from pathlib import Path
import sys
import tempfile
import time

from lane_a.swap import failure
from regtest import require
from tests.lane_a_core_world import CoreWorld, make_template
from tests.test_lane_a_world import AwayTests, HardLuckTests, HonestTests

KINDS = {"honest": HonestTests, "away": AwayTests, "hard_luck": HardLuckTests}


def play(kind, world):
    """One swap, which the other world's tests disturb and judge. Returns who has what in the end, what the two programs
    said, and why one of them ended without an outcome."""
    KINDS[kind]().play(world)
    parties, owner = world.parties.values(), world.btc()
    require(owner is None or world.owns(owner), f"The {owner}'s wallet cannot spend what it has got")
    return owner, world.contract.holder, *(
        party.status or (failure(party.process.error) if party.process.error else None) for party in parties)


def course(world):
    """What the world did in this swap and what the programs logged, each once. A path that no swap takes proves
    nothing."""
    return {text for _, *note in world.notes for text in note if isinstance(text, str) and " " in text} | {
        event for party in world.parties.values() for _, event, _ in party.events}


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("signer", type=Path)
    parser.add_argument("bitcoind", type=Path)
    parser.add_argument("--swaps", default="1:20", help="the first seed and the number of swaps of each kind")
    parser.add_argument("--kinds", nargs="+", choices=KINDS, default=list(KINDS))
    args = parser.parse_args()
    first, count = map(int, args.swaps.split(":"))
    ends, courses, failed = Counter(), Counter(), 0
    with tempfile.TemporaryDirectory(prefix="lane-a-swaps-") as directory:
        template = make_template(args.bitcoind.resolve(), Path(directory) / "template")
        for seed, kind in product(range(first, first + count), args.kinds):
            began, world = time.monotonic(), None
            try:
                with tempfile.TemporaryDirectory(dir=directory) as own, \
                        CoreWorld(seed, Path(own), args.bitcoind.resolve(), args.signer.resolve(), template) as world:
                    end = kind, *play(kind, world)
                    courses.update(course(world))
            except Exception as error:
                failed += 1
                print(f"FAIL: {kind} swap {seed}: {type(error).__name__}: {error}", flush=True)
                if world is not None:
                    print(world.story(), flush=True)
                continue
            ends[end] += 1
            print(f"swap {seed}: {end} in {time.monotonic() - began:.1f} s", flush=True)
    for what, number in [*ends.most_common(), *courses.most_common()]:
        print(f"{number:6} {what}")
    sys.exit(failed > 0)


if __name__ == "__main__":
    main()
