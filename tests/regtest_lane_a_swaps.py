"""Random swaps between the two operators' own programs, on real nodes of Bitcoin Core and with real signers.

Programs, nodes and connections fail, prices jump, and both chains drop their last blocks, as in
`tests.test_lane_a_world`. Each seed is another swap, and a failure tells its story.
"""

import argparse
from pathlib import Path
import sys
import tempfile
import time

from regtest import require
from tests.lane_a_core_world import CoreWorld, make_template
from tests.test_lane_a_world import OWN_FAULTS, disturb


def honest(world):
    random, parties = world.random, list(world.parties.values())
    world.price, world.lost_answers = random.choice([0.2, 1, 3, 8]), 0.05
    world.poll_seconds = random.choice([30, 60, 120])
    world.mortals = parties
    for _ in range(random.randrange(4)):
        world.last_moments.add(random.randrange(1, random.choice([200, 600, 2_000])))
    for _ in range(random.randrange(6)):
        world.at(random.uniform(0, 7_200), lambda: disturb(
            world, random.choice(parties), [*OWN_FAULTS, "price", "price", "mempool", "block", "momentum"]))
    world.run(lambda: all(party.over for party in parties) or world.hours > 25 and world.funded_at() is None)
    depositor, counterparty = parties
    for party in parties:
        require(party.process.error is None or party.out_of_space, f"{party.name} failed: {party.process.error!r}")
    end = world.btc(), world.contract.holder, depositor.status, counterparty.status
    if world.funded_at() is None:
        require(world.contract.holder == "counterparty", str(end))
        return end
    require(end in [
        ("counterparty", "depositor", "claimed", "paid"), ("depositor", "counterparty", "refunded", "reclaimed"),
        ("depositor", "counterparty", "refunded", "nothing_locked"), ("depositor", "counterparty", "refunded", None),
    ], str(end))
    return end


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("signer", type=Path)
    parser.add_argument("bitcoind", type=Path)
    parser.add_argument("--swaps", default="1:20", help="the first seed and the number of swaps")
    args = parser.parse_args()
    first, count = map(int, args.swaps.split(":"))
    ends, failed = {}, 0
    with tempfile.TemporaryDirectory(prefix="lane-a-swaps-") as directory:
        template = make_template(args.bitcoind.resolve(), Path(directory) / "template")
        for seed in range(first, first + count):
            began = time.monotonic()
            with tempfile.TemporaryDirectory(dir=directory) as own, \
                    CoreWorld(seed, Path(own), args.bitcoind.resolve(), args.signer.resolve(), template) as world:
                try:
                    end = honest(world)
                except Exception as error:
                    failed += 1
                    print(f"FAIL: swap {seed}: {type(error).__name__}: {error}\n{world.story()}", flush=True)
                    continue
            ends[end] = ends.get(end, 0) + 1
            print(f"swap {seed}: {end} in {time.monotonic() - began:.1f} s", flush=True)
    for end, number in sorted(ends.items(), key=lambda item: -item[1]):
        print(f"{number:6} {end}")
    sys.exit(failed > 0)


if __name__ == "__main__":
    main()
