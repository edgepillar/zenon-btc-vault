"""Mainnet's own blocks against the vault that holds a light client, with the configuration that its page gives.

The relayer's own loop hands the contract each block when its header says. It finds the client four days behind. Later
it is down for five weeks and for two days, then Settlement takes no calls for two weeks, the longest that it can be
closed at a stretch, and then the domain's executor is down. The contract runs in an executor, where no call gets more
than 2 million gas, and has the storage quota that the page asks for. The relayer's operator has to hear of what goes
wrong and of nothing else.

In a second run the client is three weeks behind, and the vault has storage for a third of these blocks only. The
relayer has gas enough, so it has to wait for storage and may not send what does not fit.

    python3 -B -m tests.light_vault_history <work>/zeno-exec-next <work>/sdk/examples/btc_vault_light <headers> \\
        <first height> [--budget <gas for a day>]

`<work>` is the directory in which `contract-light-client/check.sh` has built the contract with these headers.
"""

import argparse
from collections import deque
from pathlib import Path
from random import Random

from tests.light_vault_world import HEAD, INPUT_GAS, Domain, LightVault, Relayer, followed, mainnet_rules
from tests.spv_vault_history import Recorded, shown_configuration
from tests.spv_vault_world import MOMENTUM, RELAYER
from vault_evidence.light_relayer import LEVEL

DAY = 86_400 // MOMENTUM
# For the room, for the blocks above the root, and for the kept hashes of two months. And what holds some 1,200 blocks.
STORAGE, LITTLE = 650_000 + 180_000 + 105_000, 250_000


class MainnetVault(LightVault):
    module = "btc_vault_light_mainnet"


class Documented(Relayer):
    """A relayer with the configuration of the page. Its proven state lies two minutes behind."""

    def __init__(self, world, config):
        super().__init__(world, RELAYER, config["intervalMs"] // (1_000 * MOMENTUM), 2,
                         followed(mainnet_rules(), config["margin"]))
        self.config, self.limit = config, int(config["plasmaLimit"])
        self.seen, self.heard = world.public.tip, []

    @property
    def options(self):
        config = self.config
        return {"intervalMs": config["intervalMs"], "storageAlert": 1,
                "budget": {"limit": config["budget"]["gasPerDay"], "windowMs": 86_400_000, "spent": []}}

    def answer(self, op, **asked):
        if op == "alert":
            self.heard.append((self.world.now, asked["state"], asked["key"]))
        return (yield from super().answer(op, **asked))


class History(Domain):
    """A world that starts when the network has the chain up to its tip."""

    def __init__(self, program, directory, chain, config, storage=STORAGE):
        self.public, start = chain, chain.time(chain.tip)
        super().__init__(lambda: MainnetVault(program, directory, storage=storage, start=start), 12)
        self.random, self.pause, self.start = Random(1), 0, start
        self.relayer = Documented(self, config)
        self.used = deque()

    def step(self):
        """One Momentum. A block arrives when its header says, but not before its parent."""
        self.vault.momentum += 1
        chain, time = self.public, self.start + MOMENTUM * self.now
        while chain.tip < chain.last and chain.time(chain.tip + 1) <= time:
            chain.tip += 1
        self.relayer.seen = chain.tip
        before = len(self.relayer.gas)
        self.relayer.run()
        self.used.extend((self.now, gas) for gas in self.relayer.gas[before:])
        while self.used and self.used[0][0] <= self.now - DAY:
            self.used.popleft()

    @property
    def closed(self):
        """What Settlement says of the domain while its status is paused, without an end."""
        return {"reason": "a pause"} if self.pause else None

    def client(self):
        return self.read(lambda client: client)


def play(world, blocks, name, alerts, up=True, within=DAY // 6, opens_again=True):
    """Goes on until the network has so many more blocks. With `up` the relayer runs and Settlement takes its calls.
    Then the client has to be level with the network `within` so many Momentums, its clock may not stand meanwhile, and
    in the end the vault has to take deposits, if it `opens_again`. The operator has to hear of `alerts` and of nothing
    else."""
    relayer, public, end = world.relayer, world.public, world.public.tip + blocks
    assert end <= public.last, "Expected more headers"
    began, spent, calls, most, stood = world.now, sum(relayer.gas), len(relayer.gas), 0, 0
    level = opens = None
    while public.tip < end:
        world.step()
        most = max(most, sum(gas for _, gas in world.used))
        if up and world.now % 6 == 0 and world.leaf(HEAD) is not None:
            client = world.client()
            if level is None and public.tip - client.tip.height <= 3:
                level = world.now - began
            if opens is None and level is not None and client.room >= LEVEL * relayer.rules.room:
                opens = world.now - began
            if world.now - began > relayer.rules.patience:
                stood = max(stood, world.now - client.last)
    client, days = world.client(), (world.now - began) / DAY
    heard, relayer.heard = [f"{state} {key}" for _, state, key in relayer.heard], []
    calls = len(relayer.gas) - calls
    print(f"LIGHT history, {name}: {days:.1f} days, {calls} calls with "
          f"{(sum(relayer.gas) - spent) / 1e6 / days:.0f} M gas a day and "
          f"{most / 1e6:.0f} M in one at most, {public.tip - client.tip.height} blocks behind at the end, "
          + (f"level after {level} Momentums and open for deposits after {opens}, {stood} without an input at most, "
             if up else "") +
          f"the root {client.tip.height - client.root.height} blocks deep, "
          f"{int.from_bytes(world.vault.leaf(0x00, 0x05)[8:], 'big') / 1e3:.0f} KB of storage with room for "
          f"{client.room // LEVEL} more blocks, "
          f"alerts: {', '.join(heard) or 'none'}, at most {max(relayer.gas) / 1e6:.2f} M gas a call", flush=True)
    assert heard == alerts, (heard, alerts)
    # The clock needs a call an hour. What waits for an executor holds each block once.
    assert not world.outage or calls <= blocks / relayer.rules.steps + 24 * days, "The relayer sends blocks again"
    if up:
        assert level is not None and level < within, f"The client is not level with the network after {within}"
        assert stood <= relayer.rules.patience, "The client's clock has stood"
        assert (client.room >= LEVEL * relayer.rules.room) == opens_again, "Whether the vault takes deposits"


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("program", type=Path, help="an executor that check.sh builds")
    parser.add_argument("contract", type=Path, help="the directory with the contract's artifacts")
    parser.add_argument("headers", type=Path, help="mainnet's headers, 80 bytes each")
    parser.add_argument("first", type=int, help="the height of the first header")
    parser.add_argument("--budget", type=int, help="the relayer's gas for a day, instead of the page's")
    args = parser.parse_args()
    config = shown_configuration("contract-light-client/README.md")
    if args.budget is not None:
        config["budget"]["gasPerDay"] = args.budget
    root, headers = args.first + 1_844, args.headers.read_bytes()

    def world_from(behind, *more):
        chain = Recorded(headers, args.first, root, 12_500)
        chain.tip = root + behind
        return History(args.program, args.contract, chain, *more)

    # The relayer comes when the root is as deep as it has to be.
    world = world_from(mainnet_rules()["client"]["depth"], config)
    relayer = world.relayer
    assert relayer.limit == INPUT_GAS
    try:
        relayer.start()
        play(world, 600, "from four days behind", [])
        relayer.stop()
        play(world, 5_000, "five weeks without the relayer", [], up=False)
        relayer.start()
        # A day's gas is good for some 2,500 blocks, and then the root has to make room.
        play(world, 1_000, "after it is back", ["raised budget", "cleared budget"], within=2 * DAY)
        relayer.stop()
        play(world, 300, "two days without the relayer", [], up=False)
        relayer.start()
        play(world, 600, "after it is back", [])
        world.pause = True
        play(world, 2_016, "two weeks in which Settlement takes no calls", ["raised paused"], up=False)
        world.pause = False
        play(world, 900, "after the two weeks", ["cleared paused"])
        world.stop()
        play(world, 600, "four days without the domain's executor", ["raised unsettled"], up=False)
        world.resume()
        play(world, 300, "after the executor is back", ["cleared unsettled"])
    finally:
        relayer.stop()
        world.close()
    world = world_from(3_000, {**config, "budget": {"gasPerDay": 5 * 10**9}}, LITTLE)
    try:
        world.relayer.start()
        play(world, 300, "from three weeks behind with little storage", [], within=3 * DAY // 2, opens_again=False)
    finally:
        world.relayer.stop()
        world.close()


if __name__ == "__main__":
    main()
