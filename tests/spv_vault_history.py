"""Mainnet's own blocks against the SPV vault and its standing relayer, with the parameters of a mainnet deployment.

The random worlds and the fixtures run on regtest, where the difficulty never changes. Here the contract starts at a
real checkpoint, `spv-relayer.ts` shows it the blocks that followed, each when its header says, and the checkpoint has
to follow through every change of the difficulty. What it stores is compared with the headers.

    python3 -B -m tests.spv_vault_history --start <height> [--depth <blocks>] [--delay <Momentums>] \
        [--life <Momentums>] [--page] [--second <Momentums>] <work> <headers> <first height> \
        <refresh>:<blocks>[:<pause>]...

With `--page` the vault has the parameters, and the relayer the budget, that `spv-operating.md` gives for mainnet. The
budget then has to last for all of the relayer's calls, and the checkpoint has to be in step two days after a pause.

In a run with a pause Settlement takes no calls for that many blocks, from the 100th after the first move on. A week
has about 1,008, which is more than the regtest fixture's vault takes in one call but less than this deployment's.

`<work>` is the directory in which `contract-spv/check.sh` has built the vault. The module of this run takes the place
of that one. The file holds whole headers from the first block of a difficulty period on, and `start` is the height of
the checkpoint that the deployment pins.
"""

import argparse
from itertools import accumulate, count
import json
from pathlib import Path
import re
from struct import pack
import subprocess

from tests.spv_vault_world import KEPT, MOMENTUM, RELAYER, SECOND, Node, Relayed, Relayer, Vault
from vault_evidence.mainnet_headers import PERIOD, target
from vault_evidence.spv_evidence import COMPACT_HEADER_SIZE, REGTEST, Header, Parameters
from vault_evidence.spv_relayer import block_work

VAULT = Path(__file__).parents[1] / "research/zeno-multi-asset-vault"
ANCESTORS = 10
# The most bytes of a payload that Settlement takes in one send. It asks a price for each byte of a longer one.
ONE_SEND = 8_192


class Recorded:
    """A stretch of mainnet's chain, of which the network has the blocks up to `tip` by now. A node counts the work from
    the genesis block, but only differences matter here, so it is counted from the first header."""

    def __init__(self, data, first, start, blocks):
        data = data[:80 * (start + blocks - first + 1)]
        self.first, self.start, self.tip = first, start, start
        self.blocks = [Header(data[at:at + 80]) for at in range(0, len(data), 80)]
        self.works = list(accumulate(block_work(block.header) for block in self.blocks))
        self.heights = {block.hash: height for height, block in enumerate(self.blocks, first)}
        self.by_work = dict(zip(self.works, count(first)))
        self.last = first + len(self.blocks) - 1

    def block(self, height):
        return self.blocks[height - self.first]

    def height_of(self, block_hash):
        return self.heights[block_hash]

    def work(self, height):
        return self.works[height - self.first]

    def height_with(self, work):
        return self.by_work[work]

    def field(self, height, offset):
        return int.from_bytes(self.block(height).header[offset:offset + 4], "little")

    def time(self, height):
        return self.field(height, 68)

    def bits(self, height):
        return self.field(height, 72)

    def changes(self, first, last):
        """The heights at which the difficulty changes."""
        return [height for height in range(-(-first // PERIOD) * PERIOD, last + 1, PERIOD)
                if self.bits(height) != self.bits(height - 1)]


def shown_configuration(page):
    """The relayer's configuration on a page of the documentation, the only one with a budget."""
    shown = map(json.loads, re.findall(r"```json\n(.*?)```", (VAULT / page).read_text(encoding="utf-8"), re.S))
    config, = (config for config in shown if "budget" in config)
    return config


def deploy(work, chain, parameters):
    """Builds the contract with mainnet's rules, the deployment's parameters and the chain's checkpoint, which the
    verifier derives from headers."""
    pinned = work / "pinned-headers.bin"
    pinned.write_bytes(b"".join(block.header for block in chain.blocks))
    constants = subprocess.run(
        ["cargo", "run", "--quiet", "--locked", "--manifest-path", str(VAULT / "vault-spv/Cargo.toml"),
         "--target-dir", str(work / "pin"), "--example", "checkpoint_pin", "--", str(pinned), str(chain.first),
         f"{chain.work(chain.start):064x}"],
        # The SDK names the toolchain.
        cwd=work / "sdk", check=True, stdout=subprocess.PIPE, text=True).stdout.splitlines()
    directory = work / "sdk/examples/multi_asset_vault_spv"
    source = (VAULT / "contract-spv/src/lib.rs").read_text(encoding="utf-8")
    named = [f"pub const MAX_HEADERS: u32 = {parameters.most};",
             f"const CHECKPOINT_DEPTH: u32 = {parameters.depth};",
             f"pub const CHECKPOINT_DELAY: u64 = {parameters.delay};",
             f"pub const PROPOSAL_LIFE: u64 = {parameters.life};"]
    for constant in [*constants, *named]:
        name = constant.split(":")[0]
        source, places = re.subn(rf"^{name}: .*?;$", lambda _: constant, source, flags=re.M | re.S)
        assert places == 1, f"{name} has {places} places in the contract"
    (directory / "src/lib.rs").write_text(source, encoding="utf-8")
    subprocess.run(["target/debug/cargo-zeno", "build"], cwd=work / "sdk", check=True)
    return directory


class History(Relayed):
    def __init__(self, seed, program, directory, chain, parameters, interval, refresh, pause=0, standby=None,
                 budget=None):
        vault = Vault(program, directory, chain.start, chain.time(chain.start), parameters.most)
        super().__init__(seed, vault, chain, chain.start, parameters)
        accounts = [RELAYER] if standby is None else [RELAYER, SECOND]
        self.relayers = [Relayer(self, account, [Node(self), Node(self)], interval, refresh, storage_alert=2_000)
                         for account in accounts]
        self.relayers[-1].standby = standby or None
        if budget is not None:
            for relayer in self.relayers:
                relayer.budget = {"limit": budget, "windowMs": 86_400_000, "spent": []}
        # The checkpoint's moves, the successful calls, and when each call went out, with its gas and with its bytes if
        # Settlement took them in chunks.
        self.moves, self.checked, self.presented, self.spent, self.chunked = 0, chain.start, [], [], []
        # When a pause ended, and how long the checkpoint then took to lie as close to the tip as a full move allows.
        self.pause, self.ended, self.recovered = pause, None, None
        self.at(0, self.next_block)

    def next_block(self):
        """A header's time can be before its parent's, but no block arrives before its parent."""
        if self.now:
            self.public.tip += 1
        # Settlement takes no calls from the 100th block on after the first move, for as many blocks as the pause lasts.
        first = self.public.start + self.parameters.depth + 100
        self.paused = first <= self.public.tip < first + self.pause
        if self.pause and self.public.tip == first + self.pause:
            self.ended = self.now
        if self.public.tip < self.public.last:
            arrival = self.public.time(self.public.tip + 1) - self.public.time(self.public.start)
            self.at(max(1, arrival - self.now), self.next_block)
        # One of each relayer's nodes hears of some blocks late.
        for relayer in self.relayers:
            relayer.nodes[1].lag = self.random.choice([0, 0, 0, 1, 2])

    def alerted(self, relayer, key, state):
        if (key, state) == ("storage", "raised"):
            # One hash stays for each 48 blocks, so the operator has to buy storage quota every other month.
            self.at(3_600 * self.random.uniform(0, 12), self.buy)

    def call(self, sender, method, arguments=b"", proof=None):
        base = self.read["checkpoint"]
        receipt = super().call(sender, method, arguments, proof)
        if receipt is None:
            return None
        self.spent.append((self.now, receipt["gasUsed"]))
        self.chunked.append((self.now, len(proof) if len(proof) > ONE_SEND else 0))
        blocks = int.from_bytes(proof[:2], "big")
        assert len(proof) == 2 + blocks * COMPACT_HEADER_SIZE
        crosses = bool(self.public.changes(base + 1, base + blocks))
        if receipt["status"] == "SUCCESS":
            self.presented.append((method, blocks, crosses, receipt["gasUsed"]))
        return receipt

    def check(self):
        """What the vault stores of its checkpoint is what the headers say."""
        height, chain = self.read["checkpoint"], self.public
        if height == self.checked:
            return
        self.moves, self.checked = self.moves + 1, height
        if self.ended is not None and self.recovered is None and chain.tip - height <= self.parameters.depth + KEPT:
            self.recovered = self.now - self.ended
        times = [chain.time(height - back) for back in range(ANCESTORS, -1, -1)]
        moved = int.from_bytes(self.vault.leaf(0x12)[20:24], "big")
        fields = pack(">8I", height, chain.bits(height), times[-1], chain.time(height - height % PERIOD),
                      sorted(times)[ANCESTORS // 2], moved, *times[-3:-1])
        assert self.vault.leaf(0x12) == fields, f"the checkpoint {height} has other fields"
        assert self.vault.leaf(0x1f) == pack(">7I", *times[1:-3]), f"the checkpoint {height} has other ancestors"
        work = chain.work(height).to_bytes(32, "big")
        assert self.vault.leaf(0x11) == work, f"the checkpoint {height} has other work"
        for kept in {height, max(height // KEPT * KEPT, chain.start)} - {chain.start}:
            stored = self.vault.leaf(0x1a, kept.to_bytes(4, "big"))
            assert stored == chain.block(kept).hash, f"the vault has another block {kept}"

    def play(self):
        try:
            for relayer in self.relayers:
                relayer.start()
            while self.public.tip < self.public.last:
                self.step()
            self.catch_up()
        finally:
            self.end()


def busiest_day(used):
    """The most gas, or the most bytes, in any 24 hours."""
    return max(sum(each for when, each in used[at:] if when < start + 86_400) for at, (start, _) in enumerate(used))


def report(history):
    chain, end = history.public, history.read["checkpoint"]
    calls = [call for relayer in history.relayers for call in history.calls[relayer.account]]
    days = (chain.time(chain.last) - chain.time(chain.start)) / 86_400
    changes = {height: f"{target(chain.bits(height - 1)) / target(chain.bits(height)) - 1:+.1%}"
               for height in chain.changes(chain.start + 1, end)}
    print(f"MAINNET blocks {chain.start} to {chain.last} in {days:.1f} days, depth {history.parameters.depth}, "
          f"delay {history.parameters.delay}, refresh {history.relayers[0].refresh}, a pause of {history.pause} "
          f"blocks: checkpoint {end} after {history.moves} moves, {len(calls)} calls with "
          f"{sum(gas for *_, gas in calls) / 1e6 / days:.0f} M gas a day and "
          f"{busiest_day(history.spent) / 1e6:.0f} M on the busiest, up to "
          f"{max(blocks for _, blocks, _, _ in history.presented)} headers and "
          f"{max(gas for *_, gas in history.presented) / 1e6:.0f} M gas in one, "
          f"{sum(size for _, size in history.chunked) / 1e3 / days:.0f} KB a day in chunks and "
          f"{busiest_day(history.chunked) / 1e3:.0f} KB on the busiest, changes {changes}")
    if history.pause:
        print(f"MAINNET the checkpoint is in step {history.recovered / 86_400:.1f} days after the pause", flush=True)
    late = [gas for _, status, gas in calls if status != "SUCCESS"]
    for second in history.relayers[1:]:
        print(f"MAINNET a second relayer stood by for {second.standby or 0} Momentums and made "
              f"{len(history.calls[second.account])} of the calls; {len(late)} came too late, with "
              f"{sum(late) / 1e6 / days:.0f} M gas a day", flush=True)
    if len(history.relayers) == 1 or history.relayers[1].standby:
        assert not late, "a call came too late, although no other relayer should have made it"
    alike = {}
    for method, blocks, crosses, gas in history.presented:
        alike.setdefault((method, blocks), {False: [], True: []})[crosses].append(gas)
    for (method, blocks), gas in sorted(alike.items()):
        if gas[False] and gas[True]:
            print(f"GAS {method} with {blocks} headers of mainnet: {max(gas[False])} at most, "
                  f"{max(gas[True])} across a change", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("work", type=Path, help="the work directory of check.sh")
    parser.add_argument("headers", type=Path, help="a file of mainnet headers, 80 bytes each")
    parser.add_argument("first", type=int, help="the height of the first header, which starts a difficulty period")
    parser.add_argument("--start", type=int, required=True, help="the height of the pinned checkpoint")
    parser.add_argument("--interval", type=int, default=600, help="the relayer's interval in seconds")
    for name in ("depth", "delay", "life"):
        parser.add_argument(f"--{name}", type=int, default=getattr(REGTEST, name), help=f"the deployment's {name}")
    parser.add_argument("--page", action="store_true",
                        help="take the parameters and the relayer's budget from the page for operators")
    parser.add_argument("--second", type=int, metavar="STANDBY",
                        help="a second relayer runs too, and leaves its calls to the first for so many Momentums")
    parser.add_argument("runs", nargs="+", metavar="refresh:blocks[:pause]",
                        help="the relayer's refresh interval in blocks, how many blocks it follows, and for how many "
                        "of them Settlement takes no calls")
    args = parser.parse_args()
    runs = [tuple(map(int, run.split(":"))) for run in args.runs]
    data, work = args.headers.read_bytes(), args.work.resolve()
    parameters, budget = Parameters(1_700, args.depth, args.delay, args.life), None
    if args.page:
        config = shown_configuration("spv-operating.md")
        named, budget = config["vault"]["parameters"], config["budget"]["gasPerDay"]
        parameters = Parameters(named["maxHeaders"], named["depth"], named["delay"], named["life"])
        assert all(refresh == config["refresh"] for refresh, *_ in runs), "The page has another refresh interval"
    directory = deploy(work, Recorded(data, args.first, args.start, 0), parameters)
    for refresh, blocks, *pause in runs:
        history = History(1, work / "zeno-exec", directory, Recorded(data, args.first, args.start, blocks),
                          parameters, args.interval, refresh, *pause or [0], args.second, budget)
        try:
            history.play()
        except AssertionError as error:
            print("\n".join(history.story[-30:]))
            raise SystemExit(f"refresh {refresh}, block {history.public.tip}: {error}")
        if args.page:
            short = [alert for relayer in history.relayers for alert in relayer.alerts if alert[2] == "budget"]
            assert not short, f"The page's budget does not last: {short[:4]}"
            assert not history.pause or history.recovered is not None and history.recovered <= 2 * 86_400, \
                "The checkpoint is not in step two days after the pause"
        report(history)


if __name__ == "__main__":
    main()
