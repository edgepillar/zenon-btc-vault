"""A random world for the vault that holds a light client: its relayer's decisions against the contract.

The contract runs in an executor, where no call gets more than 2 million gas. `vault_evidence.light_relayer` decides
from a node that lags now and then, and from a proven state that can lie some minutes behind. The relayer goes on as
soon as a call is out, as `light-relayer.ts` does, and remembers what it has sent. In some worlds another relayer helps,
which now and then is down. Meanwhile a miner keeps a branch with a forged refund of the deposit and shows it
whenever it leads, Settlement pauses, and strangers relay what they like. The forger may be paid only if, during the
contract's whole delay, the public chain never led for longer than the relayer needs to answer. In the end the miner
gives up, and the owner is paid for the public chain's own refund, which now and then lies in a block with a long
coinbase. `vault_evidence.light_owner` decides when the deposit and the owner's refund go out, and the contract has to
take them then. A seed always leads to the same world.

    python3 -B -m tests.light_vault_world <work>/zeno-exec-next <work>/sdk/examples/btc_vault_light

`<work>` is the directory in which `contract-light-client/check.sh` has built the contract.
"""

import argparse
from collections import deque
from pathlib import Path
from random import Random
from types import SimpleNamespace

from tests.spv_vault_world import OWNER, RELAYER, SECOND, STRANGER, Branch, Fixture, Vault, end
from vault_evidence import light_owner
from vault_evidence.light_relayer import FINAL, HEAD, Action, Client, Missing, Rules, begin, decide, shared
from vault_evidence.spv_evidence import final_evidence, hash256

# The contract's rules on regtest. A refund waits for so many blocks and for the delay.
RULES = Rules(depth=20, patience=10, steps=4, margin=3)
DELAY, REFUND_DEPTH, KEPT = 60, 7, 8
# A block comes every ten minutes.
BLOCK = 60
INPUT_GAS = 2_000_000
# After so many Momentums beside the state's delay a block that the client does not show counts as not sent.
LOST = 60
# The contract's error for a block that is not deep enough.
TOO_EARLY = 7


class LightVault(Vault):
    module = "btc_vault_light"

    def __init__(self, program, directory):
        super().__init__(program, directory)
        self.plasma_limit = INPUT_GAS
        self.send("buyStorage", OWNER, bytes=1 << 20)

    def client(self):
        return Client({HEAD: self.leaf(HEAD)})


class Node:
    """The relayer's node, which has the public chain up to a height."""

    def __init__(self, chain, height):
        self.chain, self.height = chain, min(height, chain.tip)

    def hash(self, height):
        return self.chain.block(height).hash

    def header(self, height):
        return self.chain.block(height).header


class Shown:
    """What the proven state shows: a vault in an executor of its own, which gets every call some Momentums later."""

    def __init__(self, program, directory, fixture, late):
        self.late, self.waiting = late, deque()
        self.vault = LightVault(program, directory)
        self.vault.expect(fixture)

    def call(self, momentum, *call):
        self.waiting.append((momentum, call))

    def leaf(self, key, now):
        while self.waiting and self.waiting[0][0] <= now - self.late:
            self.vault.momentum, (sender, method, arguments, proof, more) = self.waiting.popleft()
            self.vault.call(sender, method, arguments, proof, **more)
        return self.vault.leaf(key)


class Relayer:
    """The loop of `light-relayer.ts`, with a node and an account of its own. Settlement takes a call some Momentums
    after it went out, and the relayer sees what it did once the proven state shows it."""

    def __init__(self, world, account, interval, latency):
        self.world, self.account, self.interval, self.latency = world, account, interval, latency
        self.lag, self.seen, self.up, self.gas = 0, 8, True, []
        self.flying = deque()
        self.start()

    def start(self):
        """A new process knows nothing of what the last one has sent."""
        self.sent, self.last, self.due = None, 0, 0

    def look(self):
        """What its node has. The node falls behind now and then."""
        random = self.world.random
        self.lag = random.choice([0, 0, 0, 1, 2]) if random.random() < 0.05 else self.lag
        self.seen = max(self.seen, self.world.public.tip - self.lag)

    def run(self):
        world, now = self.world, self.world.now
        while self.flying and self.flying[0][0] <= now:
            action = self.flying.popleft()[1]
            receipt = world.call(self.account, action.method, action.arguments)
            self.gas.append(receipt["gasUsed"])
            # Also if somebody else was first with the same blocks.
            assert receipt["status"] == "SUCCESS", receipt
        if not self.up or now < self.due:
            return
        if self.sent is not None and now > self.sent[2] + LOST + world.late:
            self.sent = None
        node, sent = Node(world.public, self.seen), None if self.sent is None else self.sent[:2]
        if world.leaf(HEAD, proven=True) is None:
            action = begin(RULES, now, self.last)
        else:
            action = world.read(lambda client: decide(client, node, RULES, now, sent, self.last), proven=True)
        if action.method:
            world.note(f"the relayer decides to {action.kind}: {action.reason}")
            self.flying.append((now + self.latency, action))
            self.last, self.due = now, now + 1
            if action.headers:
                self.sent = action.height + len(action.headers), hash256(action.headers[-1]), now
        else:
            assert action.kind in ("wait", "behind"), action
            # It looks again after its interval, or when the clock needs an input.
            due = now + self.interval
            self.due = max(now + 1, min(due, action.wake_at or due))


def lengthened(refund, length):
    """A refund in a block whose coinbase has so many bytes: the block's Merkle root, the refund's witness proof without
    the coinbase, and the coinbase."""
    _, witness, _ = refund
    # The index, the depth, both branches and the reserved value come first.
    at = 5 + 64 * witness[4] + 32
    end = at + 2 + int.from_bytes(witness[at:at + 2], "big")
    coinbase = bytearray(witness[at + 2:end])
    # One more output, before the lock time.
    coinbase[4 + 1 + 36 + 1 + coinbase[41] + 4] += 1
    rest = length - len(coinbase) - 8
    size = (b"\xfd" + (rest - 3).to_bytes(2, "little") if rest - 3 < 1 << 16 else
            b"\xfe" + (rest - 5).to_bytes(4, "little"))
    coinbase[-4:-4] = bytes(8) + size + b"\x51" * (rest - len(size))
    assert len(coinbase) == length
    root = hash256(coinbase)
    for sibling in range(5, 5 + 32 * witness[4], 32):
        root = hash256(root + witness[sibling:sibling + 32])
    return root, witness[:at] + bytes(2) + witness[end:], bytes(coinbase)


class OwnerNode(Node):
    """The owner's node, whose chain has one transaction of the owner's, its proof, and its block's coinbase if that is
    long."""

    def __init__(self, chain, height, proof, coinbase=b""):
        super().__init__(chain, chain.tip)
        self.place, self.proof, self.coinbase = height, proof, coinbase

    def find(self, _):
        return (self.place, None, self.coinbase) if self.place <= self.height else None

    def prove(self, _, root, witness, apart=False):
        """The headers go up to a block whose hash the client has."""
        assert apart == bool(self.coinbase)
        top = self.place if self.place >= root else min(root, -(-self.place // KEPT) * KEPT)
        return final_evidence(top, self.chain.headers(self.place, top), self.proof)


class World:
    def __init__(self, seed, program, directory):
        self.random, self.fixture = Random(seed), Fixture()
        self.vault = LightVault(program, directory)
        self.vault.expect(self.fixture)
        # The miner's share of the public chain's hashrate, how far the proven state lies behind, the relayer's
        # interval, and how long a call of its takes to arrive.
        self.share, self.late = self.random.choice([0.2, 0.35, 0.5, 0.9]), self.random.choice([0, 0, 6, 40])
        self.shown = Shown(program, directory, self.fixture, self.late) if self.late else None
        self.public, self.private = Branch(self.fixture.blocks[:]), None
        self.relayer = Relayer(self, RELAYER, self.random.choice([3, 6]), self.random.randint(1, 2))
        # The guarantee rests on the one relayer that is always up.
        self.helper = Relayer(self, SECOND, 4, 1) if self.random.random() < 0.3 else None
        self.pause, self.pauses, self.forged, self.behind = 0, 0, False, 0
        # For how long the contract has followed a lighter chain than the node's, and what is enough for the relayer.
        self.astray, self.enough = 0, 0
        # The client's clock whenever the relayer's node had a heavier chain than the miner, and when that lead began.
        self.ahead, self.led = [], None
        self.longest, self.running, self.mining = 0, 0, True
        self.story = []
        # Whether the client held each refund's block, and whether deep enough for long enough.
        self.refunds = []
        # How many pieces of a long coinbase went before the owner's refund.
        self.pieces = 0

    @property
    def now(self):
        return self.vault.momentum

    def note(self, text):
        self.story.append(f"{self.now}: {text}")

    @property
    def seen(self):
        return self.relayer.seen

    def call(self, sender, method, arguments=b"", proof=None, **more):
        receipt = self.vault.call(sender, method, arguments, proof, **more)
        if self.shown is not None:
            self.shown.call(self.now, sender, method, arguments, proof, more)
        self.note(f"{method} {receipt['status']} {receipt['abortCode']} with {receipt['gasUsed']} gas")
        return receipt

    def register(self):
        fixture, chain = self.fixture, self.public
        first = Node(chain, 8)
        action = Action("follow", "", 0, chain.block(0).hash, tuple(map(first.header, range(1, 9))))
        assert self.call(STRANGER, "relay", action.arguments)["status"] == "SUCCESS"
        terms = bytes(4) + OWNER + fixture.raw("recipient") + fixture.raw("output_key") + fixture.raw("refund_key")
        node = OwnerNode(chain, 4, fixture.parts("admit")[1])
        # The owner's decision says when, and the contract has to take the deposit then.
        paid = SimpleNamespace(paid_by=lambda _: True)
        while True:
            step = self.read(lambda client: light_owner.deposit(client, None, node, paid, self.vault.txid, self.now,
                                                                2 * RULES.patience))
            if step.step == "register":
                break
            assert step.step == "wait" and step.wake_at > self.now, step
            self.vault.momentum += 1
            if self.now % RULES.patience == 0:
                assert self.call(STRANGER, "tick")["status"] == "SUCCESS"
        receipt = self.call(OWNER, "register", terms, step.evidence, deposit=int(fixture["payout_sats"]))
        assert receipt["status"] == "SUCCESS", receipt

    def refund(self, chain, spare=False):
        """The refund that a chain holds, proven as the contract asks for it now, if the contract follows that chain.
        With `spare` only while the contract does not pay it yet."""
        height, (_, witness, _) = chain.refund
        client = self.vault.client()
        top = height
        if height < client.root.height:
            top = min(client.root.height, -(-height // KEPT) * KEPT)
        if top > client.tip.height:
            return None
        proof = final_evidence(top, chain.headers(height, top), height.to_bytes(4, "big") + witness)
        # The contract pays exactly when the client in its storage, read here, holds the block deep enough for long
        # enough.
        held, deep = self.read(lambda client: (client.hash_at(height) == chain.block(height).hash,
                                               client.deep_for(height, REFUND_DEPTH)))
        settled = deep == FINAL or deep is not None and deep >= DELAY
        if spare and held and settled:
            return None
        receipt = self.call(OWNER, "refund", self.vault.txid + bytes(4), proof)
        self.refunds.append((held, settled))
        assert (receipt["status"] == "SUCCESS") == (held and settled), (held, deep, receipt)
        if held and not settled:
            assert receipt["abortCode"] == TOO_EARLY, receipt
        return receipt

    def blocks(self):
        """What the miners find in one Momentum."""
        random = self.random
        if random.random() < 1 / BLOCK:
            self.public.mine(random.randbytes(32))
        if self.private is None:
            # A new branch starts from the public tip, with the forged refund in its first block.
            self.private = self.public.fork(self.public.tip)
            self.private.next = self.random.choice(self.fixture.refunds)
        if self.mining and random.random() < self.share / BLOCK:
            if self.private.next is not None:
                self.private.refund = (self.private.tip + 1, self.private.next)
                self.private.mine(self.private.next[0])
                self.private.next = None
            else:
                self.private.mine(random.randbytes(32))
        if self.private.tip < self.public.tip - 6:
            self.private = None
        for relayer in filter(None, (self.relayer, self.helper)):
            relayer.look()

    def attack(self):
        """The miner shows the branch whenever it leads, and the forger tries it."""
        client, branch = self.vault.client(), self.private
        if branch is None or branch.refund is None:
            return
        node = Node(branch, branch.tip)
        if branch.tip > client.tip.height and node.hash(client.root.height) == client.root.hash:
            place = self.read(lambda client: shared(client, node))
            headers = tuple(map(node.header, range(place.height + 1, branch.tip + 1)))[:RULES.steps]
            self.call(STRANGER, "relay", Action("follow", "", place.height, place.hash, headers).arguments)
        height = branch.refund[0]
        client = self.vault.client()
        if branch.holds(client.tip.hash, client.tip.height) and client.tip.height >= height + REFUND_DEPTH - 1:
            receipt = self.refund(branch)
            if receipt and receipt["status"] == "SUCCESS":
                self.forged = True
                # The relayer sees the public chain lead in its next round, and hands it over from the fork on. It can
                # do nothing about a lead that ends before.
                needs = self.late + self.relayer.interval + self.relayer.latency * (
                    2 + (branch.tip - height + 8) // RULES.steps)
                late = [(client.clock - clock, clock - led) for clock, led in self.ahead
                        if client.clock - clock < DELAY and clock - led > needs]
                self.note(f"the forger is paid at {client.clock}")
                assert not late, (f"The public chain led {late[-1][0]} Momentums before, for {late[-1][1]}, and the "
                                  f"relayer needs {needs}")

    def leaf(self, key, proven=False):
        """A value of the vault's storage, now or as the proven state has it."""
        return self.shown.leaf(key, self.now) if proven and self.shown is not None else self.vault.leaf(key)

    def read(self, ask, proven=False):
        """An answer about the client, whose values are read as it needs them."""
        values = {HEAD: self.leaf(HEAD, proven)}
        while True:
            try:
                return ask(Client(values))
            except Missing as missing:
                values[missing.key] = self.leaf(missing.key, proven)

    def relay(self):
        """The relayers' calls arrive, and their rounds begin."""
        if self.helper is not None:
            if self.random.random() < (1 / 300 if self.helper.up else 1 / 100):
                self.helper.up = not self.helper.up
                self.note(f"the second relayer is {'up' if self.helper.up else 'down'}")
                self.helper.start()
            self.helper.run()
        self.relayer.run()

    def stranger(self):
        """Blocks that the client has, or that follow nothing it has, or nonsense."""
        random = self.random
        chain = random.choice([self.public, self.private or self.public])
        height = random.randint(max(0, chain.tip - 30), chain.tip)
        parent = chain.block(height).hash if random.random() < 0.7 else random.randbytes(32)
        headers = tuple(block.header for block in chain.blocks[height + 1:height + 4])
        arguments = Action("follow", "", height, parent, headers).arguments
        if random.random() < 0.3:
            arguments = arguments[:-20] + random.randbytes(20)
        self.call(STRANGER, "relay", arguments)

    def step(self, attack=True):
        """One Momentum."""
        random = self.random
        self.vault.momentum += 1
        self.blocks()
        if self.pause:
            self.pause -= 1
        elif attack and random.random() < 1 / 900:
            self.pause, self.pauses = random.randint(20, 200), self.pauses + 1
            self.note(f"Settlement pauses for {self.pause}")
        client = self.vault.client()
        if self.private is None or self.seen > self.private.tip:
            # The clock moves by the client's patience at most until the next input.
            clock = client.clock + min(self.now - client.last, RULES.patience)
            self.led = clock if self.led is None else self.led
            self.ahead.append((clock, self.led))
        else:
            self.led = None
        if self.pause:
            self.running = 0
            return
        self.relay()
        if attack and not self.forged:
            if random.random() < 0.02:
                self.stranger()
            self.attack()
        self.check()

    def check(self):
        """While Settlement runs, the contract stays on another chain than the node's, if that has more work, for no
        longer than the relayer needs, and it falls no further behind. Its clock never stands."""
        client = self.vault.client()
        self.running += 1
        if self.seen > client.tip.height and not self.public.holds(client.tip.hash, client.tip.height):
            if self.astray == 0:
                place = self.read(lambda client: shared(client, Node(self.public, self.seen)))
                pieces = 1 + (self.seen - place.height) // RULES.steps
                self.enough = self.late + self.relayer.interval + (self.relayer.latency + 1) * (2 + pieces)
            self.astray += 1
            assert self.astray <= self.enough, f"{self.astray} Momentums on a lighter chain"
        else:
            self.astray = 0
        assert self.running <= RULES.patience or self.now - client.last <= RULES.patience, "The client's clock stands"
        if self.seen > client.tip.height + RULES.steps:
            self.behind += 1
            self.longest = max(self.longest, self.behind)
            # A backlog after a pause goes in pieces.
            backlog = (self.public.tip - client.tip.height) // RULES.steps + 8
            allowed = self.late + self.relayer.interval + (self.relayer.latency + 1) * (3 + backlog)
            assert self.behind <= allowed, f"{self.behind} Momentums behind"
        else:
            self.behind = 0

    def play(self, momentums):
        self.register()
        for _ in range(momentums):
            self.step()
            if self.forged:
                break
        if self.forged:
            return
        # The miner gives up, and the public chain confirms the owner's refund.
        self.pause, self.mining = 0, False
        refund, coinbase = self.fixture.refunds[0], b""
        length = self.random.choice([None, 5_000, 70_000, 200_000])
        if length is not None:
            root, witness, coinbase = lengthened(refund, length)
            refund = root, witness, None
        self.public.refund = (self.public.tip + 1, refund)
        self.public.mine(refund[0])
        height, (_, witness, _) = self.public.refund
        for _ in range(3_000):
            self.step(attack=False)
            if not coinbase and self.vault.client().tip.height >= height and self.now % 20 == 0:
                self.refund(self.public, spare=True)
            # The owner's decision says when, and the contract has to pay then.
            node = OwnerNode(self.public, height, height.to_bytes(4, "big") + witness, coinbase)
            held = light_owner.Vault.read(self.vault.leaf(light_owner.vault_key(self.vault.txid, 0)))
            step = self.read(lambda client: light_owner.refund(client, held, node, OWNER, [refund[0]], self.now))
            if step.step == "refund":
                receipt = self.call(OWNER, "refund", self.vault.txid + bytes(4), step.evidence)
                assert receipt["status"] == "SUCCESS" and len(receipt["outbox"]) == 1, receipt
                return
            if step.step == "coinbase":
                place = self.vault.txid + bytes(4) + step.at.to_bytes(4, "big")
                receipt = self.call(OWNER, "coinbase", place, step.evidence)
                assert receipt["status"] == "SUCCESS", receipt
                self.pieces += 1
                continue
            assert step.step == "wait", step
        raise AssertionError("The owner was never paid")

    def close(self):
        end(self.vault.process)
        if self.shown is not None:
            end(self.shown.vault.process)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("program", type=Path, help="an executor that check.sh builds")
    parser.add_argument("contract", type=Path, help="the directory with the contract's artifacts")
    parser.add_argument("--worlds", type=int, default=4)
    parser.add_argument("--first", type=int, default=1, help="the number of the first world")
    parser.add_argument("--momentums", type=int, default=6_000, help="how long the miner tries")
    args = parser.parse_args()
    for seed in range(args.first, args.first + args.worlds):
        world = World(seed, args.program, args.contract)
        try:
            world.play(args.momentums)
        except AssertionError as error:
            print("\n".join(world.story[-40:]))
            raise SystemExit(f"seed {seed}, a miner with {world.share} of the hashrate: {error}")
        finally:
            world.close()
        days = world.now / 8_640
        # An input for every few Momentums, as regtest's patience asks for, and not one in each.
        assert sum(world.relayer.gas) < 1_300e6 * days + 20e6, "The relayer sends more than it has to"
        gas, helper = world.relayer.gas, world.helper
        print(f"LIGHT world {seed}: a miner with {world.share}, a state {world.late} Momentums behind, "
              f"{world.pauses} pauses, {world.public.tip} blocks, "
              f"the {'forger' if world.forged else 'owner'} was paid, {len(gas)} calls of the relayer with "
              f"{sum(gas) / 1e6 / days:.0f} M gas a day and {max(gas) / 1e6:.2f} M at most, "
              f"{0 if helper is None else len(helper.gas)} calls of another, "
              f"behind for {world.longest} Momentums at most, {len(world.refunds)} refunds asked for, "
              f"{sum(held and not settled for held, settled in world.refunds)} too early, "
              f"{world.pieces} pieces of a coinbase", flush=True)


if __name__ == "__main__":
    main()
