"""A random world for the vault that holds a light client: its relayer's decisions against the contract.

The contract runs in an executor, where no call gets more than 2 million gas. `vault_evidence.light_relayer` decides
from a node that lags now and then. Meanwhile a miner keeps a branch with a forged refund of the deposit and shows it
whenever it leads, Settlement pauses, and strangers relay what they like. The forger may be paid only if the miner's
branch had kept up with the public chain for the contract's whole delay, less the time that the relayer needs to answer.
In the end the miner gives up, and the owner is paid for the public chain's own refund. A seed always leads to the same
world.

    python3 -B -m tests.light_vault_world <work>/zeno-exec-next <work>/sdk/examples/btc_vault_light

`<work>` is the directory in which `contract-light-client/check.sh` has built the contract.
"""

import argparse
from pathlib import Path
from random import Random

from tests.spv_vault_world import OWNER, RELAYER, STRANGER, Branch, Fixture, Vault, end
from vault_evidence.light_relayer import FINAL, HEAD, Action, Client, Missing, Rules, decide, shared
from vault_evidence.spv_evidence import final_evidence

# The contract's rules on regtest. A refund waits for so many blocks and for the delay.
RULES = Rules(depth=20, patience=10, steps=4, margin=3)
DELAY, REFUND_DEPTH, KEPT = 60, 7, 8
# A block comes every ten minutes.
BLOCK = 60
INPUT_GAS = 2_000_000
# The contract's errors for headers that the client has already, and for a block that is not deep enough.
NOTHING_NEW, TOO_EARLY = 6, 7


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


class World:
    def __init__(self, seed, program, directory):
        self.random, self.fixture = Random(seed), Fixture()
        self.vault = LightVault(program, directory)
        self.vault.expect(self.fixture)
        # The miner's share of the public chain's hashrate, the relayer's interval, and how long a call of its takes to
        # arrive.
        self.share = self.random.choice([0.2, 0.35, 0.5, 0.9])
        self.interval, self.latency = self.random.choice([3, 6]), self.random.randint(1, 2)
        self.public, self.private = Branch(self.fixture.blocks[:]), None
        self.lag, self.seen, self.pause, self.sent, self.due = 0, 8, 0, None, 0
        self.gas, self.pauses, self.forged, self.behind = [], 0, False, 0
        # The client's clock whenever the relayer's node had a heavier chain than the miner.
        self.ahead = []
        self.longest, self.running, self.mining = 0, 0, True
        self.story = []
        # Whether the client held each refund's block, and whether deep enough for long enough.
        self.refunds = []

    @property
    def now(self):
        return self.vault.momentum

    def note(self, text):
        self.story.append(f"{self.now}: {text}")

    def call(self, sender, method, arguments=b"", proof=None, **more):
        receipt = self.vault.call(sender, method, arguments, proof, **more)
        self.note(f"{method} {receipt['status']} {receipt['abortCode']} with {receipt['gasUsed']} gas")
        return receipt

    def register(self):
        fixture, chain = self.fixture, self.public
        first = Node(chain, 8)
        action = Action("follow", "", 0, chain.block(0).hash, tuple(map(first.header, range(1, 9))))
        assert self.call(STRANGER, "relay", action.arguments)["status"] == "SUCCESS"
        for _ in range(4):
            self.vault.momentum += 10
            assert self.call(STRANGER, "tick")["status"] == "SUCCESS"
        terms = bytes(4) + OWNER + fixture.raw("recipient") + fixture.raw("output_key") + fixture.raw("refund_key")
        proof = final_evidence(4, chain.headers(4, 4), fixture.parts("admit")[1])
        receipt = self.call(OWNER, "register", terms, proof, deposit=int(fixture["payout_sats"]))
        assert receipt["status"] == "SUCCESS", receipt

    def refund(self, chain):
        """The refund that a chain holds, proven as the contract asks for it now, if the contract follows that chain."""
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
        self.lag = random.choice([0, 0, 0, 1, 2]) if random.random() < 0.05 else self.lag
        self.seen = max(self.seen, self.public.tip - self.lag)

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
                # The relayer sees the public chain lead in its next round, and hands it over from the fork on.
                needs = self.interval + self.latency * (2 + (branch.tip - height + 8) // RULES.steps)
                late = [client.clock - clock for clock in self.ahead if needs < client.clock - clock < DELAY]
                self.note(f"the forger is paid at {client.clock}")
                assert not late, f"The public chain led {late[-1]} Momentums before, and the relayer needs {needs}"

    def read(self, ask):
        """An answer about the client, whose values are read as it needs them."""
        values = {HEAD: self.vault.leaf(HEAD)}
        while True:
            try:
                return ask(Client(values))
            except Missing as missing:
                values[missing.key] = self.vault.leaf(missing.key)

    def relay(self):
        """A call of the relayer's arrives, or a round of its begins."""
        if self.sent is not None and self.now >= self.due:
            action, self.sent = self.sent, None
            receipt = self.call(RELAYER, action.method, action.arguments)
            self.gas.append(receipt["gasUsed"])
            late = receipt["status"] == "REVERT" and receipt["abortCode"] == NOTHING_NEW
            # A stranger may have been first with the same blocks.
            assert receipt["status"] == "SUCCESS" or late, receipt
        if self.sent is None and self.now >= self.due:
            node = Node(self.public, self.seen)
            action = self.read(lambda client: decide(client, node, RULES, self.now))
            if action.method:
                self.note(f"the relayer decides to {action.kind}: {action.reason}")
                self.sent, self.due = action, self.now + self.latency
            else:
                assert action.kind in ("wait", "behind"), action
                # It looks again after its interval, or when the clock needs an input.
                due = self.now + self.interval
                self.due = max(self.now + 1, min(due, action.wake_at or due))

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
            self.ahead.append(client.clock + min(self.now - client.last, RULES.patience))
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
        """While Settlement runs, the contract follows a chain with less work than the node's for no longer than the
        relayer needs, and its clock never stands."""
        client = self.vault.client()
        self.running += 1
        assert self.running <= RULES.patience or self.now - client.last <= RULES.patience, "The client's clock stands"
        if self.seen > client.tip.height + RULES.steps:
            self.behind += 1
            self.longest = max(self.longest, self.behind)
            # A backlog after a pause goes in pieces.
            backlog = (self.public.tip - client.tip.height) // RULES.steps + 8
            assert self.behind <= self.interval + (self.latency + 1) * (3 + backlog), f"{self.behind} Momentums behind"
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
        refund = self.fixture.refunds[0]
        self.public.refund = (self.public.tip + 1, refund)
        self.public.mine(refund[0])
        for _ in range(3_000):
            self.step(attack=False)
            receipt = None
            if self.vault.client().tip.height >= self.public.refund[0] and self.now % 20 == 0:
                receipt = self.refund(self.public)
            if receipt and receipt["status"] == "SUCCESS":
                assert len(receipt["outbox"]) == 1, receipt
                return
        raise AssertionError("The owner was never paid")

    def close(self):
        end(self.vault.process)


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
        print(f"LIGHT world {seed}: a miner with {world.share}, {world.pauses} pauses, {world.public.tip} blocks, "
              f"the {'forger' if world.forged else 'owner'} was paid, {len(world.gas)} calls of the relayer with "
              f"{sum(world.gas) / 1e6 / days:.0f} M gas a day and {max(world.gas) / 1e6:.2f} M at most, "
              f"behind for {world.longest} Momentums at most, {len(world.refunds)} refunds asked for, "
              f"{sum(held and not settled for held, settled in world.refunds)} too early", flush=True)


if __name__ == "__main__":
    main()
