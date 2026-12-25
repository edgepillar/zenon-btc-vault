"""A random world for the vault that holds a light client: its relayer's decisions against the contract.

The contract runs in an executor, where no call gets more than 2 million gas. `vault_evidence.light_relayer` decides
from a node that lags now and then, and from a proven state that can lie some minutes behind. The loop around it is the
relayer's own, `light-relayer.ts` in a process of Node.js, which is killed and started again now and then. In some
worlds another relayer helps, which now and then is down. Meanwhile a miner keeps a branch with a forged refund of the
deposit and shows it whenever it leads, Settlement pauses, and strangers relay what they like. The forger may be paid
only if, during the contract's whole delay, the public chain never led for longer than the relayer needs to answer. In
the end the miner gives up, and the owner is paid for the public chain's own refund, which now and then lies in a block
with a long coinbase. `vault_evidence.light_owner` decides when the deposit and the owner's refund go out, and the
contract has to take them then. A seed always leads to the same world.

    python3 -B -m tests.light_vault_world <work>/zeno-exec-next <work>/sdk/examples/btc_vault_light

`<work>` is the directory in which `contract-light-client/check.sh` has built the contract.
"""

import argparse
from collections import deque
from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
from random import Random
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import patch

from tests.spv_vault_world import (
    MOMENTUM, OWNER, RELAYER, SECOND, STRANGER, Branch, Fixture, Vault, end)
from regtest import RegtestError
from vault_evidence import light_owner, light_relayer
from vault_evidence.light_relayer import FINAL, HEAD, Action, Client, Missing, Rules, shared
from vault_evidence.spv_evidence import final_evidence, hash256

# The contract's rules on regtest. A refund waits for so many blocks and for the delay.
LOOP = Path(__file__).with_name("light_relayer_loop.mjs")
RULES = Rules(depth=20, patience=10, steps=4, margin=3)
DELAY, REFUND_DEPTH, KEPT = 60, 7, 8
# A block comes every ten minutes.
BLOCK = 60
INPUT_GAS = 2_000_000
# After so many Momentums beside the state's delay a block that the client does not show counts as not sent.
LOST = 60
# The contract's errors for headers on a block that it does not know, and for a block that is not deep enough.
UNKNOWN_PARENT, TOO_EARLY = 2, 7


class LightVault(Vault):
    module = "btc_vault_light"

    def __init__(self, program, directory):
        super().__init__(program, directory)
        self.plasma_limit = INPUT_GAS
        self.send("buyStorage", OWNER, bytes=1 << 20)

    def client(self):
        return Client({HEAD: self.leaf(HEAD)})

    def call(self, *call, limit=INPUT_GAS, **more):
        self.plasma_limit = limit
        return super().call(*call, **more)


class Node:
    """The relayer's node, which has the public chain up to a height."""

    def __init__(self, chain, height):
        self.chain, self.height = chain, min(height, chain.tip)

    def hash(self, height):
        return self.chain.block(height).hash

    def header(self, height):
        return self.chain.block(height).header

    def call(self, method, *params):
        """What Bitcoin Core's RPC answers to the relayer's decision."""
        if method == "getblockcount":
            return self.height
        if method == "getblockhash":
            return self.hash(params[0])[::-1].hex()
        assert method == "getblockheader", method
        height = self.chain.height_of(bytes.fromhex(params[0])[::-1])
        if params[1:] == (False,):
            return self.header(height).hex()
        return {"chainwork": f"{self.chain.work(height):064x}"}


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
    """An operator's relayer: `light-relayer.ts` in one process after another, with a node and an account of its own.
    Settlement takes a call some Momentums after it went out, and the process hears what became of it once the proven
    state shows it."""

    def __init__(self, world, account, interval, latency):
        self.world, self.account, self.interval, self.latency = world, account, interval, latency
        self.lag, self.seen, self.gas, self.alerts = 0, 8, [], set()
        self.flying, self.sent, self.process = deque(), 0, None
        # Some operators give a call so little gas that a full piece does not always fit. A tick does, and a block right
        # after one.
        self.limit, self.lost = world.random.choice([INPUT_GAS, INPUT_GAS, 1_300_000]), 0

    def start(self):
        options = {"intervalMs": 1_000 * MOMENTUM * self.interval, "lost": LOST + self.world.late,
                   "budget": {"limit": 10**12, "windowMs": 86_400_000, "spent": []}}
        self.process = subprocess.Popen(["node", "--no-warnings", str(LOOP), json.dumps(options)],
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        # What this process has sent, what it has not heard of yet, and the time up to which it has run, in seconds.
        self.own, self.untold = set(), deque()
        self.steps, self.time = self.answers(self.process), MOMENTUM * self.world.now

    def stop(self):
        """It dies at any moment. A call that it has sent still arrives."""
        if self.process is not None:
            process, self.process = self.process, None
            end(process)

    def look(self):
        """What its node has. The node falls behind now and then."""
        random = self.world.random
        self.lag = random.choice([0, 0, 0, 1, 2]) if random.random() < 0.05 else self.lag
        self.seen = max(self.seen, self.world.public.tip - self.lag)

    def run(self):
        """One Momentum."""
        world, now = self.world, self.world.now
        while self.flying and self.flying[0][0] <= now and not world.pause:
            _, number, method, arguments = self.flying.popleft()
            receipt = world.call(self.account, method, arguments, limit=self.limit)
            self.gas.append(receipt["gasUsed"])
            if receipt["status"] != "SUCCESS":
                # A piece that needs too much gas, or one after it, whose parent the client then does not know.
                self.lost += 1
                assert self.limit < INPUT_GAS, receipt
                assert receipt["status"] == "OUT_OF_GAS" or receipt["abortCode"] == UNKNOWN_PARENT, receipt
            if number in self.own:
                self.untold.append((now + world.late, {"id": number, **{key: receipt[key] for key in (
                    "status", "abortCode", "gasUsed")}}))
        while self.process is not None and self.time < MOMENTUM * (now + 1):
            self.time = max(self.time, MOMENTUM * now) + next(self.steps)

    def answers(self, process):
        """Answers the questions of one process, and yields the seconds that each answer takes."""
        while True:
            line = process.stdout.readline()
            assert line, "the relayer's loop ended"
            asked = json.loads(line)
            try:
                answer = {"value": (yield from self.answer(**asked))}
            except RegtestError as error:
                answer = {"error": str(error)}
            # The process first has to know the number of a call.
            shown = []
            while asked["op"] != "submit" and self.untold and self.untold[0][0] <= self.world.now:
                shown.append(self.untold.popleft()[1])
            process.stdin.write(json.dumps({**answer, "now": round(1_000 * self.time), "shown": shown}) + "\n")
            process.stdin.flush()

    def answer(self, op, **asked):
        world = self.world
        if op == "open":
            yield 1
            return world.now
        if op == "read":
            value = world.leaf(bytes.fromhex(asked["key"]), proven=True)
            return None if value is None else value.hex()
        if op == "decide":
            yield 1
            return self.decide(**asked)
        if op == "submit":
            if world.pause:
                raise RegtestError("Settlement takes no calls")
            arguments = b""
            if asked["method"] == "relay":
                parent, records = bytes.fromhex(asked["parent"]), bytes.fromhex(asked["records"])
                arguments = asked["height"].to_bytes(4, "big") + parent + len(records).to_bytes(4, "big") + records
            self.sent += 1
            number = self.sent
            self.own.add(number)
            self.flying.append((world.now + self.latency, number, asked["method"], arguments))
            while any(call[1] == number for call in self.flying):
                yield MOMENTUM
            return number
        if op == "sleep":
            yield asked["ms"] / 1_000
        else:
            assert op == "alert", op
            self.alerts.add(asked["key"])
            world.note(f"alert {asked['state']} {asked['key']}: {asked['message'][:90]}")
        return None

    def decide(self, values, momentum, last, sent=None, cap=None):
        """`main` of the relayer's decision, as `light-relayer-service.ts` calls it."""
        arguments = ["light_relayer", "--rpc-port", "0", "--cookie", "-", "decide", "--depth", RULES.depth,
                     "--patience", RULES.patience, "--steps", RULES.steps, "--margin", RULES.margin, "--last", last]
        arguments += [] if sent is None else ["--sent", *sent]
        arguments += [] if cap is None else ["--cap", cap]
        asked = StringIO(json.dumps({"momentum": momentum, "values": values}))
        node = Node(self.world.public, self.seen)
        with patch.object(sys, "argv", list(map(str, arguments))), patch.object(sys, "stdin", asked), \
                patch.object(light_relayer, "BitcoinRPC", lambda *_: node), redirect_stdout(StringIO()) as printed:
            light_relayer.main()
        answer = json.loads(printed.getvalue())
        if answer.get("method"):
            self.world.note(f"the relayer decides to {answer['kind']}: {answer['reason']}")
        return answer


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
        self.pause, self.pauses, self.forged = 0, 0, False
        # For how long the contract has been off the node's chain, by how, and what is enough for the relayer.
        self.off = {}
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
                needs = self.needed(client, branch.tip - height + 8)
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
            running = self.helper.process is not None
            if self.random.random() < (1 / 300 if running else 1 / 100):
                self.note(f"the second relayer is {'down' if running else 'up'}")
                (self.helper.stop if running else self.helper.start)()
            self.helper.run()
        if self.relayer.process is None or self.random.random() < 1 / 1_000:
            self.note("the relayer starts")
            self.relayer.stop()
            self.relayer.start()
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
            # A long one leaves the relayer many pieces to hand over.
            self.pause = random.randint(20, 200) if random.random() < 0.7 else random.randint(600, 1_800)
            self.pauses += 1
            self.note(f"Settlement pauses for {self.pause}")
        client = self.vault.client()
        if self.private is None or self.seen > self.private.tip:
            # The clock moves by the client's patience at most until the next input.
            clock = client.clock + min(self.now - client.last, RULES.patience)
            self.led = clock if self.led is None else self.led
            self.ahead.append((clock, self.led))
        else:
            self.led = None
        self.relay()
        if self.pause:
            self.running = 0
            return
        if attack and not self.forged:
            if random.random() < 0.02:
                self.stranger()
            self.attack()
        self.check()

    def needed(self, client, blocks):
        """How many Momentums the relayer needs at most to hand over so many blocks."""
        relayer = self.relayer
        look, piece = self.late + relayer.interval, relayer.latency + 1
        if relayer.limit == INPUT_GAS:
            return look + piece * (3 + blocks // RULES.steps)
        # It has to hear of what did not fit, and then sends smaller pieces, and first the ticks that the root needs.
        steps = max(0, client.tip.height - client.root.height - RULES.depth)
        return 5 * look + piece * (8 + 2 * blocks + steps)

    def check(self):
        """While Settlement runs, the contract is on a lighter chain than the node's, or more than an input's blocks
        behind, for no longer than the relayer needs. Its clock never stands."""
        client = self.vault.client()
        self.running += 1
        # Either way it takes the relayer one piece after another.
        for name, off in (("on a lighter chain", not self.public.holds(client.tip.hash, client.tip.height) and
                           self.seen > client.tip.height),
                          ("behind", self.seen > client.tip.height + RULES.steps)):
            if not off:
                self.off.pop(name, None)
                continue
            if name not in self.off:
                place = self.read(lambda client: shared(client, Node(self.public, self.seen)))
                self.off[name] = 0, self.needed(client, self.seen - place.height)
            momentums, enough = self.off[name]
            assert momentums < enough, f"{momentums + 1} Momentums {name}"
            self.off[name] = momentums + 1, enough
            self.longest = max(self.longest, momentums + 1)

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
        for relayer in filter(None, (self.relayer, self.helper)):
            relayer.stop()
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
        # Nothing else than a pause or a private branch asks for its operator.
        assert world.relayer.alerts <= {"behind", *["failed"] * bool(world.pauses)}, world.relayer.alerts
        days = world.now / 8_640
        # An input for every few Momentums, as regtest's patience asks for, and not one in each.
        assert sum(world.relayer.gas) < 1_300e6 * days + 20e6, "The relayer sends more than it has to"
        gas, helper = world.relayer.gas, world.helper
        print(f"LIGHT world {seed}: a miner with {world.share}, a state {world.late} Momentums behind, "
              f"{world.pauses} pauses, {world.public.tip} blocks, "
              f"the {'forger' if world.forged else 'owner'} was paid, {len(gas)} calls of the relayer with "
              f"{sum(gas) / 1e6 / days:.0f} M gas a day and {max(gas) / 1e6:.2f} M at most, {world.relayer.lost} of them lost, "
              f"{0 if helper is None else len(helper.gas)} calls of another, "
              f"off the node's chain for {world.longest} Momentums at most, {len(world.refunds)} refunds asked for, "
              f"{sum(held and not settled for held, settled in world.refunds)} too early, "
              f"{world.pieces} pieces of a coinbase", flush=True)


if __name__ == "__main__":
    main()
