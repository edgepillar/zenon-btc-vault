"""A random world for the vault that holds a light client: its relayer's decisions against the contract.

The contract runs in an executor, where no call gets more than 2 million gas. `vault_evidence.light_relayer` decides
from a node that lags now and then, and from a proven state that can lie some minutes behind. The loop around it is the
relayer's own, `light-relayer.ts` in a process of Node.js, which is killed and started again now and then. In some
worlds another relayer helps, which now and then is down. Meanwhile a miner keeps a branch with a forged refund of the
deposit and shows it whenever it leads, Settlement pauses, and strangers relay what they like. In half of the worlds
another branch takes the place of the node's last blocks now and then, also in the middle of a relayer's decision. Where
the state lies behind, the domain's executor is down now and then, and Settlement alone takes the calls. In half of the
worlds a day's gas is soon spent, and an answer to the miner's branch must not wait for more. The forger may be paid
only if, during the contract's whole delay, the public chain never led for longer than the relayer needs to answer. In
the end the miner gives up, and the owner is paid for the public chain's own refund, which now and then lies in a block
with a long coinbase. Only if the client's root has followed the miner's branch by then, the forger is paid after all.
The deposit and the owner's refund go out from the loop of the owner's programs, in a process as well, as
`vault_evidence.light_owner` decides, and the contract has to take them then. A seed always leads to the same world.

    python3 -B -m tests.light_vault_world <work>/zeno-exec-next <work>/sdk/examples/btc_vault_light

`<work>` is the directory in which `contract-light-client/check.sh` has built the contract.
"""

import argparse
from bisect import bisect_right
from collections import Counter, deque
from contextlib import redirect_stdout
from dataclasses import asdict, dataclass
from io import StringIO
import json
from pathlib import Path
from random import Random
import re
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import patch

from tests.spv_vault_world import (
    MOMENTUM, OWNER, RELAYER, SECOND, STRANGER, ZNN, Branch, Fixture, Vault, end)
from regtest import RegtestError
from vault_evidence import light_owner, light_relayer, light_rules
from vault_evidence.light_relayer import FILL, FINAL, HEAD, Action, Client, Missing, Rules, shared
from vault_evidence.light_status import survey
from vault_evidence.spv_evidence import final_evidence, hash256


# What Zeno gives an input at most.
INPUT_GAS = 2_000_000


@dataclass(frozen=True)
class Sizes:
    """What the contract's module fixes, and a world that fits it."""
    rules: Rules
    # What a refund waits for.
    refund: light_owner.Settled
    # The miner's shares of the public chain's hashrate, for how many Momentums the miner tries, and for how many the
    # owner waits after that without a pause.
    shares: tuple
    tries: int
    waits: int
    # The most gas that the relayer uses in a day, and what it gives a call. With regtest's sizes some operators give so
    # little that a full piece does not always fit. A tick does, and a block right after one.
    gas: int
    # What a day may cost: as the page says, or so little that it is spent again and again.
    budgets: tuple
    limits: tuple = (INPUT_GAS,)
    # How many times longer and rarer than on regtest pauses and outages are, and how much rarer programs start again.
    scale: int = 1


# The fixture's, in contract-light-client/src/regtest.rs.
REGTEST = Sizes(Rules(depth=20, delay=60, patience=10, steps=4, margin=3, room=96), light_owner.REFUND,
                (0.2, 0.35, 0.5, 0.9), 6_000, 3_000, 1_300 * 10**6, (10**12, 10**12, 200 * 10**6, 500 * 10**6),
                (INPUT_GAS, INPUT_GAS, 1_400_000))
# Every how many blocks above its root the client keeps a hash once the root has passed.
KEPT = 8
# A block comes every ten minutes.
BLOCK = 60
# After so many Momentums without a receipt a program gives up on it.
RECEIPT = 60
# The contract's errors for evidence from another chain, for headers on a block that it does not know, and for a block
# that is not deep enough.
BITCOIN, UNKNOWN_PARENT, TOO_EARLY = 1, 2, 7


CONTRACT = Path(__file__).parents[1] / "research/zeno-multi-asset-vault/contract-light-client"
FIXTURE, PAGE = CONTRACT / "fixture.txt", CONTRACT / "README.md"
# What the vault takes with a deposit in ZNN, and where the contract's storage quota lies.
FEE, QUOTA = 100_000_000, bytes([0, 5])
# What the client's head, the root's hash and a deposit's record count besides the room for blocks.
BESIDE = 344 + 96 + 260


def mainnet_rules():
    """What the module's build writes for the programs."""
    return light_rules.read((CONTRACT / "src/mainnet.rs").read_text(encoding="utf-8"))


def followed(rules, margin):
    """The rules by which a relayer decides."""
    client = {name: rules["client"][name] for name in ("depth", "delay", "patience", "steps")}
    return Rules(**client, margin=margin, room=rules["room"])


def documented():
    """Mainnet's sizes, and the margin that the page gives. A branch has to lead for a day there, so the miner is
    stronger."""
    shown = [json.loads(text) for text in re.findall(r"```json\n(.*?)```", PAGE.read_text(encoding="utf-8"), re.S)]
    margin, budget = next((config["margin"], config["budget"]["gasPerDay"]) for config in shown if "margin" in config)
    rules = mainnet_rules()
    # The world has one size for both.
    assert rules["funding"] == rules["refund"], rules
    return Sizes(followed(rules, margin), light_owner.Settled(**rules["refund"]),
                 (0.5, 0.9, 1.0, 1.2), 60_000, 20_000, 150 * 10**6, (budget, budget, 15 * 10**6, 40 * 10**6), scale=10)


class LightVault(Vault):
    module = "btc_vault_light"

    def __init__(self, program, directory, storage=1 << 20, **more):
        self.storage = storage
        super().__init__(program, directory, **more)
        self.plasma_limit = INPUT_GAS

    def client(self):
        return Client({HEAD: self.leaf(HEAD)})

    def call(self, *call, limit=INPUT_GAS, **more):
        self.plasma_limit = limit
        return super().call(*call, **more)


class Public(Branch):
    """The chain that the nodes follow. They also know the blocks that a heavier branch has dropped."""

    def __init__(self, blocks):
        super().__init__(blocks)
        self.dropped = {}

    def turn(self, depth, roots):
        """A heavier branch takes the place of the last blocks. One of its own blocks has the refund that they had."""
        height, blocks = self.tip - depth, self.blocks[self.tip - depth + 1:]
        self.dropped.update({block.hash[::-1].hex(): (height + 1 + at, block) for at, block in enumerate(blocks)})
        del self.blocks[height + 1:]
        refund, self.refund = (None, self.refund) if self.refund is None or self.refund[0] <= height else (
            self.refund[1], None)
        for number in range(depth + 1):
            if refund is not None and number == depth - 1:
                self.refund = self.tip + 1, refund
                self.mine(refund[0])
            else:
                self.mine(next(roots))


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
        if method == "getblockchaininfo":
            return {"warnings": []}
        assert method == "getblockheader", method
        height = self.chain.height_of(bytes.fromhex(params[0])[::-1])
        if params[1:] == (False,):
            return self.header(height).hex()
        return {"chainwork": f"{self.chain.work(height):064x}"}


class Shown:
    """What the proven state shows: a vault in an executor of its own, which gets every call some Momentums later."""

    def __init__(self, vault, late):
        self.vault, self.late, self.waiting = vault, late, deque()
        # Since when the domain's executor is down. Settlement goes on to take calls.
        self.down = None

    def edge(self, now):
        """The Momentum up to which the state holds the calls."""
        return (now if self.down is None else self.down) - self.late

    def call(self, momentum, *call):
        self.waiting.append((momentum, call))

    def leaf(self, key, now):
        while self.waiting and self.waiting[0][0] <= self.edge(now):
            self.vault.momentum, (sender, method, arguments, proof, more) = self.waiting.popleft()
            self.vault.call(sender, method, arguments, proof, **more)
        return self.vault.leaf(key)


class Domain:
    """A vault, and what its proven state shows. `vault` makes one, and the second gets every call `late` Momentums
    later."""

    # How often another branch has taken the place of the public chain's last blocks, and how many seconds a program waits
    # for the state or for a decision.
    turns, slow = 0, 1

    def __init__(self, vault, late):
        self.vault, self.late, self.story = vault(), late, []
        self.shown = Shown(vault(), late) if late else None
        # The Momentum of each call that Settlement has taken, and each account's last one, counted from 1.
        self.taken, self.newest = [], {}
        # Whether the domain's executor is down.
        self.outage = 0

    @property
    def now(self):
        return self.vault.momentum

    def node(self, height):
        """A relayer's node for one decision, which has the public chain up to a height."""
        return Node(self.public, height)

    def stop(self):
        """The domain's executor goes down. Settlement goes on to take calls, but nobody sees what became of them until
        it is back."""
        self.shown.down, self.outage = self.now, 1
        self.note("the executor is down")

    def resume(self):
        self.shown.down, self.outage = None, 0
        self.note("the executor is back")

    @property
    def edge(self):
        """The Momentum up to which the proven state holds the calls."""
        return self.now if self.shown is None else self.shown.edge(self.now)

    @property
    def inputs(self):
        """How many calls the proven state holds."""
        return bisect_right(self.taken, self.edge)

    def note(self, text):
        self.story.append(f"{self.now}: {text}")

    def call(self, sender, method, arguments=b"", proof=None, **more):
        receipt = self.vault.call(sender, method, arguments, proof, **more)
        self.taken.append(self.now)
        self.newest[sender] = len(self.taken)
        if self.shown is not None:
            self.shown.call(self.now, sender, method, arguments, proof, more)
        self.note(f"{method} {receipt['status']} {receipt['abortCode']} with {receipt['gasUsed']} gas")
        return receipt

    def buy(self, storage):
        """The proven state shows it at once."""
        for vault in (self.vault, *([] if self.shown is None else [self.shown.vault])):
            vault.send("buyStorage", OWNER, bytes=storage)

    @property
    def spare(self):
        """The storage quota that the vault has left, as the proven state has it."""
        quota = self.leaf(QUOTA, proven=True)
        bought, used = (int.from_bytes(part, "big") for part in (quota[:8], quota[8:]))
        return bought - used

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

    def close(self):
        end(self.vault.process)
        if self.shown is not None:
            end(self.shown.vault.process)


class Program:
    """A program of Node.js in one process after another. The world answers its questions, which takes time."""

    def __init__(self, world):
        # How many processes have run in all.
        self.world, self.process, self.starts = world, None, 0

    def begin(self, name, options):
        self.starts += 1
        script = Path(__file__).with_name(f"light_{name}_loop.mjs")
        self.process = subprocess.Popen(["node", "--no-warnings", str(script), json.dumps(options)],
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        # The time up to which it has run, in seconds.
        self.steps, self.time = self.answers(self.process), MOMENTUM * self.world.now

    def stop(self):
        """It dies at any moment. A call that it has sent still arrives."""
        if self.process is not None:
            process, self.process = self.process, None
            end(process)

    def advance(self):
        """Lets it run up to the end of the Momentum."""
        while self.process is not None and self.time < MOMENTUM * (self.world.now + 1):
            took = next(self.steps, None)
            if took is None:
                self.stop()
            else:
                self.time = max(self.time, MOMENTUM * self.world.now) + took

    def answers(self, process):
        """Answers one question after another until the process ends, and yields the seconds that each answer takes."""
        while line := process.stdout.readline():
            asked = json.loads(line)
            if asked["op"] == "log":
                self.log(**asked)
                continue
            try:
                answer = {"value": (yield from self.answer(**asked))}
            except RegtestError as error:
                answer = {"error": str(error)}
            answer = {**answer, "now": round(1_000 * self.time), "shown": self.shown(asked["op"])}
            process.stdin.write(json.dumps(answer) + "\n")
            process.stdin.flush()

    def shown(self, op):
        return []

    def proven(self, key):
        value = self.world.leaf(bytes.fromhex(key), proven=True)
        return None if value is None else value.hex()

    def ask(self, module, arguments, asked, **stands):
        """What `main` of a decision prints, with the world's node in the place of one behind an RPC port."""
        arguments, asked = list(map(str, arguments)), StringIO(json.dumps(asked))
        with patch.object(sys, "argv", arguments), patch.object(sys, "stdin", asked), \
                patch.multiple(module, **stands), redirect_stdout(StringIO()) as printed:
            module.main()
        return json.loads(printed.getvalue())


class Owner(Program):
    """The depositor, whose programs hand the deposit over and get it back."""

    def __init__(self, world, way, node, held, settled):
        super().__init__(world)
        # The decision that the program asks, the depositor's node, and what the decision takes besides the state.
        self.way, self.node, self.held = way, node, {**held, "rules": {
            "kept": KEPT, "settled": asdict(settled), "csvDelay": light_owner.CSV_DELAY, "room": world.sizes.rules.room}}
        self.key = light_owner.vault_key(world.vault.txid, 0).hex()
        self.calls, self.last, self.paid = [], None, False
        # Where the client's root was when the program last decided.
        self.root = None

    def start(self):
        self.begin("owner", {"key": self.key, "intervalMs": 1_000 * MOMENTUM * 3})

    def log(self, op, step, reason):
        self.last = step
        self.world.note(f"the owner's program: {step}, {reason}")

    def answer(self, op, **asked):
        world = self.world
        if op == "open":
            yield 2 * world.slow
            closed = {"closed": world.closed and {**world.closed, "short": False}}
            return {"momentum": world.now, "inputs": world.inputs, "head": self.proven(HEAD.hex()),
                    "record": self.proven(self.key), "spare": world.spare, **closed}
        if op == "newest":
            made = world.newest.get(OWNER)
            return made and {"hash": str(made), "received": True}
        if op == "received":
            return len(world.taken)
        if op == "read":
            return self.proven(asked["key"])
        if op == "decide":
            yield world.slow
            client = world.vault.client()
            self.root, self.tip = client.root.height, client.tip
            return self.ask(light_owner, ["light_owner", "--rpc-port", 0, "--cookie", "-", self.way],
                            {**asked, **self.held}, BitcoinRPC=lambda *_: None, Node=lambda *_: self.node(),
                            agreed=lambda *_: SimpleNamespace(paid_by=lambda _: True, output_key=bytes(32),
                                                              csv_delay=light_owner.CSV_DELAY))
        if op == "wait":
            until = self.time + asked["ms"] / 1_000
            while self.time < until and (asked["at"] is None or world.now < asked["at"]):
                yield min(MOMENTUM, until - self.time)
            return None
        assert op == "submit", op
        yield MOMENTUM * world.random.randint(1, 2)
        if world.pause:
            raise RegtestError("Settlement takes no calls")
        step, txid, more = asked["step"], world.vault.txid + bytes(4), {}
        if step["method"] == "register":
            raw, sats = world.fixture.raw, int(world.fixture["payout_sats"]).to_bytes(8, "big")
            arguments = bytes(4) + sats + OWNER + raw("recipient") + raw("output_key") + raw("refund_key")
            more = {"deposit": int(world.fixture["deposit"]) + FEE}
        elif step["method"] == "authorize":
            sats = int(world.fixture["payout_sats"]).to_bytes(8, "big")
            arguments = txid + ZNN + sats + world.fixture.raw("recipient")
        else:
            arguments = txid + (step["at"].to_bytes(4, "big") if step["method"] == "coinbase" else b"")
        proof = None if step["evidence"] is None else bytes.fromhex(step["evidence"])
        receipt, made = world.call(OWNER, step["method"], arguments, proof, **more), world.now
        number = world.newest[OWNER]
        self.calls.append((step["method"], receipt["status"], receipt["abortCode"]))
        if receipt["status"] != "SUCCESS":
            # The state that it has read lies behind. The client follows another chain now, or its root has passed the
            # proven block on the way. A process that has been killed may have made a call, which none makes again.
            moved = world.vault.client().root.height != self.root and receipt["abortCode"] == BITCOIN
            left = world.turns and world.read(lambda client: client.hash_at(self.tip.height)) != self.tip.hash
            assert world.late or moved or left, receipt
            assert receipt["abortCode"] in (BITCOIN, TOO_EARLY), receipt
        elif step["method"] == "refund":
            assert len(receipt["outbox"]) == 1, receipt
            self.paid = True
        # The program goes on once the proven state holds the call, or once it has waited for that too long.
        while world.edge < made:
            if world.now >= made + world.late + RECEIPT:
                raise RegtestError("Timed out waiting for the receipt")
            yield MOMENTUM
        return {"input": number, **{key: receipt[key] for key in ("status", "abortCode", "gasUsed")}}


class Relayer(Program):
    """An operator's relayer: `light-relayer.ts` in one process after another, with a node and an account of its own.
    Settlement takes a call some Momentums after it went out, and the process hears what became of it once the proven
    state shows it."""

    def __init__(self, world, account, interval, latency, rules, limits=(INPUT_GAS,)):
        super().__init__(world)
        # What the contract's module fixes of its client.
        self.rules = rules
        self.account, self.interval, self.latency = account, interval, latency
        # How often it has raised each alert, and whether it knows that Settlement pauses.
        self.alerts, self.closed = Counter(), None
        self.lag, self.seen, self.gas = 0, 8, []
        # How often the public chain had changed when it began its last decision.
        self.turns = 0
        self.flying, self.sent = deque(), 0
        self.limit, self.lost = world.random.choice(limits), 0
        # When the process started, how many pieces have failed since it did not know what the one before had sent, and
        # of how many failures it has never heard, since the executor was down for too long. What it sent after such a
        # piece fails as well, and that is what it hears of first.
        self.began, self.blind, self.unheard = 0, 0, 0
        # Up to which Momentum the state holds the calls that its decision rests on.
        self.edge = 0
        # What its calls have cost and when, as the program keeps it for the next process.
        self.spent = []

    @property
    def options(self):
        return {"intervalMs": 1_000 * MOMENTUM * self.interval,
                "budget": {"limit": self.world.budget, "windowMs": 86_400_000, "spent": self.spent}}

    def start(self):
        # What this process has sent, and what it has not heard of yet. While the executor is down: the blocks on which
        # it has sent more since it has last heard of a failure.
        self.own, self.untold, self.given, self.began = set(), deque(), set(), self.world.now
        self.begin("relayer", self.options)

    def look(self):
        """What its node has. The node falls behind now and then."""
        random = self.world.random
        self.lag = random.choice([0, 0, 0, 1, 2]) if random.random() < 0.05 else self.lag
        self.seen = max(self.seen, self.world.public.tip - self.lag)

    def run(self):
        """One Momentum."""
        world, now = self.world, self.world.now
        while self.flying and self.flying[0][0] <= now and not world.pause:
            _, number, method, arguments, blind = self.flying.popleft()
            receipt = world.call(self.account, method, arguments, limit=self.limit)
            self.gas.append(receipt["gasUsed"])
            self.spent.append({"at": 1_000 * MOMENTUM * now, "gas": receipt["gasUsed"]})
            if receipt["status"] != "SUCCESS":
                # Another relayer has taken the quota for more room, or the process before this one has.
                if method == "fill" and receipt["status"] == "STORAGE_QUOTA_EXCEEDED":
                    assert world.helper is not None or blind, receipt
                    self.answered(number, receipt)
                    continue
                # A piece that needs too much gas, or one after it, whose parent the client then does not know. Or the
                # root has passed the parent in calls of the process before, which the state did not hold yet. Or the
                # miner's branch has led for the whole delay, which nobody sees while the executor is down, and the
                # call's own Momentum moves the root to it.
                late = receipt["abortCode"] == UNKNOWN_PARENT and world.passing()
                self.lost += 1
                self.blind += blind or late
                assert self.limit < INPUT_GAS or blind or late, receipt
                assert receipt["status"] == "OUT_OF_GAS" or receipt["abortCode"] == UNKNOWN_PARENT, receipt
            self.answered(number, receipt)
        self.advance()

    def answered(self, number, receipt):
        """The process hears of its own calls alone, and not of those of the one before it."""
        if number in self.own:
            self.untold.append((self.world.now, {"id": number, **{key: receipt[key] for key in (
                "status", "abortCode", "gasUsed")}}))

    def shown(self, op):
        """What has become of its calls. The process first has to know the number of one."""
        told, world = [], self.world
        while op != "submit" and self.untold:
            made, end = self.untold[0]
            if made > world.edge:
                if world.now < made + world.late + RECEIPT:
                    break
                self.unheard += end["status"] != "SUCCESS"
                end = {**end, "status": None}
            elif end["status"] != "SUCCESS":
                self.given.clear()
            self.untold.popleft()
            told.append(end)
        return told

    def answer(self, op, **asked):
        world = self.world
        if op == "open":
            yield world.slow
            self.closed, self.edge = world.closed, world.edge
            return {"momentum": world.now, "inputs": world.inputs, "closed": self.closed, "storageLeft": world.spare}
        if op == "read":
            return self.proven(asked["key"])
        if op == "decide":
            yield world.slow
            return self.decide(**asked)
        if op == "submit":
            assert self.closed is None, "The relayer calls although Settlement takes no calls"
            if world.pause:
                raise RegtestError("Settlement takes no calls")
            arguments = b""
            if asked["method"] == "relay":
                parent, records = bytes.fromhex(asked["parent"]), bytes.fromhex(asked["records"])
                arguments = asked["height"].to_bytes(4, "big") + parent + len(records).to_bytes(4, "big") + records
                assert not world.outage or parent not in self.given, f"Block {asked['height'] + 1} goes twice"
                if self.turns == world.turns:
                    self.given.add(parent)
            self.sent += 1
            number = self.sent
            self.own.add(number)
            self.flying.append((world.now + self.latency, number, asked["method"], arguments, self.edge < self.began))
            while any(call[1] == number for call in self.flying):
                yield MOMENTUM
            return {"id": number, "inputs": len(world.taken)}
        if op == "sleep":
            yield asked["ms"] / 1_000
        else:
            assert op == "alert", op
            self.alerts[asked["key"]] += asked["state"] == "raised"
            world.note(f"alert {asked['state']} {asked['key']}: {asked['message'][:90]}")
        return None

    def decide(self, values, momentum, last, filling, sent, cap=None, spare=None, hold=None):
        """`main` of the relayer's decision, as `light-relayer-service.ts` calls it."""
        rules = self.rules
        arguments = ["light_relayer", "--rpc-port", "0", "--cookie", "-", "decide", "--depth", rules.depth,
                     "--delay", rules.delay, "--patience", rules.patience, "--steps", rules.steps, "--margin",
                     rules.margin, "--last", last, "--room", rules.room, "--filling", filling]
        arguments += [] if hold is None else ["--hold", hold]
        arguments += [] if spare is None else ["--spare", spare]
        arguments += [argument for each in sent for argument in ("--sent", *each)]
        arguments += [] if cap is None else ["--cap", cap]
        node, self.turns = self.world.node(self.seen), self.world.turns
        asked = {"momentum": momentum, "values": values}
        answer = self.ask(light_relayer, arguments, asked, BitcoinRPC=lambda *_: node)
        if answer.get("method"):
            self.world.note(f"the relayer decides to {answer['kind']}: {answer['reason']}")
        return answer


class Turning(Node):
    """The node of a relayer's decision, in the middle of which the chain can change."""

    def __init__(self, world, height):
        super().__init__(world.public, height)
        self.world = world

    def call(self, method, *params):
        world = self.world
        if world.between is not None:
            world.between -= 1
            if world.between < 0:
                world.between = None
                world.turn()
        if method == "getblockheader" and params[0] in world.public.dropped:
            height, block = world.public.dropped[params[0]]
            return block.header.hex() if params[1:] == (False,) else {"chainwork": f"{self.chain.work(height):064x}"}
        return super().call(method, *params)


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

    def find(self, txids, spends=None):
        return (txids[0], self.place, None, self.coinbase) if self.place <= self.height else None

    def waiting(self, txid):
        return txid

    def unspent(self, txid, vout):
        return True

    def prove(self, _, height, root, witness, apart=False):
        """The headers go up to a block whose hash the client has."""
        assert apart == bool(self.coinbase)
        top = self.place if self.place >= root else min(root, -(-self.place // KEPT) * KEPT)
        return final_evidence(top, self.chain.headers(self.place, top), self.proof)


class World(Domain):
    def __init__(self, seed, program, directory, sizes=REGTEST):
        self.random, self.fixture, self.sizes, rules = Random(seed), Fixture(FIXTURE), sizes, sizes.rules
        # When the domain's executor is back, if it is down, and how often it was.
        self.executor, self.back, self.outages = Random(f"executor {seed}"), 0, 0
        # The public chain's tip when the executor went down, and until when the relayer may still ask for the blocks
        # since then.
        self.before, self.asks = 0, 0
        # The miner's share of the public chain's hashrate, how far the proven state lies behind, the relayer's
        # interval, and how long a call of its takes to arrive.
        self.share, late = self.random.choice(sizes.shares), self.random.choice([0, 0, 6, 40])
        # Whether the owner allows a payout. None comes, and the refund ends the authorization.
        self.authorizes = seed % 2 == 0
        # In a third of the worlds somebody has used up the storage quota before the first deposit, but for the room for
        # blocks to come. The operator buys a little more now and then.
        self.scarce = seed % 3 == 0
        # In a third of the worlds the programs' machine is slow.
        self.slow = Random(f"pace {seed}").choice([1, 1, 3])
        # The gas that each relayer may use in a day. An answer to the miner's branch never waits for more.
        self.budget = Random(f"budget {seed}").choice(sizes.budgets)
        self.first, self.thrifty = self.budget, self.budget < max(sizes.budgets)
        self.tight = self.thrifty
        storage = rules.most_room + BESIDE if self.scarce else 1 << 20
        super().__init__(lambda: LightVault(program, directory, storage), late)
        self.vault.expect(self.fixture)
        self.public, self.private = Public(self.fixture.blocks[:]), None
        # How often a heavier branch takes the place of the public chain's last blocks, in half of the worlds, and at
        # which question of a relayer's next decision it does.
        self.nature = Random(f"nature {seed}")
        self.turning, self.between = self.nature.choice([0, 1 / 400]), None
        self.relayer = Relayer(self, RELAYER, self.random.choice([3, 6]), self.random.randint(1, 2), rules,
                               sizes.limits)
        # The guarantee rests on the one relayer that is always up.
        self.helper = Relayer(self, SECOND, 4, 1, rules, sizes.limits) if self.random.random() < 0.3 else None
        self.owner, self.pause, self.until, self.pauses, self.forged = None, 0, 0, 0, False
        # For how long the contract has been off the node's chain, by how, and what is enough for the relayer.
        self.off = {}
        # The miner's block with which the relayer's last answer only tied.
        self.tied = None
        # The client's clock whenever the relayer's node had a heavier chain than the miner, and when that lead began.
        self.ahead, self.led = [], None
        self.longest, self.mining = 0, True
        # Whether the client held each refund's block, and whether deep enough for long enough.
        self.refunds = []
        # How many pieces of a long coinbase went before the owner's refund.
        self.pieces = 0
        # For how many Momentums without a pause the owner has waited for the deposit.
        self.waited = 0
        # How often somebody outside has seen each finding, or that all is well.
        self.watched = Counter()

    @property
    def seen(self):
        return self.relayer.seen

    @property
    def closed(self):
        """What Settlement says of the domain in a pause."""
        return {"reason": "a pause", "until": self.until} if self.pause else None

    def register(self):
        fixture, chain, rules = self.fixture, self.public, self.sizes.rules
        while self.vault.leaf(HEAD) is None or self.vault.client().room < rules.most_room:
            assert self.call(STRANGER, "fill")["status"] == "SUCCESS"
        first = Node(chain, 8)
        action = Action("follow", "", 0, chain.block(0).hash, tuple(map(first.header, range(1, 9))))
        assert self.call(STRANGER, "relay", action.arguments)["status"] == "SUCCESS"
        node = OwnerNode(chain, 4, fixture.parts("admit")[1])
        self.owner = Owner(self, "deposit", lambda: node, {
            "terms": None, "deposit": {"txid": self.vault.txid[::-1].hex(), "authorize": self.authorizes},
            "quiet": 2 * rules.patience + self.late}, light_owner.FUNDING)
        self.owner.start()
        while self.owner.process is not None:
            self.vault.momentum += 1
            if self.now % rules.patience == 0:
                assert self.call(STRANGER, "tick")["status"] == "SUCCESS"
            self.owner.advance()
            assert self.now < 500, "The owner never registered"
        calls, last = (("register", "authorize"), "authorized") if self.authorizes else (("register",), "registered")
        assert (self.owner.calls, self.owner.last) == (
            [(method, "SUCCESS", 0) for method in calls], last), self.owner.calls

    def refund(self, chain, spare=False):
        """The refund that a chain holds, proven as the contract asks for it now, if the contract follows that chain.
        With `spare` only while the contract does not pay it yet."""
        height, (_, witness, _) = chain.refund
        client, waits = self.vault.client(), self.sizes.refund
        top = height
        if height < client.root.height:
            top = min(client.root.height, -(-height // KEPT) * KEPT)
        if top > client.tip.height:
            return None
        proof = final_evidence(top, chain.headers(height, top), height.to_bytes(4, "big") + witness)
        # The contract pays exactly when the client in its storage, read here, holds the block deep enough for long
        # enough.
        held, deep = self.read(lambda client: (client.hash_at(top) == chain.block(top).hash,
                                               client.deep_for(height, waits.depth)))
        settled = deep == FINAL or deep is not None and deep >= waits.delay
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

    def node(self, height):
        return Turning(self, height)

    def turn(self):
        """A heavier branch has other blocks in the place of the public chain's last ones."""
        depth = self.nature.choice([1, 1, 1, 2, 3])
        self.turns += 1
        self.note(f"a heavier branch drops the last {depth} blocks of {self.public.tip}")
        self.public.turn(depth, iter(lambda: self.nature.randbytes(32), None))
        for relayer in filter(None, (self.relayer, self.helper)):
            if relayer.process is not None:
                relayer.given.clear()

    def attack(self):
        """The miner shows the branch whenever it leads, and the forger tries it."""
        client, branch = self.vault.client(), self.private
        if branch is None or branch.refund is None:
            return
        node = Node(branch, branch.tip)
        if branch.tip > client.tip.height and node.hash(client.root.height) == client.root.hash:
            place = self.read(lambda client: shared(client, node))
            headers = tuple(map(node.header, range(place.height + 1, branch.tip + 1)))[:self.sizes.rules.steps]
            self.call(STRANGER, "relay", Action("follow", "", place.height, place.hash, headers).arguments)
        height = branch.refund[0]
        client, settled = self.vault.client(), height + self.sizes.refund.depth - 1
        # The deposit goes back once: to the forger, or to its owner just before the branch leads.
        paid = self.forged or self.owner is not None and self.owner.paid
        if branch.holds(client.tip.hash, client.tip.height) and client.tip.height >= settled and not paid:
            receipt = self.refund(branch)
            if receipt and receipt["status"] == "SUCCESS":
                self.forged = True
                # The relayer sees the public chain lead in its next round, and hands it over from the fork on. It can
                # do nothing about a lead that ends before.
                needs = self.needed(client, branch.tip - height + 8)
                late = [(client.clock - clock, clock - led) for clock, led in self.ahead
                        if client.clock - clock < self.sizes.refund.delay and clock - led > needs]
                self.note(f"the forger is paid at {client.clock}")
                assert not late, (f"The public chain led {late[-1][0]} Momentums before, for {late[-1][1]}, and the "
                                  f"relayer needs {needs}")

    def relay(self):
        """The relayers' calls arrive, and their rounds begin."""
        if self.helper is not None:
            running = self.helper.process is not None
            if self.random.random() < (1 / 300 if running else 1 / 100) / self.sizes.scale:
                self.note(f"the second relayer is {'down' if running else 'up'}")
                (self.helper.stop if running else self.helper.start)()
            self.helper.run()
        if self.relayer.process is None or self.random.random() < 1 / 1_000 / self.sizes.scale:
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

    def stand(self):
        """The domain's executor goes down now and then, where the state lies behind anyway."""
        if self.outage:
            if self.now >= self.back:
                self.resume()
                # A decision whose first values are from before looks at each block that the state now shows besides.
                self.asks = self.now + (self.public.tip - self.before) // MOMENTUM + 1
        elif self.shown is not None and self.executor.random() < 1 / 1_200 / self.sizes.scale:
            length = self.executor.randint(*self.executor.choice([(20, 200), (20, 200), (600, 1_800)]))
            self.back = self.now + self.sizes.scale * length
            self.outages += 1
            self.before = self.public.tip
            if self.tight:
                # A relayer whose budget is spent keeps its blocks back until it sees the miner's branch, and now it sees
                # none.
                self.ahead.clear()
            self.stop()
            for relayer in filter(None, (self.relayer, self.helper)):
                if relayer.process is not None:
                    relayer.given.clear()

    def step(self, attack=True):
        """One Momentum."""
        random = self.random
        self.vault.momentum += 1
        self.blocks()
        if self.nature.random() < self.turning / self.sizes.scale:
            if self.nature.random() < 0.5:
                self.turn()
            else:
                self.between = self.nature.randrange(self.nature.choice([8, 30]))
        self.stand()
        if self.pause:
            self.pause -= 1
        elif random.random() < 1 / 900 / self.sizes.scale:
            # A long one leaves the relayer many pieces to hand over.
            self.pause = random.randint(20, 200) if random.random() < 0.7 else random.randint(600, 1_800)
            self.pause *= self.sizes.scale
            self.pauses += 1
            # Settlement says when the pause ends at the latest. Its administrator can lift it before.
            self.until = self.now + self.pause + random.choice([0, 0, 50])
            self.note(f"Settlement pauses for {self.pause}")
        if self.scarce and self.now % 1_500 == 0:
            self.note("the operator buys storage quota")
            self.buy(2 * FILL)
        client = self.vault.client()
        if self.pause or self.outage:
            # Nobody can hand over the blocks that come in a pause, and while the executor is down the relayer does not
            # see what the miner shows. So a lead counts from the end on.
            self.led = None
        elif self.private is None or self.seen > self.private.tip:
            # The clock moves by the client's patience at most until the next input.
            clock = client.clock + min(self.now - client.last, self.sizes.rules.patience)
            self.led = clock if self.led is None else self.led
            self.ahead.append((clock, self.led))
        else:
            self.led = None
        self.relay()
        if self.pause:
            self.off.clear()
            return
        if attack and not self.forged:
            if random.random() < 0.02:
                self.stranger()
            self.attack()
        if self.outage or self.now < self.asks:
            self.off.clear()
        else:
            self.check()

    def needed(self, client, blocks):
        """How many Momentums the relayer needs at most to hand over so many blocks."""
        relayer = self.relayer
        # Where the fork lies deep, the relayer reads more values to find it, and it reads them for each piece. On a slow
        # machine a dozen of them take a few Momentums.
        values = 3 if self.slow > 1 else 0
        look, piece = self.late + relayer.interval + values, relayer.latency + (1 if blocks < 24 else 2) + values
        if relayer.limit == INPUT_GAS:
            return look + piece * (3 + blocks // relayer.rules.steps)
        # It has to hear of what did not fit, and then sends smaller pieces, and first the ticks that the root needs.
        steps = max(0, client.tip.height - client.root.height - relayer.rules.depth)
        return 5 * look + piece * (8 + 2 * blocks + steps)

    def check(self):
        """While Settlement runs, the contract is on a lighter chain than the node's, or more than an input's blocks
        behind, for no longer than the relayer needs. Its clock never stands."""
        client = self.vault.client()
        if self.now % 20 == 0:
            self.watch(client.tip)
        # Either way it takes the relayer one piece after another.
        for name, off in (("on a lighter chain", not self.public.holds(client.tip.hash, client.tip.height) and
                           self.seen > client.tip.height),
                          # The blocks that no clock waits for stay behind while a small budget is spent.
                          ("behind", not self.tight and self.seen > client.tip.height + self.sizes.rules.steps)):
            if not off:
                self.off.pop(name, None)
                continue
            lighter = name == "on a lighter chain"
            place = self.read(lambda client: shared(client, Node(self.public, self.seen)))
            # The relayer has answered, but the miner's next block came before that, and of two chains with the same work
            # the client keeps the first. The relayer hears of it once the state shows it, and then answers again.
            tied = lighter and place.height >= client.tip.height and client.tip.hash != self.tied
            if tied:
                self.tied = client.tip.hash
            if name not in self.off or tied:
                self.off[name] = 0, self.needed(client, self.seen - place.height)
            if lighter and self.passing():
                # The branch has led for the client's whole delay, so the public chain comes too late. The miner's next
                # input settles that.
                assert self.call(STRANGER, "tick")["status"] == "SUCCESS" and self.lost(), "The root did not move"
                self.attack()
                return
            momentums, enough = self.off[name]
            assert momentums < enough, f"{momentums + 1} Momentums {name}"
            self.off[name] = momentums + 1, enough
            self.longest = max(self.longest, momentums + 1)

    def passing(self):
        """Whether the next input moves the client's root to the miner's branch."""
        rules = self.sizes.rules

        def parts(client):
            for height in range(client.root.height + 1, min(client.root.height + rules.steps, client.tip.height) + 1):
                if not self.public.holds(client.hash_at(height), height):
                    deep = client.deep_for(height, rules.depth)
                    return deep is not None and deep + min(self.now - client.last, rules.patience) >= rules.delay
            return False
        return self.read(parts)

    def lost(self):
        """Whether the client's root is on the miner's branch, so that the client never comes back from there."""
        root = self.vault.client().root
        return root.height <= self.seen and not self.public.holds(root.hash, root.height)

    def watch(self, tip):
        """Somebody outside with the relayer's node sees another branch exactly when there is one, and no more than the
        relayer has just been allowed."""
        node, rules = Node(self.public, self.seen), self.sizes.rules
        seen, findings = self.read(lambda client: survey(client, node, self.now, rules.steps, rules.patience))
        assert ("disconnected" in findings) == self.lost(), (seen, findings)
        if self.lost():
            self.watched.update(list(findings))
            return
        height = min(self.seen, tip.height)
        ours = self.read(lambda client: client.hash_at(height)) == node.hash(height)
        assert ("branch" in findings) == (not ours) and seen["node"] == self.seen, (seen, findings)
        # A client on another branch may know the node's blocks as well.
        assert ours == self.public.holds(tip.hash, tip.height) or self.seen < tip.height, (seen, findings)
        assert findings.keys() <= {"branch", "behind", "silent"}, findings
        self.watched.update(list(findings) or ["well"])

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
        if self.tight:
            # The operator has heard of the spent budget.
            self.tight, self.budget = False, max(self.sizes.budgets)
            for relayer in filter(None, (self.relayer, self.helper)):
                if relayer.process is not None:
                    relayer.stop()
                    relayer.start()
        refund, coinbase = self.fixture.refunds[0], b""
        length = self.random.choice([None, 5_000, 70_000, 200_000])
        if length is not None:
            root, witness, coinbase = lengthened(refund, length)
            refund = root, witness, None
        self.public.refund = (self.public.tip + 1, refund)
        self.public.mine(refund[0])

        def node():
            height, (_, witness, _) = self.public.refund
            return OwnerNode(self.public, height, height.to_bytes(4, "big") + witness, coinbase)
        # The owner's node holds the refund once the public chain does. Its program is killed now and then.
        self.owner = Owner(self, "refund", node, {
            "owner": OWNER.hex(), "deposit": {"txid": self.vault.txid[::-1].hex(), "refunds": [refund[0].hex()]}},
            self.sizes.refund)
        self.owner.start()
        # A long coinbase takes many calls, and none goes out in a pause.
        while self.waited < self.sizes.waits:
            self.step(attack=False)
            self.waited += not self.pause and not self.outage
            if self.lost():
                # The pauses have left the branch so long that its refund lies below the client's root.
                if not self.forged:
                    self.attack()
                assert self.forged or self.owner.paid, \
                    "The client's root is on the miner's branch, and nobody was paid"
                return
            if not coinbase and not self.owner.paid and self.now % 20 == 0:
                self.refund(self.public, spare=True)
            if self.random.random() < 1 / 300 / self.sizes.scale:
                self.owner.stop()
                self.owner.start()
            self.owner.advance()
            if self.owner.process is None:
                break
        assert (self.owner.last, self.owner.paid) == ("refunded", True), "The owner was never paid"
        self.pieces = sum(method == "coinbase" for method, *_ in self.owner.calls)

    def close(self):
        for program in filter(None, (self.relayer, self.helper, self.owner)):
            program.stop()
        super().close()


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("program", type=Path, help="an executor that check.sh builds")
    parser.add_argument("contract", type=Path, help="the directory with the contract's artifacts")
    parser.add_argument("--worlds", type=int, default=4)
    parser.add_argument("--first", type=int, default=1, help="the number of the first world")
    parser.add_argument("--momentums", type=int, help="how long the miner tries")
    parser.add_argument("--mainnet-sizes", action="store_true",
                        help="the contract has the depths, delays and room that the page gives for mainnet")
    args = parser.parse_args()
    sizes = documented() if args.mainnet_sizes else REGTEST
    for seed in range(args.first, args.first + args.worlds):
        world = World(seed, args.program, args.contract, sizes)
        try:
            world.play(args.momentums or sizes.tries)
            lost = world.lost()
        except AssertionError as error:
            print("\n".join(world.story[-40:]))
            raise SystemExit(f"seed {seed}, a miner with {world.share} of the hashrate: {error}")
        finally:
            world.close()
        # Nothing else than a pause or a private branch asks for its operator. A call can still fail when a pause has
        # just begun.
        alerts = world.relayer.alerts
        assert alerts.keys() <= {"behind", "paused", "failed", "disconnected", "unsettled", "refused",
                                 *(["budget"] if world.thrifty else [])}, alerts
        assert alerts["unsettled"] <= world.outages + world.relayer.starts, alerts
        assert alerts["refused"] <= world.relayer.blind + world.relayer.unheard, alerts
        assert alerts["failed"] <= world.pauses and alerts["disconnected"] <= lost, alerts
        assert alerts["paused"] < world.pauses + world.relayer.starts, alerts
        days = world.now / 8_640
        # To somebody outside all is well most of the time, unless the miner's branch won or the relayer has spent its
        # budget. A deep one can lead for long.
        watched = world.watched
        if not (world.forged or world.thrifty or sizes.scale > 1 and world.share >= 0.9):
            assert 2 * watched["well"] >= watched.total() - 20, watched
        # An input for every few Momentums, as regtest's patience asks for, and not one in each.
        assert sum(world.relayer.gas) < sizes.gas * days + 20e6, "The relayer sends more than it has to"
        gas, helper = world.relayer.gas, world.helper
        spent = f"{world.first // 10**6} M gas a day spent {alerts['budget']} times, " if world.thrifty else ""
        print(f"LIGHT world {seed}: a miner with {world.share}, a state {world.late} Momentums behind, "
              f"{world.pauses} pauses, {world.outages} outages, {world.public.tip} blocks, "
              f"{world.turns} times other ones, {spent}"
              f"the {'forger' if world.forged else 'owner'} was paid, {len(gas)} calls of the relayer with "
              f"{sum(gas) / 1e6 / days:.0f} M gas a day and {max(gas, default=0) / 1e6:.2f} M at most, "
              f"{world.relayer.lost} of them lost, "
              f"{0 if helper is None else len(helper.gas)} calls of another, "
              f"off the node's chain for {world.longest} Momentums at most, {len(world.refunds)} refunds asked for, "
              f"{sum(held and not settled for held, settled in world.refunds)} too early, "
              f"{world.pieces} pieces of a coinbase, {len(world.owner.calls)} calls of the owner's program in "
              f"{world.waited} Momentums", flush=True)


if __name__ == "__main__":
    main()
