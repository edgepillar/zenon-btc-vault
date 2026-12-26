"""A random world for the SPV vault and its standing relayers: their own loop and decisions against the contract.

The contract runs in the pinned executor. The loop of `spv-relayer.ts` runs in Node.js and asks this world for each
reading, decision, call and pause, and `vault_evidence.spv_relayer` decides from nodes that the world imitates.
Meanwhile blocks arrive, a miner keeps a branch of its own and forges a refund on it, strangers present what they like,
and nodes lag or fail. In some worlds Settlement takes no calls now and then, and in some a second relayer runs that
knows nothing of the first, and each of the two is down for long at times. A seed always leads to the same world.

    python3 -B -m tests.spv_vault_world <work>/zeno-exec <work>/sdk/examples/multi_asset_vault_spv

`<work>` is the directory in which `contract-spv/check.sh` has built the contract.
"""

import argparse
from contextlib import redirect_stdout
from hashlib import sha256, sha3_256
from heapq import heappop, heappush
from io import StringIO
from itertools import count
import json
from math import ceil
from pathlib import Path
from random import Random
from struct import pack
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import patch

from regtest import RegtestError
from vault_evidence import spv_relayer
from vault_evidence.spv_evidence import (
    COMPACT_HEADER_SIZE, MAX_ADVANCE, MAX_PAYLOAD, REGTEST, Header, evidence, final_evidence, hash256)

LOOP = Path(__file__).with_name("spv_relayer_loop.mjs")
FIXTURE = Path(__file__).parents[1] / "research/zeno-multi-asset-vault/vault-spv-probe/fixture.txt"
# The vault's own numbers, in Momentums of ten seconds.
MOMENTUM, CHECKPOINT_DELAY, CLAIM_LIFE, CLOCK = 10, REGTEST.delay, 120, 1_767_225_600
DEPTH, KEPT = REGTEST.depth, 48
# The most bytes that the harness takes in one value of storage.
LONGEST_VALUE = 16_384
# The deployment's place among the inputs, on which the contract's ID depends.
DEPLOY_INPUT = 20
OWNER, RELAYER, SECOND, STRANGER = (bytes([0] + [number] * 19) for number in (0xA1, 0xC3, 0xC4, 0xD4))
ZNN = bytes(22) + bytes.fromhex("14e66318c6318c6318c6")
GENESIS = Header(pack("<I", 1) + bytes(32) + bytes.fromhex(
    "3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a") + pack("<III", 1_296_688_602, 0x207fffff, 2))
WITNESS_STEPS = ("record", "replace")


class Fixture(dict):
    """The probe's fixture: its values, the first blocks, and two refunds of the same deposit."""

    def __init__(self, path=FIXTURE):
        super().__init__(line.split(" ", 1) for line in path.read_text(encoding="utf-8").splitlines() if " " in line)
        records, _ = self.parts("record")
        self.blocks = [GENESIS]
        for record in records[:8]:
            parent = self.blocks[-1]
            self.blocks.append(Header(record[:4] + parent.hash + record[4:40] + pack("<I", 0x207fffff) + record[40:]))
        self.refunds = [self.refund("record", "stale"), self.refund("replace", "replace_delivery")]

    def raw(self, name):
        return bytes.fromhex(self[name].strip())

    def parts(self, name):
        data = self.raw(name)
        end = 2 + COMPACT_HEADER_SIZE * int.from_bytes(data[:2], "big")
        return [data[at:at + COMPACT_HEADER_SIZE] for at in range(2, end, COMPACT_HEADER_SIZE)], data[end:]

    def refund(self, witness, proof):
        """A refund's block by its Merkle root, and its two proofs without the height that they start with."""
        records, witness = self.parts(witness)
        return records[int.from_bytes(witness[:4], "big") - 1][4:36], witness[4:], self.parts(proof)[1][4:]


class Branch:
    """A chain of blocks from the genesis block on, with the refund that it holds, if any."""

    def __init__(self, blocks, refund=None):
        self.blocks, self.refund = blocks, refund

    @property
    def tip(self):
        return len(self.blocks) - 1

    def fork(self, height):
        refund = self.refund if self.refund is not None and self.refund[0] <= height else None
        return Branch(self.blocks[:height + 1], refund)

    def holds(self, block_hash, height):
        return height <= self.tip and self.blocks[height].hash == block_hash

    def block(self, height):
        return self.blocks[height]

    def height_of(self, block_hash):
        return next(height for height in range(self.tip, -1, -1) if self.blocks[height].hash == block_hash)

    def work(self, height):
        """Each regtest block counts two hashes."""
        return 2 * (height + 1)

    def height_with(self, work):
        return work // 2 - 1

    def mine(self, root):
        parent = self.blocks[-1]
        time = int.from_bytes(parent.header[68:72], "little") + 600
        start = pack("<I", 0x20000000) + parent.hash + root + pack("<II", time, 0x207fffff)
        self.blocks.append(next(block for block in (Header(start + pack("<I", nonce)) for nonce in count())
                                if block.hash[31] < 0x7f))

    def headers(self, first, last):
        return b"".join(block.header for block in self.blocks[first:last + 1])


class Node:
    """A Bitcoin node of a relayer, which follows the public chain, now and then some blocks behind."""

    def __init__(self, world):
        self.world, self.lag, self.up = world, 0, True

    @property
    def tip(self):
        return max(self.world.shared, self.world.public.tip - self.lag)

    def call(self, method, *params):
        if not self.up:
            raise RegtestError("The node is down")
        chain = self.world.public
        if method == "getblockcount":
            return self.tip
        if method == "getblockhash":
            return chain.block(params[0]).hash[::-1].hex()
        assert method == "getblockheader", method
        height = chain.height_of(bytes.fromhex(params[0])[::-1])
        if params[1:] == (False,):
            return chain.block(height).header.hex()
        return {"chainwork": f"{chain.work(height):064x}"}


class Vault:
    """The contract in a session of the executor, and what its storage says. It starts at the block `first`, and
    `start` is the time of Momentum zero."""

    module = "multi_asset_vault_spv"
    # The storage quota that it starts with, in bytes.
    storage = 16_384

    def __init__(self, program, directory, first=0, start=CLOCK, reach=REGTEST.most):
        self.process = subprocess.Popen([program, "run"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        interface = json.loads((directory / f"artifacts/{self.module}.interface.json").read_text())
        self.selectors = {method["name"]: method["selector"] for method in interface["methods"]}
        module = (directory / f"artifacts/{self.module}.wasm").read_bytes()
        self.momentum, self.contract, self.first, self.start = 0, bytes(32).hex(), first, start
        # The least limit that `spv-relayer-service.ts` takes for this vault. No input may ask for over 100 million.
        self.plasma_limit = 2_000_000 + 53_000 * reach
        assert self.plasma_limit <= 100_000_000
        for _ in range(DEPLOY_INPUT - 1):
            self.send("call", OWNER, payload="", momentum=self.clock())
        self.contract = self.send("deploy", OWNER, module=module.hex(), metadata="immutable")["contractId"]
        self.send("buyStorage", OWNER, bytes=self.storage)

    def expect(self, fixture):
        """The deposit's output."""
        assert self.contract == fixture["contract_id"], "the fixture binds another contract"
        self.txid = fixture.raw("funding_txid")

    def admit(self, fixture):
        """The fixture's deposit, which its owner registers."""
        self.expect(fixture)
        payout, recipient = int(fixture["payout_sats"]).to_bytes(8, "big"), fixture.raw("recipient")
        terms = bytes(4) + OWNER + ZNN + payout + recipient + fixture.raw("output_key") + fixture.raw("refund_key")
        assert self.call(STRANGER, "admit_funding", terms, fixture.raw("admit"), 100_000_000)["status"] == "SUCCESS"
        terms = self.txid + bytes(4) + payout + recipient
        assert self.call(OWNER, "register", terms, deposit=int(fixture["payout_sats"]))["status"] == "SUCCESS"

    def send(self, op, sender=None, **fields):
        command = {"op": op, **({} if op == "deploy" else {"contractId": self.contract}), **fields}
        if sender is not None:
            command["sender"] = sender.hex()
        self.process.stdin.write(json.dumps(command) + "\n")
        self.process.stdin.flush()
        answer = json.loads(self.process.stdout.readline())
        assert answer["ok"], f"{op}: {answer.get('error')}"
        return answer

    def clock(self):
        return {"height": self.momentum, "time": self.start + MOMENTUM * self.momentum, "hash": bytes(32).hex()}

    def call(self, sender, method, arguments=b"", proof=None, deposit=None):
        """The call's receipt. `proof` is the argument of variable length, which comes last."""
        payload = bytes.fromhex(self.selectors[method]) + arguments
        if proof is not None:
            payload += len(proof).to_bytes(4, "big") + proof
        assert len(payload) <= MAX_PAYLOAD, f"{method} takes {len(payload)} bytes"
        fields = {} if deposit is None else {"deposit": {"asset": ZNN.hex(), "amount": str(deposit)}}
        return self.send("call", sender, payload=payload.hex(), momentum=self.clock(), plasmaLimit=self.plasma_limit,
                         **fields)["receipt"]

    def leaf(self, *key):
        value = self.send("getStorage", localKey=b"".join(
            part if isinstance(part, bytes) else bytes([part]) for part in key).hex())["value"]
        return None if value is None else bytes.fromhex(value)

    def refund_leaf(self, namespace):
        return self.leaf(sha3_256(bytes([namespace]) + self.txid + bytes(4)).digest())

    def view(self):
        """What the relayer's service reads, with its Momentum."""
        text = lambda value: None if value is None else value.hex()
        fields, bits, late = self.leaf(0x12), self.leaf(0x1c), self.leaf(0x24)
        checkpoint = self.first if fields is None else int.from_bytes(fields[:4], "big")
        proposals = []
        for offset in range(KEPT):
            if bits is not None and int.from_bytes(bits, "big") >> offset & 1:
                height = (checkpoint + 1 + offset).to_bytes(4, "big")
                proposals.append({"height": checkpoint + 1 + offset, "hash": self.leaf(0x1d, height).hex(),
                                  "momentum": int.from_bytes(self.leaf(0x1e, height), "big")})
        quota = self.leaf(0x00, 0x05)
        return {"checkpoint": checkpoint, "checkpointHash": text(self.leaf(0x10)), "bestHash": text(self.leaf(0x13)),
                "bestWork": text(self.leaf(0x14)), "proposals": proposals, "momentum": self.momentum,
                "late": 0 if late is None else int.from_bytes(late, "big"),
                "quota": {"purchased": int.from_bytes(quota[:8], "big"), "used": int.from_bytes(quota[8:], "big")}}


class Relayer:
    """An operator's relayer: the loop in one process after another, with an account, nodes and options of its own."""

    def __init__(self, world, account, nodes, interval, refresh, storage_alert=None):
        self.world, self.account, self.nodes, self.interval, self.refresh = world, account, nodes, interval, refresh
        # Its budget, and how many Momentums it leaves a call that can wait to another relayer, if it does.
        self.budget, self.standby, self.storage_alert = None, None, storage_alert
        self.loop, self.restarts, self.since = None, 0, None
        self.alerts, self.late_since, self.longest_wait = [], None, 0

    @property
    def reaction(self):
        """How soon the relayer shows a heavier chain to the vault: after a round that has just begun, a pause and one
        more."""
        return self.interval + 100

    @property
    def tip(self):
        """The highest block that its nodes show."""
        return max((node.tip for node in self.nodes if node.up), default=0)

    def start(self):
        """A process starts, in the place of one that dies if one runs, with the budget that the last round saved."""
        world = self.world
        if self.loop is None:
            self.since = world.now
        else:
            self.stop()
            self.restarts += 1
            world.note(world.names[self.account], "starts again")
        named = {"maxHeaders": world.reach, "depth": world.parameters.depth, "delay": world.parameters.delay,
                 "life": world.parameters.life}
        options = {"refresh": self.refresh, "vault": named, "intervalMs": self.interval * 1_000}
        if self.budget is not None:
            options["budget"] = self.budget
        if self.storage_alert is not None:
            options["storageAlert"] = self.storage_alert
        if self.standby is not None:
            options["standby"] = self.standby
        self.loop = subprocess.Popen(["node", "--no-warnings", str(LOOP), json.dumps(options)], stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, text=True)
        world.go_on(self.run(self.loop))

    def stop(self):
        process, self.loop = self.loop, None
        end(process)

    def run(self, loop):
        """Answers the questions of one process, and yields the seconds that each answer takes. A call that the process
        has sent still arrives after it dies."""
        known = SimpleNamespace()
        while self.loop is loop:
            line = loop.stdout.readline()
            assert line, "the relayer's loop ended"
            asked = json.loads(line)
            if asked["op"] == "log":
                if self.budget is not None:
                    self.budget["spent"] = asked["spent"]
                continue
            try:
                answer = {"value": (yield from self.answer(known, **asked))}
            except RegtestError as error:
                answer = {"error": str(error)}
            if self.loop is loop:
                loop.stdin.write(json.dumps({**answer, "now": round(self.world.now * 1_000)}) + "\n")
                loop.stdin.flush()

    def answer(self, known, op, **asked):
        """The answer to a question. `known` holds what the process has read and decided."""
        world = self.world
        pause = world.random.uniform
        if op == "view":
            yield pause(0, 3)
            known.view, known.paused = world.read, world.paused
            until = {} if world.until is None else {"until": world.until}
            domain = {"closed": {"reason": "a pause", **until}} if world.paused else {}
            yield pause(0, 2)
            return {**known.view, "momentum": world.vault.momentum, "domain": domain}
        if op == "decide":
            yield pause(0, 5)
            known.decision = self.decide(asked["args"])
            return known.decision
        if op == "submit":
            assert not known.paused, "the relayer calls although Settlement takes no calls"
            yield pause(5, 20)
            unchanged = world.read is known.view
            receipt = world.call(self.account, asked["method"], proof=bytes.fromhex(asked["evidence"]))
            if receipt is None:
                raise RegtestError("Settlement rejected the call")
            assert receipt["status"] == "SUCCESS" or not unchanged, \
                f"the vault refused {known.decision['action']} with {asked['method']}: {receipt['abortCode']}, " \
                f"{receipt['returnData']}: {known.decision['reason']}"
            yield pause(5, 20)
            return {key: receipt[key] for key in ("status", "abortCode", "gasUsed")}
        if op == "wait":
            left = asked["at"] * MOMENTUM - world.now
            yield max(0, min(left, asked["timeoutMs"] / 1_000)) + pause(0, 2)
            return world.vault.momentum >= asked["at"]
        if op == "sleep":
            yield asked["ms"] / 1_000
        else:
            assert op == "alert", op
            self.alerts.append((round(world.now), asked["state"], asked["key"]))
            world.note(world.names[self.account], "alert", asked["state"], asked["key"], asked["message"][:90])
            world.alerted(self, asked["key"], asked["state"])
        return None

    def decide(self, args):
        """`main` of the relayer's decision, with this relayer's nodes."""
        flags = [flag for number in range(len(self.nodes)) for flag in ("--rpc-port", str(number), "--cookie", "-")]
        with patch.object(sys, "argv", ["spv_relayer", *flags, *args]), redirect_stdout(StringIO()) as output, \
                patch.object(spv_relayer, "BitcoinRPC", lambda port, cookie: self.nodes[port]):
            spv_relayer.main()
        return json.loads(output.getvalue())


def end(process):
    process.kill()
    process.wait()
    process.stdin.close()
    process.stdout.close()


class Relayed:
    """A vault and its relayers, whose nodes show the chain `public`. They have its first blocks, up to `shared`, from
    the start. Everything that happens is an event, and time passes only between events. `parameters` are those of the
    module."""

    def __init__(self, seed, vault, public, shared, parameters=REGTEST):
        self.random, self.now, self.events, self.numbers = Random(seed), 0.0, [], count(1)
        self.vault, self.public, self.shared, self.read = vault, public, shared, vault.view()
        self.relayers, self.story, self.calls = [], [], {RELAYER: [], SECOND: [], STRANGER: [], OWNER: []}
        self.paused, self.parameters, self.reach = False, parameters, parameters.most
        # The Momentum at which a pause ends by itself, if Settlement names one.
        self.until = None
        self.names = {RELAYER: "relayer", SECOND: "second relayer", STRANGER: "stranger", OWNER: "forger"}

    @property
    def edge(self):
        """A tip this far above the checkpoint leaves a heavier chain less than a full move of what a call carries."""
        return self.reach - MAX_ADVANCE

    def watch(self):
        """What has to hold after each event."""

    def check(self):
        """What has to hold after each call that the vault has taken."""

    def alerted(self, relayer, key, state):
        """What a relayer's operator does about an alert."""

    def at(self, seconds, event):
        heappush(self.events, (self.now + seconds, next(self.numbers), event))

    def go_on(self, activity):
        """An activity goes on, and does so again once the seconds that it yields have passed."""
        seconds = next(activity, None)
        if seconds is not None:
            self.at(seconds, lambda: self.go_on(activity))

    def step(self):
        """The next event."""
        self.now, _, event = heappop(self.events)
        self.vault.momentum = int(self.now // MOMENTUM)
        event()
        self.watch()

    def best_height(self):
        """The height of the vault's best tip, or the checkpoint's before a call has presented a chain."""
        work = self.read["bestWork"]
        return self.read["checkpoint"] if work is None else self.public.height_with(int(work, 16))

    def note(self, *words):
        self.story.append(f"{self.now:7.0f} s  " + " ".join(str(word) for word in words))

    def call(self, sender, method, arguments=b"", proof=None, deposit=None):
        if self.paused:
            return None
        receipt = self.vault.call(sender, method, arguments, proof, deposit)
        self.calls[sender].append((method, receipt["status"], receipt["gasUsed"]))
        if receipt["status"] == "SUCCESS":
            before, self.read = self.read, self.vault.view()
            self.note(self.names[sender], method, "->",
                      "checkpoint", self.read["checkpoint"], "proposals", [p["height"] for p in self.read["proposals"]],
                      "best", self.best_height(), "" if before["bestHash"] == self.read["bestHash"] else "new")
            self.check()
        return receipt

    def buy(self):
        self.vault.send("buyStorage", OWNER, bytes=8_192)
        self.read = self.vault.view()
        self.note("the operator buys storage")

    def catch_up(self):
        """Nobody disturbs any more, and the checkpoint follows the chain to its end. A spent budget withholds the
        calls only until the tip lies `edge` blocks above the checkpoint."""
        moves = ceil((self.public.tip - self.read["checkpoint"]) / KEPT)
        # What the two calls of a move take, with the delay between them.
        calls = 2 * max(relayer.reaction + MOMENTUM * (relayer.standby or 0) for relayer in self.relayers)
        end = self.now + 1_200 + (self.parameters.delay * MOMENTUM + calls) * moves
        while self.now < end:
            self.step()
        behind = self.public.tip - self.parameters.depth - self.read["checkpoint"]
        if any(relayer.budget is None for relayer in self.relayers):
            assert behind < min(relayer.refresh for relayer in self.relayers) and not self.read["proposals"], \
                f"the checkpoint is {behind} blocks behind and {self.read['proposals']} wait"
        else:
            assert behind + self.parameters.depth < self.edge, \
                f"the checkpoint is {behind} blocks behind with a gas budget"

    def end(self):
        for relayer in self.relayers:
            if relayer.loop is not None:
                relayer.stop()
        end(self.vault.process)


class World(Relayed):
    # Who tries to get the refund that the miner's branch holds.
    forging = OWNER

    def __init__(self, seed, program, directory, fixture=None):
        self.fixture, vault = fixture or Fixture(), Vault(program, directory)
        self.deposit(vault)
        shared = len(self.fixture.blocks) - 1
        super().__init__(seed, vault, Branch(self.fixture.blocks), shared)
        self.private, self.forked, self.ahead = self.public.fork(shared), shared, 3
        accounts = self.random.choice([[RELAYER], [RELAYER], [RELAYER, SECOND]])
        self.relayers = [self.relayer(account) for account in accounts]
        if len(accounts) > 1:
            self.relayers[1].standby = self.random.choice([None, 6, 15])
        # The miner's luck lasts until its proposal would need less than the relayer to become the checkpoint.
        self.luck = CHECKPOINT_DELAY * MOMENTUM - max(relayer.reaction for relayer in self.relayers) - 20
        self.rival_since, self.out_of_luck, self.quiet = None, False, False
        self.pace, self.burst = self.random.choice([30, 90, 200]), self.random.choice([10, 60, 500])
        # Budgets that do not suffice, or an operator who buys storage quota too late.
        self.shortage = self.random.choice([None, None, "gas", "quota"])
        if self.shortage == "gas":
            for relayer in self.relayers:
                # Of an hour, or of a day, as the service counts, so that a spent budget stays spent.
                relayer.budget = {"limit": self.random.randrange(5, 40) * 10**6, "spent": [],
                                  "windowMs": self.random.choice([3_600_000, 86_400_000])}
        self.pauses, self.outages = 0, 0
        if self.random.random() < 0.5:
            self.often(self.pause, 3_000)
        for event, every in [(self.public_blocks, self.pace), (self.private_block, self.random.choice([20, 60])),
                             (self.new_branch, 500), (self.stranger, 60), (self.forger, 60), (self.trouble, 900),
                             (self.restart, 1_800)] + [(self.drain, 2_000)] * (self.shortage == "quota") \
                + [(self.outage, 1_800)] * (len(self.relayers) > 1):
            self.often(event, every)

    def deposit(self, vault):
        vault.admit(self.fixture)

    def relayer(self, account):
        nodes = [Node(self) for _ in range(self.random.choice([1, 2, 3]))]
        return Relayer(self, account, nodes, self.random.choice([30, 60, 120]), self.random.choice([1, 8, 48]))

    def often(self, event, every):
        def happen():
            if not self.quiet:
                event()
                self.at(self.random.expovariate(1 / every), happen)
        self.at(self.random.expovariate(1 / every), happen)

    # Blocks.

    def mine(self, branch, refund=None):
        number = next(self.numbers) if refund is None else None
        branch.mine(self.fixture.refunds[refund][0] if number is None else sha256(number.to_bytes(8, "big")).digest())
        if refund is not None:
            branch.refund = branch.tip, refund

    def public_blocks(self):
        many = self.random.random() < 0.05
        for _ in range(self.random.randrange(1, self.burst) if many else 1):
            self.mine(self.public)
        if many and self.shown() < self.public.tip and self.rival_since is None and self.random.random() < 0.7:
            # No call shows more than `reach` blocks, where the miner ties the public chain before the relayer comes.
            self.new_branch()
            while self.private.tip < self.shown():
                self.mine(self.private)
            self.present(self.private, "present_chain")

    def shown(self):
        """The highest public block that a call can show."""
        return min(self.public.tip, self.read["checkpoint"] + self.reach)

    def new_branch(self):
        if self.rival_since is not None:
            return
        depth = self.random.randrange(1, self.random.choice([4, 7, 14, 14]))
        self.private = self.public.fork(max(self.read["checkpoint"], self.shared, self.shown() - depth))
        self.forked, self.ahead = self.private.tip, self.random.choice([1, 3, 9])
        self.note("the miner forks at", self.forked, "below the public tip", self.public.tip)

    def private_block(self):
        highest = self.shown() + self.ahead
        if self.forked < self.read["checkpoint"] + MAX_ADVANCE:
            # A branch that forks below a full move and is the first to reach what a call carries would take the
            # checkpoint. That is a known limit of the vault, for which a miner needs about half of all work for days.
            highest = min(highest, self.read["checkpoint"] + self.reach - 1)
        if self.private.tip < highest and not self.out_of_luck:
            free = self.private.refund is None and self.random.random() < 0.4
            self.mine(self.private, self.random.randrange(2) if free else None)

    def overtake(self):
        """The miner's luck ends, until the vault follows the public chain."""
        while self.public.tip <= self.private.tip:
            self.mine(self.public)
        for node in (node for relayer in self.relayers for node in relayer.nodes):
            node.lag, node.up = 0, True
        self.note("the public chain overtakes the miner's at", self.public.tip)

    def trouble(self):
        """A node fails or lags for a while, but never the last good one of a relayer."""
        good = [node for node in self.random.choice(self.relayers).nodes if node.up and not node.lag]
        if len(good) > 1:
            node = self.random.choice(good)
            node.up, node.lag = self.random.random() < 0.5, self.random.randrange(1, 12)
            self.note("a node", f"is {node.lag} blocks behind" if node.up else "is down")

            def end():
                node.up, node.lag = True, 0
            self.at(self.random.expovariate(1 / 600), end)

    def restart(self):
        relayer = self.random.choice(self.relayers)
        if relayer.loop is not None:
            relayer.start()

    def outage(self):
        """One of two relayers is down for long, unless the other one has just come back and may not have shown the
        public chain yet."""
        down, other = self.random.sample(self.relayers, 2)
        if down.loop is None or other.loop is None or self.now < other.since + other.reaction:
            return
        down.stop()
        self.outages += 1
        self.note(self.names[down.account], "is down")
        self.at(self.random.expovariate(1 / 3_600), lambda: self.back(down))

    def back(self, relayer):
        if relayer.loop is None:
            self.note(self.names[relayer.account], "is back")
            relayer.start()

    # Calls.

    def off(self):
        """Whether the vault's best tip is no block of the public chain."""
        best = self.read["bestHash"]
        return best is not None and not self.public.holds(bytes.fromhex(best), self.best_height())

    def check(self):
        self.check_checkpoint()
        assert self.vault.refund_leaf(0x0c) is None, "a forged refund went out"

    def check_checkpoint(self):
        checkpoint = self.read["checkpoint"]
        if checkpoint:
            assert self.public.holds(bytes.fromhex(self.read["checkpointHash"]), checkpoint), \
                f"the checkpoint {checkpoint} left the public chain"

    def pause(self):
        """Settlement takes no calls for longer than a claim lives. The miner knows when that begins and ends. It
        proposes a block of its branch and claims its refund just before, and calls first afterwards."""
        if self.paused:
            return
        self.present(self.private, "advance_checkpoint")
        for _ in range(3):
            self.forger()
        self.paused, self.pauses = True, self.pauses + 1
        self.note("nobody can call the vault")
        length = self.random.uniform(CLAIM_LIFE * MOMENTUM + 10, 2_700)
        # A paused status names no end, and the administrator can lift a pause of submissions before its own.
        ends = self.random.choice([None, 1, 1, 2])
        self.until = None if ends is None else int((self.now + length * ends) // MOMENTUM) + 1
        self.at(length, self.resume)

    def resume(self):
        if self.paused:
            self.paused = False
            self.note("the vault takes calls again")
            self.present(self.private, "finalize_checkpoint")
            self.forger("approve")
            self.forger()

    def watch(self):
        """The duty of each relayer: a heavier chain that its nodes show replaces a foreign best tip in time."""
        if not self.off() and (self.private.tip < self.public.tip or self.private.tip == self.forked):
            self.rival_since, self.out_of_luck = None, False
        elif self.rival_since is None:
            self.rival_since = self.now
        elif self.now >= self.rival_since + self.luck and not self.out_of_luck:
            self.overtake()
            self.out_of_luck = True
        safe = self.paused or not self.off()
        for relayer in self.relayers:
            shown = min(relayer.tip, self.read["checkpoint"] + self.reach)
            if safe or relayer.loop is None or shown <= self.best_height():
                relayer.late_since = None
            elif relayer.late_since is None:
                relayer.late_since = self.now
            else:
                waited = self.now - relayer.late_since
                relayer.longest_wait = max(relayer.longest_wait, waited / relayer.reaction)
                assert waited <= relayer.reaction, \
                    f"a foreign best tip has stayed for {waited:.0f} s, and the {self.names[relayer.account]} runs"

    def present(self, branch, method, cut=0):
        checkpoint = self.read["checkpoint"]
        top = min(branch.tip - cut, checkpoint + self.reach)
        if top > checkpoint:
            self.call(STRANGER, method, proof=evidence(branch.headers(checkpoint + 1, top)))

    def stranger(self):
        """Shows the miner's branch, or a part of the public chain that makes a short proposal. It never finalizes one
        for the relayer."""
        if self.random.random() < 0.3:
            cut = self.random.randrange(self.shown() - self.read["checkpoint"] + 1)
            self.present(self.public, "advance_checkpoint", cut)
        else:
            # A finalization has to come just when a delay ends, so it is tried more.
            method = self.random.choice(["present_chain", "advance_checkpoint", *2 * ["finalize_checkpoint"]])
            self.present(self.private, method, self.random.choice([0, 0, self.random.randrange(8)]))

    def forger(self, step=None):
        """The depositor's next step towards a refund that only the miner's branch holds, or any step."""
        branch, checkpoint = self.private, self.read["checkpoint"]
        if branch.refund is None:
            return
        height, number = branch.refund
        leaves = {name: self.vault.refund_leaf(namespace) for name, namespace in
                  [("recorded", 0x08), ("claim", 0x09), ("anchor", 0x0a), ("revision", 0x0b), ("height", 0x18),
                   ("claimed", 0x1b)]}
        anchor, claimed = leaves["anchor"], leaves["claimed"]
        if anchor is None:
            step = "record"
        elif step is not None:
            pass
        elif self.random.random() < 0.2:
            step = self.random.choice(["hold", "reanchor", "replace", "claim", "approve"])
        elif anchor == bytes(32):
            other = leaves["recorded"] == self.fixture.raw("replacement_txid")
            step = "reanchor" if other == (number == 1) else "replace"
        elif not branch.holds(anchor, height):
            step = "hold"
        else:
            old = claimed is None or self.vault.momentum >= int.from_bytes(claimed, "big") + CLAIM_LIFE
            step = "claim" if old else "approve"
        outpoint = self.vault.txid + bytes(4)
        if step == "claim":
            self.call(self.forging, "claim_refund", outpoint + anchor + leaves["revision"])
            return
        if step == "approve" and leaves["claim"] is None:
            return
        arguments = outpoint + {"record": b"", "approve": leaves["claim"]}.get(step, leaves["revision"])
        proof = b""
        if step == "hold":
            height = int.from_bytes(leaves["height"], "big")
        else:
            _, witness, plain = self.fixture.refunds[number]
            proof = height.to_bytes(4, "big") + (witness if step in WITNESS_STEPS else plain)
        final = height <= checkpoint
        if final:
            stored = min(ceil(height / KEPT) * KEPT, checkpoint)
            if branch.tip < stored:
                return
            proof = final_evidence(stored, branch.headers(height, stored), proof)
        elif branch.tip > checkpoint:
            # The vault delivers nothing from as many headers as a call carries.
            top = min(branch.tip, checkpoint + self.reach - (step == "approve"))
            proof = evidence(branch.headers(checkpoint + 1, top), proof)
        else:
            return
        name = "refund_delivery" if step == "approve" else "bitcoin_refund"
        self.call(self.forging, f"{step}_{'final_' if final else ''}{name}", arguments, proof)

    # The operator.

    def alerted(self, relayer, key, state):
        if self.quiet and (key, state) == ("quota", "raised"):
            # A checkpoint that follows a chain of thousands of blocks uses up the quota once more.
            self.at(60, self.buy)

    def drain(self):
        """Admissions of small deposits, for one, use up the vault's storage quota, until its operator buys more. Each
        leaf takes 64 bytes of quota besides its value."""
        quota = self.read["quota"]
        left, keep = quota["purchased"] - quota["used"], self.random.choice([0, 100, 200, 400])
        if left > keep + 68:
            while left > keep + 68:
                size = min(left - keep - 68, LONGEST_VALUE)
                self.vault.send("setStorage", localKey=f"7f40{next(self.numbers):08x}", value="00" * size)
                quota = self.vault.view()["quota"]
                left = quota["purchased"] - quota["used"]
            self.read = self.vault.view()
            self.note("the vault has", self.read["quota"], "of storage left")
            self.at(self.random.expovariate(1 / 1_200), self.buy)

    def play(self, hours):
        try:
            for relayer in self.relayers:
                relayer.start()
            while self.now < hours * 3_600:
                self.step()
            self.quiet, self.paused = True, False
            self.overtake()
            if self.shortage == "quota":
                self.buy()
            for relayer in self.relayers:
                self.back(relayer)
            self.catch_up()
        finally:
            self.end()


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("program", type=Path, help="the zeno-exec that check.sh builds")
    parser.add_argument("contract", type=Path, help="the directory with the contract's artifacts")
    parser.add_argument("--worlds", type=int, default=6)
    parser.add_argument("--first", type=int, default=1, help="the number of the first world")
    args = parser.parse_args()
    for seed in range(args.first, args.first + args.worlds):
        world = World(seed, args.program, args.contract)
        try:
            world.play(hours=2)
        except AssertionError as error:
            print("\n".join(world.story[-40:]))
            options = [(relayer.interval, relayer.refresh) for relayer in world.relayers]
            raise SystemExit(f"seed {seed}, intervals and refreshes {options}, shortage of {world.shortage}: {error}")
        print(f"RELAYER world {seed}: {world.pauses} pauses, {world.outages} outages, shortage of {world.shortage}, "
              f"checkpoint {world.read['checkpoint']} of {world.public.tip}, {len(world.calls[STRANGER])} and "
              f"{len(world.calls[OWNER])} calls by others")
        for relayer in world.relayers:
            calls = world.calls[relayer.account]
            print(f"  the {world.names[relayer.account]}: interval {relayer.interval} s, refresh {relayer.refresh}, "
                  f"{f'standby {relayer.standby}, ' if relayer.standby else ''}"
                  f"{len(relayer.nodes)} nodes, {relayer.restarts} restarts, {len(calls)} calls with "
                  f"{sum(gas for *_, gas in calls) / 1e6:.0f} M gas, of which "
                  f"{sum(gas for _, status, gas in calls if status != 'SUCCESS') / 1e6:.0f} M in "
                  f"{sum(status != 'SUCCESS' for _, status, _ in calls)} late ones, longest wait "
                  f"{relayer.longest_wait:.0%} of the time allowed, "
                  f"alerts {sorted({key for *_, key in relayer.alerts})}", flush=True)


if __name__ == "__main__":
    main()
