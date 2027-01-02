"""Random worlds for a deposit's payment on the vault with a light client, against a wallet of Bitcoin Core.

`light_wallet.py pay` pays for a deposit, or replaces the payment that waits. Two payments for one deposit would cost
the depositor the bitcoin twice, so of all that it has made only one may ever confirm. Here it is called at random, with
a higher fee or a lower one, while other things happen to the wallet and the node: blocks come with all of the mempool,
with some of it or with nothing, a block is replaced by another one, the wallet pays for something else and gets more
coins, Core's own `bumpfee` raises any of its payments, another transaction takes the coins of one that waits, and the
node starts again and drops what pays too little. Most of that also happens in the middle of a command, between two of
its questions to the node. After each step any two of the deposit's payments that are still possible have to spend a
coin in common.

Once some blocks have the payment, two wallets sign the payout of some deposits, which `send` sends again and again
with other fees. Of the others the depositor takes the bitcoin `back` after the CSV delay. Nothing else may spend a
deposit's output, neither another payment nor a fee, and in the end each one has to be spent.

A seed draws the same kinds of steps each time, but Core's own choices differ.

    python3 -B -m tests.light_wallet_world <empty directory> <bitcoind> [--worlds <n>] [--first <n>] [--steps <n>]
"""

import argparse
from collections import Counter, deque
from decimal import Decimal
from pathlib import Path
from random import Random
import shutil

from regtest import RegtestError, RPCError, require, start_regtest
from tests import regtest_vault_spv_core as core
from vault_evidence.light_owner import agreed
from vault_evidence.light_release import payout
from vault_evidence.light_wallet import Wallet, back, join, pay, send, sign
from vault_evidence.spv_deposit import payment

COINS = 6
# After how many blocks the depositor can take the bitcoin back.
DELAY = 20
# Why a step may leave everything as it is. The numbers are Core's, for a fee that it finds too high or too low.
KNOWN = {
    "pay": ("The node refuses the payment", "A block already has the payment", "has lost its coins to something else",
            "The wallet cannot pay", "spends the change of"),
    "send": ("The node refuses this fee", "The node refuses the payout", "The wallet has no confirmed coin",
             "The coin of"),
    "back": ("The node refuses the refund", "The chain holds no output of this payment",
             "The wallet knows no deposit among the outputs that this payment still has"),
}
LACKS = (-8, -26)
RATES = (1, 2, 3, 5, 8, 13, 21, 34, 55, 90)
# What a node takes that asks for 20 sats for a virtual byte, and keeps nothing when it stops.
DEAR = ("-persistmempool=0", "-minrelaytxfee=0.0002", "-incrementalrelayfee=0.0002")
WALLETS = ("miner", "depositor", "operator")
# How often each step comes, among all of them.
STEPS = {"pay": 30, "send": 16, "back": 8, "bump": 14, "double": 8, "all": 4, "some": 8, "empty": 8, "fork": 8,
         "spend": 14, "receive": 8, "again": 3}


# What can happen between two questions that a command asks its node.
MEANWHILE = ("all", "some", "empty", "fork", "fork", "double", "bump", "spend", "receive")


class Restless:
    """The node of a wallet's command. Now and then something happens before it answers, and what the command has heard
    until then no longer holds."""

    def __init__(self, world):
        self.world = world

    def call(self, method, *params, **more):
        self.world.meanwhile()
        return self.world.rpc.call(method, *params, **more)


class World:
    def __init__(self, bitcoind, directory, seed):
        self.bitcoind, self.directory = bitcoind, directory
        self.random, self.seen, self.index, self.made = Random(seed), Counter(), 0, set()
        # How often something happens in the middle of a command, and whether it has in the one that runs, which is None
        # while none does.
        self.nature, self.changed = Random(f"nature {seed}"), None
        self.rate = self.nature.choice([0, 0.02, 0.1])
        # The payments that blocks have for good, each with the place of the deposit's output, its signed payout if
        # there is one, and what may spend it.
        self.held = {}
        # The chain's height at the last look for what has spent them.
        self.tip = 110
        # What happened last, for whoever has to find out why a world has failed.
        self.story = deque(maxlen=60)
        self.start()
        try:
            for name in WALLETS:
                self.rpc.call("createwallet", name, timeout=60)
            self.rpc.call("generatetoaddress", 110, self.rpc.call("getnewaddress", wallet="miner"), timeout=60)
            for _ in range(COINS):
                self.receive()
            self.mine()
            self.begin()
        except BaseException:
            self.stop()
            raise

    def start(self, *options, **how):
        self.node = start_regtest(self.bitcoind, self.directory, options=options, **how)
        self.rpc = self.node.__enter__()
        self.wallet, self.other = (Wallet(Restless(self), name) for name in WALLETS[1:])

    def stop(self):
        self.node.__exit__(None, None, None)

    def begin(self):
        """The next deposit, of which nothing is paid yet."""
        self.index += 1
        shares = [each.share(self.index) for each in (self.wallet, self.other)]
        keys = [share["release"] for share in shares]
        for each in (self.other, self.wallet):
            found = join(each, self.index, keys, shares[0]["refund"], DELAY)
        sats = self.random.randrange(20_000, 3_000_000)
        self.terms = agreed({
            "chain": core.CHAIN_ID.hex(), "contract": core.CONTRACT_ID.hex(), "owner": core.DEPOSITOR.hex(),
            "asset": core.ZNN.hex(), "amount": 700_000_000, "sats": sats, "recipient": "42" * 32,
            "refundKey": found["refundKey"], "cooperativeKey": found["cooperativeKey"]}, DELAY)
        self.address, self.asked, self.made = found["address"], payment(self.rpc, self.terms), set()

    def call(self, method, *params):
        return self.rpc.call(method, *params, wallet="depositor")

    def mine(self, blocks=1, transactions=None):
        for _ in range(blocks):
            chosen = self.rpc.call("getrawmempool") if transactions is None else transactions
            self.rpc.call("generateblock", self.miner(), self.ordered(chosen))
            transactions = [] if transactions is not None else None

    def miner(self):
        """A new address each time, or a block could be the same as the one that it replaces."""
        return self.rpc.call("getnewaddress", wallet="miner")

    def ordered(self, transactions):
        """These transactions of the mempool and what they stand on, each after what it spends."""
        order = []

        def add(txid):
            if txid not in order:
                for parent in self.rpc.call("getmempoolentry", txid)["depends"]:
                    add(parent)
                order.append(txid)
        for txid in transactions:
            add(txid)
        return order

    def step(self):
        kind, = self.random.choices(tuple(STEPS), tuple(STEPS.values()))
        self.seen[kind] += 1
        self.story.append(kind)
        self.changed = 0 if kind in KNOWN else None
        try:
            self.take(kind)
        finally:
            self.changed = None

    def meanwhile(self):
        if self.changed is None or self.nature.random() >= self.rate:
            return
        before, self.changed = self.changed, None
        kind = self.nature.choice(MEANWHILE)
        self.story.append(f"meanwhile {kind}")
        self.seen["meanwhile"] += 1
        self.take(kind)
        self.changed = before + 1

    def take(self, kind):
        try:
            getattr(self, kind)()
        except RegtestError as error:
            if self.changed:
                # What the command has asked for can be gone by then, so it may end for any reason.
                self.story.append(f"{kind} ends: {error}")
                self.seen[f"{kind} ends early"] += 1
            elif isinstance(error, RPCError):
                require(kind in ("bump", "spend", "double") or kind == "pay" and error.code in LACKS,
                        f"{kind}: {error}")
                self.seen[f"{kind} {error.code}"] += 1
            else:
                known = [words for words in KNOWN.get(kind, ()) if words in str(error)]
                require(known, f"{kind}: {error}")
                self.seen[f"{kind}: {known[0]}"] += 1

    def pay(self):
        paid = pay(self.wallet, self.asked, self.random.choice(RATES))
        self.made.add(paid["txid"])
        self.story.append(str(paid))
        self.seen["paid again" if paid["replaced"] else "paid"] += 1

    def send(self):
        signed = [signed for _, signed, _ in self.held.values() if signed is not None]
        if signed:
            self.story.append(str(send(
                self.random.choice((self.wallet, self.other)), *self.random.choice(signed), self.random.choice(RATES))))
            self.seen["sent"] += 1

    def back(self):
        """A depositor may also take back what has a signed payout, once the delay has passed."""
        if self.held:
            txid = self.random.choice(list(self.held))
            taken = back(self.wallet, txid, DELAY, self.random.choice(RATES))
            self.story.append(f"{taken} of {txid}")
            self.held[txid][2].add(taken["txid"])
            self.seen["taken back"] += taken["sent"]

    def bump(self):
        waiting = [each["txid"] for each in self.call("listunspent", 0, 0)] + [
            txid for txid in sorted(self.made) if self.call("gettransaction", txid)["confirmations"] == 0]
        if waiting:
            txid = self.random.choice(waiting)
            self.story.append(f"{txid} becomes {self.call('bumpfee', txid)['txid']}")

    def double(self):
        """Another transaction takes a coin of one that waits, as one from a copy of the wallet would."""
        for txid in self.random.sample(waiting := sorted(self.rpc.call("getrawmempool")), len(waiting)):
            coin = self.rpc.call("getrawtransaction", txid, 1)["vin"][0]
            held = self.rpc.call("gettxout", coin["txid"], coin["vout"], False)
            if held is None or coin["txid"] in self.held or held["value"] < Decimal("0.002"):
                continue
            if self.call("getaddressinfo", held["scriptPubKey"]["address"])["ismine"]:
                raw = self.rpc.call("createrawtransaction", [{"txid": coin["txid"], "vout": coin["vout"]}],
                                    [{self.miner(): f"{held['value'] - Decimal('0.001')}"}])
                other = self.rpc.call("sendrawtransaction", self.call("signrawtransactionwithwallet", raw)["hex"])
                self.story.append(f"{other} takes the place of {txid}")
                self.seen["doubled"] += 1
                break

    def all(self):
        self.mine()

    def some(self):
        pool = sorted(self.rpc.call("getrawmempool"))
        self.mine(1, self.random.sample(pool, self.random.randrange(len(pool) + 1)))

    def empty(self):
        self.mine(self.random.randrange(1, 3), [])

    def fork(self):
        """One or two blocks give way to more, which have some of their transactions or none."""
        depth, height = self.random.randrange(1, 3), self.rpc.call("getblockcount")
        self.rpc.call("invalidateblock", self.rpc.call("getblockhash", height - depth + 1))
        pool = sorted(self.rpc.call("getrawmempool"))
        self.mine(1, self.random.sample(pool, self.random.randrange(len(pool) + 1)))
        self.mine(depth, [])

    def spend(self):
        sats = self.random.randrange(1_000, 4_000_000)
        self.story.append(self.call("sendtoaddress", self.miner(), f"{sats / 10**8:.8f}"))

    def receive(self):
        for wallet in (self.wallet, self.other):
            sats = self.random.randrange(5_000, 5_000_000)
            self.rpc.call("sendtoaddress", wallet.call("getnewaddress"), f"{sats / 10**8:.8f}", wallet="miner")

    def again(self):
        """The node starts again, and now and then asks for more than before."""
        self.stop()
        self.start(*self.random.choice(((), DEAR)), resume=True)
        for name in WALLETS:
            self.rpc.call("loadwallet", name, timeout=60)

    def check(self):
        """No two payments for the deposit could both confirm, and at most one has."""
        self.made |= {txid for received in self.call("listreceivedbyaddress", 0, False, False, self.address)
                      for txid in received["txids"]}
        possible = {}
        for txid in self.made:
            known = self.call("gettransaction", txid)
            if known["confirmations"] >= 0:
                possible[txid] = known["confirmations"], {
                    (coin["txid"], coin["vout"]) for coin in self.rpc.call("decoderawtransaction", known["hex"])["vin"]}
        for one, (_, coins) in possible.items():
            for other, (_, others) in possible.items():
                require(one == other or coins & others,
                        f"Both {one} with {sorted(coins)} and {other} with {sorted(others)} could confirm")
        require(sum(blocks > 0 for blocks, _ in possible.values()) <= 1, "Two payments have confirmed")
        # After some more blocks nothing of this payment can change, and the next deposit begins.
        for txid, (blocks, _) in possible.items():
            if blocks > 3:
                self.seen["deposits"] += 1
                self.hold(txid, self.rpc.call("getblockcount") - blocks + 1)
                self.begin()
                break
        self.spent()

    def hold(self, txid, height):
        """Core's `bumpfee` can move the deposit's output, and then the vault takes no deposit and nobody signs."""
        outputs = self.rpc.call("getrawtransaction", txid, 1, self.rpc.call("getblockhash", height))["vout"]
        place, = (output["n"] for output in outputs if output["scriptPubKey"].get("address") == self.address)
        signed, may = None, {None}
        if place == 0 and self.random.random() < 0.6:
            asked = payout(self.rpc, self.terms, bytes.fromhex(txid)[::-1], height)
            asked["before"] = height + DELAY
            psbt = None
            for signer in (self.wallet, self.other) * 2:
                psbt = sign(signer, asked, 1, psbt)["psbt"]
            signed = asked, psbt
            may.add(self.rpc.call("decodepsbt", psbt)["tx"]["txid"])
        self.held[txid] = place, signed, may

    def spent(self):
        """What spends the deposits' outputs, in the mempool and in the blocks that can have changed since the last
        look."""
        before, self.tip = self.tip, self.rpc.call("getblockcount")
        blocks = [(self.tip - height + 1, self.rpc.call("getblock", self.rpc.call("getblockhash", height), 2)["tx"])
                  for height in range(min(before, self.tip) - 4, self.tip + 1)]
        waiting = [self.rpc.call("getrawtransaction", txid, 1) for txid in self.rpc.call("getrawmempool")]
        for depth, transactions in (*blocks, (0, waiting)):
            for transaction in transactions:
                for coin in transaction["vin"]:
                    place, _, may = self.held.get(coin.get("txid"), (None, None, ()))
                    if place is None or place != coin["vout"]:
                        continue
                    require(transaction["txid"] in may, f"{transaction['txid']} spends the deposit of {coin['txid']}")
                    if depth > 3:
                        self.seen["ended"] += 1
                        del self.held[coin["txid"]]

    def end(self):
        """Whatever is still there goes out with a high fee."""
        self.receive()
        for _ in range(DELAY):
            self.mine()
            self.spent()
        for txid, (place, signed, may) in list(self.held.items()):
            if self.rpc.call("gettxout", txid, place, True) is not None:
                if self.random.random() < 0.5 and signed is not None:
                    send(self.other, *signed, 100)
                else:
                    may.add(back(self.wallet, txid, DELAY, 100)["txid"])
            self.mine()
            self.spent()
        for _ in range(4):
            self.mine()
            self.spent()
        require(not self.held, f"Nothing has spent the deposits of {', '.join(self.held)}")


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("directory", type=Path)
    parser.add_argument("bitcoind", type=Path)
    parser.add_argument("--worlds", type=int, default=2)
    parser.add_argument("--first", type=int, default=1)
    parser.add_argument("--steps", type=int, default=300)
    args = parser.parse_args()
    for seed in range(args.first, args.first + args.worlds):
        directory = args.directory / f"world-{seed}"
        directory.mkdir()
        world = World(args.bitcoind, directory, seed)
        try:
            for number in range(args.steps):
                try:
                    world.step()
                    world.check()
                except (RegtestError, RPCError) as error:
                    print("\n".join(world.story), flush=True)
                    raise RegtestError(f"World {seed}, step {number}: {error}") from error
            world.end()
        finally:
            world.stop()
        shutil.rmtree(directory)
        print(f"PASS: world {seed}", dict(sorted(world.seen.items())), flush=True)


if __name__ == "__main__":
    main()
