"""A Bitcoin node, a Zenon wallet and a signer in memory, for the tests of the two operators' programs.

A test lists what happens in the world. Each time a program waits, the next
of these events takes place, so the test decides exactly what a program sees.
"""

from decimal import Decimal
from hashlib import sha256
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

from lane_a.signer import SignerRefusal
from lane_a.swap import SwapRecord, Terms, WalletUnavailable, ZenonRefusal, payout_transaction, transaction_id
from lane_a.timing import DisclosureBudget, RefundBudget, ZenonLockObservation
from regtest import RegtestError

GENESIS, BASE_POINT, POINT, PTLC_ID = "9e" * 32, "03" + "7b" * 32, "7a" * 32, "ce" * 32
OUTPOINT = {"txid": "f0" * 32, "vout": 1}
VAULT_SCRIPT, PAYOUT_SCRIPT = "5120" + "aa" * 32, "5120" + "bb" * 32
DEPOSITOR_KEY, COUNTERPARTY_KEY, REFUND_KEY = "02" + "d0" * 32, "03" + "c0" * 32, "02" + "e0" * 32
ZENON_ADDRESS = "z1" + "q" * 38
TERMS = Terms(
    GENESIS, 1777, 100_000, "12345", "zts1znn", 43_200, 5,
    RefundBudget(lock_confirmations=31, refund_inclusion_blocks=3, refund_confirmations=1, zenon_claim_seconds=900,
                 bitcoin_block_seconds=1_200, tolerance=1e-6),
    DisclosureBudget(funding_confirmations=2, bitcoin_inclusion_blocks=3, payout_confirmations=1,
                     bitcoin_wait_seconds=4_800, zenon_claim_seconds=900, bitcoin_block_seconds=1_200))
PAYOUT_TXID = transaction_id(payout_transaction(OUTPOINT, TERMS.vault_sats, PAYOUT_SCRIPT))


class FakeBitcoin:
    """A chain of blocks that hold txids, a mempool, and the vault. Its funding is in block 101."""

    def __init__(self):
        self.blocks, self.stale, self.made = [], {}, 0
        # What the node has, what the program gave it first, and what its peers have heard of.
        self.mempool, self.sent, self.announced = [], [], []
        # How each peer differs from one that follows the chain, and how many blocks that chain has more than the node.
        self.peers, self.missing = [{}], 0
        self.refusals = []
        # What the node expects a place in that many blocks to cost, in BTC per 1,000 vB.
        # What the node expects a place in so many blocks to cost, by its mempool, and by past blocks if that differs.
        self.feerates, self.past_feerates = {}, None
        # The height below which the node has only the headers.
        self.pruned = 0
        # How much more a transaction pays in the eyes of this node alone.
        self.deltas = {}
        # Whether its wallets lack the program's keys, as on a node that another one has taken the place of.
        self.lacks_keys = False
        for _ in range(101):
            self.mine()
        self.mine(OUTPOINT["txid"])

    def mine(self, *txids, at=None):
        self.made += 1
        self.blocks.append({"hash": f"{self.made:064x}", "tx": list(txids), "time": time.time() if at is None else at,
                            "previousblockhash": self.blocks[-1]["hash"] if self.blocks else None})
        self.mempool = [txid for txid in self.mempool if txid not in txids]

    def mine_empty(self, count):
        for _ in range(count):
            self.mine()

    def reorganize(self, depth, *blocks):
        for _ in range(depth):
            block = self.blocks.pop()
            self.stale[block["hash"]] = block
        for txids in blocks:
            self.mine(*txids)

    def crash(self):
        """The node comes back without its last block. The transactions of its wallet are in its mempool again, but it
        does not tell its peers. Returns a function that brings the block back."""
        self.announced.clear()
        self.deltas.clear()
        block = self.blocks.pop()
        return lambda: self.blocks.append(block)

    def height_of(self, txid):
        return next((height for height, block in enumerate(self.blocks) if txid in block["tx"]), None)

    def spends(self, txid):
        return txid == PAYOUT_TXID or txid.startswith("refund")

    def counted_fee(self, refund):
        return TERMS.vault_sats - int(refund[len("refund-"):]) + self.deltas.get(refund, 0)

    def offer_payout(self):
        """A peer has the payout with a large child. That pays less per vB than any refund, so the node takes it only if
        there is none, or one that pays nothing in its own eyes."""
        refunds = [txid for txid in self.mempool if txid.startswith("refund")]
        if all(self.counted_fee(txid) == 0 for txid in refunds):
            self.mempool = [txid for txid in self.mempool if txid not in refunds] + [PAYOUT_TXID]

    def call(self, method, *params, wallet=False):
        return getattr(self, method)(*params)

    def batch(self, *calls):
        answers = []
        for method, *params in calls:
            try:
                answers.append(getattr(self, method)(*params))
            except RegtestError as error:
                answers.append(error)
        return answers

    def getblockcount(self):
        return len(self.blocks) - 1

    def getblockhash(self, height):
        return GENESIS if height == 0 else self.blocks[height]["hash"]

    def getbestblockhash(self):
        return self.blocks[-1]["hash"]

    def getpeerinfo(self):
        known = self.getblockcount() + self.missing
        return [{"inbound": False, "lastrecv": time.time(), "synced_headers": known, **peer} for peer in self.peers]

    def getblockheader(self, block):
        if block in self.stale:
            return {"height": -1, "confirmations": -1}
        for height, known in enumerate(self.blocks):
            if known["hash"] == block:
                return {**known, "height": height, "confirmations": len(self.blocks) - height, "tx": None}
        raise RegtestError("getblockheader: RPC error -5")

    def getblock(self, block, verbosity):
        known = next(known for known in self.blocks if known["hash"] == block)
        if self.blocks.index(known) < self.pruned:
            raise RegtestError("getblock: RPC error -1")
        return known

    def gettxout(self, txid, vout, with_mempool):
        height = self.height_of(txid)
        spent = any(self.spends(spender) for block in self.blocks for spender in block["tx"])
        if height is None or spent or (with_mempool and any(map(self.spends, self.mempool))):
            return None
        return {"bestblock": self.getbestblockhash(), "confirmations": len(self.blocks) - height,
                "value": Decimal(TERMS.vault_sats) / 100_000_000, "scriptPubKey": {"hex": VAULT_SCRIPT}}

    def getmempoolentry(self, txid):
        if txid not in self.mempool:
            raise RegtestError("getmempoolentry: RPC error -5")
        return {}

    def getrawtransaction(self, txid, verbose, block=None):
        assert verbose is False, "The programs need the transaction itself"
        if txid not in (self.mempool if block is None else self.getblock(block, 1)["tx"]):
            raise RegtestError("getrawtransaction: RPC error -5")
        return f"raw-{txid}"

    def decoderawtransaction(self, raw):
        return {"txid": raw[len("raw-"):]}

    def sendrawtransaction(self, raw, maxfeerate=None):
        """Takes a transaction, also again, unless the test has listed a refusal for this attempt."""
        txid = raw[len("raw-"):]
        # The node's own limit could be lower than what the refund has to pay.
        assert maxfeerate == (0 if txid.startswith("refund") else None)
        if self.refusals and self.refusals.pop(0):
            raise RegtestError("sendrawtransaction: RPC error -26")
        if txid not in self.mempool:
            if txid.startswith("refund"):
                # A payout in the mempool pays up to the whole vault.
                if self.counted_fee(txid) < (TERMS.vault_sats if PAYOUT_TXID in self.mempool else 129):
                    raise RegtestError("sendrawtransaction: RPC error -26, below the least fee")
                self.mempool = [known for known in self.mempool if not self.spends(known)]
            self.sent.append(raw)
            self.mempool.append(txid)
        if txid not in self.announced:
            self.announced.append(txid)
        return txid

    def getprioritisedtransactions(self):
        return {txid: {"fee_delta": delta, "in_mempool": txid in self.mempool} for txid, delta in self.deltas.items()}

    def prioritisetransaction(self, txid, unused, sats):
        assert unused == 0
        self.deltas[txid] = self.deltas.get(txid, 0) + sats
        return True

    def getnewaddress(self, *_):
        return "an-address"

    def estimatesmartfee(self, blocks, mode="economical", options=None):
        past = self.feerates if self.past_feerates is None else self.past_feerates
        known = {"block_policy": [past], "mempool_policy": [self.feerates]}.get(
            (options or {}).get("fee_rate_estimator"), [past, self.feerates])
        feerates = [Decimal(feerates[blocks]) for feerates in known if blocks in feerates]
        if not feerates:
            return {"blocks": 0, "errors": ["Insufficient data or no feerate found"]}
        return {"blocks": blocks, "feerate": min(feerates)}

    def validateaddress(self, address):
        return {"scriptPubKey": PAYOUT_SCRIPT}

    def decodescript(self, script):
        return {"address": "an-address"}

    def getaddressinfo(self, address):
        return {"ismine": not self.lacks_keys}


class FakeZenon:
    """One party's wallet on a chain with a Momentum every ten seconds and at most one lock."""

    address = ZENON_ADDRESS

    def __init__(self):
        self.height, self.lock_height, self.open, self.block = 1_000, 1_000, False, None
        # The time of the first Momentum. The last one is not older than the real time.
        self.start = int(time.time()) - 10 * self.height
        # The lock that the wallet has made, while the chain holds it, also after someone has closed it.
        self.ptlc_id = PTLC_ID
        self.closings = 0
        self.changes = {}
        self.down, self.znn, self.last_words = False, int(TERMS.znn_amount), False
        # What the account can use for its blocks, and what a call that opens a lock costs of that.
        self.available, self.price = 220_500, 73_500

    def advance(self, momentums):
        self.height += momentums

    def expire(self):
        self.height = max(self.height, self.lock_height + TERMS.lock_seconds // 10)

    def vanish(self):
        """The other party opens or reclaims the lock."""
        self.open = False

    def drop_lock(self):
        """A longer chain does not hold the lock."""
        self.open, self.ptlc_id = False, None

    def drop_block(self):
        """A longer chain drops the unlock or the reclaim, and the lock is back."""
        self.open, self.block = True, None

    def go_down(self):
        self.down = True

    def come_back(self):
        self.down = False

    def go_down_after_the_next_call(self):
        """The chain takes the call, and the wallet does not hear of it."""
        self.last_words = True

    def timestamp(self):
        if self.down:
            raise WalletUnavailable("The Zenon node is down")
        return self.start + 10 * self.height

    def balance(self, token):
        self.timestamp()
        return self.znn if token == TERMS.znn_token else 0

    def plasma(self):
        self.timestamp()
        return self.available, self.price

    @property
    def expiry(self):
        return self.start + 10 * self.lock_height + TERMS.lock_seconds

    def observe(self, ptlc_id):
        lock = {"expiry": self.expiry, "lock_sha256": "1c" * 32, "amount": TERMS.znn_amount, "token": TERMS.znn_token,
                "recipient": ZENON_ADDRESS, "point_type": 1, "point": POINT, "lock_height": self.lock_height,
                **self.changes} if self.open and ptlc_id == self.ptlc_id else {}
        return ZenonLockObservation(1777, f"{self.height:064x}", self.height, self.timestamp(), ptlc_id, **lock)

    def lock(self, *, amount, token, recipient, point, expiry):
        self.timestamp()
        self.open, self.lock_height, self.ptlc_id = True, self.height, PTLC_ID
        return self.ptlc_id

    def find_lock(self, point, confirmations):
        self.timestamp()
        return self.ptlc_id if (point, confirmations) == (POINT, TERMS.refund.lock_confirmations) else None

    def close(self, allowed, op):
        if self.block is None:
            if not self.open or not allowed:
                raise ZenonRefusal(f"The Zenon wallet refused {op}: no")
            self.closings += 1
            self.open, self.block = False, f"{op}-{self.closings}"
            if self.last_words:
                self.down, self.last_words = True, False
                self.timestamp()
        return self.block

    def unlock(self, ptlc_id, secret):
        return self.close(self.timestamp() < self.expiry and ptlc_id == self.ptlc_id, "unlock")

    def reclaim(self, ptlc_id):
        return self.close(self.timestamp() >= self.expiry and ptlc_id == self.ptlc_id, "reclaim")

    def payment(self, ptlc_id):
        self.timestamp()
        return self.block if ptlc_id == self.ptlc_id and (self.block or "").startswith("unlock") else None


class FakeSigner:
    """A signer's order of requests, with invented values. The other party's nonce and partial signature are valid
    unless they are zero."""

    def __init__(self, state):
        self.state, self.requests, self.rounds, self.secret = state, [], 0, False

    def __call__(self, op, **fields):
        self.requests.append(op)
        return getattr(self, op)(**fields)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        pass

    def public_key(self):
        return {"pubkey": COUNTERPARTY_KEY}

    def new_secret(self, peer_pubkey):
        assert peer_pubkey == DEPOSITOR_KEY
        if self.secret:
            raise SignerRefusal("new_secret", "session_already_initialized")
        self.secret = True
        return {"base_point": BASE_POINT, "point": POINT}

    def swap_point(self, base_point):
        if base_point != BASE_POINT:
            raise SignerRefusal("swap_point", "odd_adaptor_point")
        return {"point": POINT}

    def abort(self):
        self.secret = False
        return {"aborted": True}

    def begin(self, base_point, **_):
        assert base_point == BASE_POINT
        self.rounds += 1
        return {"pubnonce": f"{self.rounds:0132x}"}

    def discard(self, pubnonce):
        return {"discarded": True}

    def sign(self, pubnonce, peer_pubnonce):
        if not int(peer_pubnonce, 16):
            raise SignerRefusal("sign", "invalid_nonce_contribution")
        return {"partial_adaptor_sig": "9a" * 32}

    def combine(self, pubnonce, peer_partial_adaptor_sig):
        if not int(peer_partial_adaptor_sig, 16):
            raise SignerRefusal("combine", "invalid_partial_signature")
        kept = self.state / f"presignature-{sha256(bytes.fromhex(pubnonce)).hexdigest()}"
        kept.write_text(json.dumps({"point": POINT, "presig": "9c" * 65, "spend": {}}))
        return {"partial_adaptor_sig": "9b" * 32}

    def adapt(self, pubnonce):
        if not self.secret:
            raise SignerRefusal("adapt", "unavailable_secret")
        return {"tx": f"raw-{PAYOUT_TXID}"}

    def extract(self, confirmed_tx, **_):
        return {"secret": "5e" * 32}


class ProgramTestCase(unittest.TestCase):
    """Runs a program's object in memory. `module` names the program."""

    module = None

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.state = Path(directory.name)
        self.bitcoin, self.zenon, self.signer = FakeBitcoin(), FakeZenon(), FakeSigner(self.state)
        self.events, self.steps = [], []

        def log(_, event, **fields):
            self.events.append((event, fields.get("reason")))

        self.replace(connect=lambda *_: self.bitcoin, open_wallet=Mock(), PinnedTls=Mock(), log=log,
                     SignerProcess=lambda *_: self.signer)
        for target, value in (("lane_a.swap.log", log), ("lane_a.swap.time.sleep", self.wait)):
            self.enter(patch(target, value))

    def enter(self, patcher):
        patcher.start()
        self.addCleanup(patcher.stop)

    def replace(self, **values):
        self.enter(patch.multiple(self.module, **values))

    def wait(self, _):
        if not self.steps:
            self.fail(f"The program still waits after the last event: {self.events[-3:]}")
        step = self.steps.pop(0)
        if step is not None:
            step()

    def fill_the_disk(self):
        """The program can write nothing into its record any more."""
        self.disk = patch("lane_a.swap.replace_private", side_effect=OSError(28, "No space left on device"))
        self.enter(self.disk)

    def empty_the_disk(self):
        self.disk.stop()

    def with_each_call_lost(self, play):
        """Plays a swap once for each call to the Bitcoin node and to the Zenon wallet. That one gets no answer, and the
        next look at the same gets one again."""
        def lose(number):
            """Has the call with this number fail. Returns how many calls there have been."""
            made = 0

            def unreliable(ask):
                def call(*params, **options):
                    nonlocal made
                    made += 1
                    if made == number:
                        self.steps.insert(0, None)
                        raise WalletUnavailable("No answer")
                    return ask(*params, **options)
                return call
            self.bitcoin.call = unreliable(self.bitcoin.call)
            for name in ("balance", "plasma", "timestamp", "observe", "lock", "find_lock", "unlock", "reclaim",
                         "payment"):
                setattr(self.zenon, name, unreliable(getattr(self.zenon, name)))
            return lambda: made
        number, calls = 0, lambda: 0
        while number <= calls():
            self.again()
            calls = lose(number)
            with self.subTest(lost=number):
                play()
            number += 1
        # Without any of them lost, and then with each.
        self.assertGreater(number, 10)

    def again(self):
        """The same test case as before its first program, for another variant."""
        self.doCleanups()
        self.setUp()

    def record(self, **values):
        self.opened = SwapRecord(self.state, resume=False)
        self.addCleanup(self.opened.close)
        self.opened.update(**values)
        return self.opened

    def reopened(self):
        """What a new process reads after the last one has crashed."""
        self.opened.close()
        self.opened = SwapRecord(self.state, resume=True)
        self.addCleanup(self.opened.close)
        return self.opened

    def reasons(self, event):
        return [reason for name, reason in self.events if name == event]
