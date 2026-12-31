"""Checks which keys a wallet takes for a deposit's output, and which payouts it signs."""

from contextlib import redirect_stdout
from decimal import Decimal
import io
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
from types import SimpleNamespace
import unittest
from unittest import mock

from regtest import RegtestError, RPCError
from vault_evidence import light_wallet
from vault_evidence.light_wallet import ACCOUNT, Wallet, check, join, same

PAGE = Path(__file__).resolve().parents[1] / "research/zeno-multi-asset-vault/contract-light-client/README.md"
PLACES = {"own": "[0a1b2c3d/86h/1h/0h]", "other": "[4e5f6071/86h/1h/0h]"}
PAYOUT = {"txid": "aa" * 32, "vout": 0, "height": 100, "sats": 1_000, "script": "5120" + "42" * 32, "before": 106}


def key(who, branch, index=0):
    return f"{PLACES[who]}tpub{who}/{branch}/{index}"


def node(**answers):
    """A node that answers each method with a value or a function."""
    def call(method, *params, wallet=None, timeout=None, limit=None):
        answer = answers[method]
        return answer(*params) if callable(answer) else answer
    return SimpleNamespace(call=call)


def holding(mempool):
    """Core's answer about one transaction of the mempool."""
    def entry(txid):
        if txid not in mempool:
            raise RPCError("getmempoolentry", -5)
        return {"vsize": 150}
    return entry


def wallet(**answers):
    shown = [{"desc": f"{kind}({PLACES['own']}tpubown/{branch}/*)#abcdefgh"}
             for kind in ("wpkh", "tr") for branch in (0, 1)]
    return Wallet(node(gethdkeys=[{"descriptors": shown, "xprv": "tprvown"}], **answers), "vault")


class KeyTests(unittest.TestCase):
    def test_shares_keys_that_no_address_of_the_wallet_has(self):
        self.assertEqual(wallet().share(7), {"release": key("own", 2, 7), "refund": key("own", 3, 7)})

    def test_asks_for_the_private_key_only_to_join(self):
        asked = []

        def keys(options):
            asked.append(options["private"])
            return [{"descriptors": [{"desc": f"tr({PLACES['own']}tpubown/0/*)#abcdefgh"}]}]

        watching = Wallet(node(gethdkeys=keys, decodescript={"address": "bc1p"}), "vault")
        watching.share(0)
        self.assertEqual(asked, [False])
        with mock.patch.multiple(light_wallet, descriptor=mock.DEFAULT, taproot=mock.DEFAULT,
                                 output=lambda *_: ("bc1p", bytes(32), bytes(32))), \
                self.assertRaisesRegex(RegtestError, "no private keys"):
            join(watching, 0, [key("own", 2), key("other", 2)], key("other", 3), 6)
        self.assertEqual(asked, [False, False, True])

    def test_needs_a_taproot_account(self):
        self.assertIsNone(ACCOUNT.fullmatch("tr([0a1b2c3d/86h/1h/0h]tpub/1/*)#abcdefgh"))
        with self.assertRaisesRegex(RegtestError, "no Taproot account"):
            Wallet(node(gethdkeys=[{"descriptors": [{"desc": "wpkh([0a1b2c3d/84h/1h/0h]tpub/0/*)#abcdefgh"}]}]),
                   "vault").share(0)

    def test_joins_only_with_the_keys_of_one_deposit_and_with_its_own(self):
        own, other, refund = key("own", 2), key("other", 2), key("other", 3)
        for keys, back, delay, reason in (
                ([own], refund, 6, "at least two signers"),
                ([own, other, own], refund, 6, "each only once"),
                ([own, key("other", 2, 1)], refund, 6, "as `share 0` shows them"),
                ([own, key("other", 3)], refund, 6, "as `share 0` shows them"),
                ([own, other], key("other", 2), 6, "as `share 0` shows them"),
                ([own, "tpubother"], refund, 6, "as `share 0` shows them"),
                ([own, f"{other}),pk({refund}"], refund, 6, "as `share 0` shows them"),
                ([own, other], refund, 0, "CSV delay"),
                ([own, other], refund, 65_536, "CSV delay"),
                ([other, key("other", 2).replace("4e", "5e")], refund, 6, "None of the keys")):
            with self.subTest(keys=keys, back=back, delay=delay), self.assertRaisesRegex(RegtestError, reason):
                join(wallet(), 0, keys, back, delay)
        # The shortest and the longest delay are no reason.
        for delay in (1, 65_535):
            with self.assertRaisesRegex(RegtestError, "None of the keys"):
                join(wallet(), 0, [other, key("other", 2).replace("4e", "5e")], refund, delay)


class PayoutTests(unittest.TestCase):
    def test_looks_again_whether_the_payout_has_the_next_blocks(self):
        def at(tip, height=100, minutes=10):
            return node(gettxout={"bestblock": "bb", "confirmations": tip - height + 1},
                        getblockheader={"height": tip, "time": int(time.time()) - 60 * minutes})

        # The next block is 104, and 104 and 105 are left.
        check(at(103), PAYOUT, 2)
        for tip, left in ((104, 1), (105, 0), (300, 0)):
            with self.assertRaisesRegex(RegtestError, f"has {left} blocks for itself, and it needs 2"):
                check(at(tip), PAYOUT, 2)
        for height in (99, 101):
            with self.assertRaisesRegex(RegtestError, "another block"):
                check(at(103, height), PAYOUT, 2)
        with self.assertRaisesRegex(RegtestError, "has spent the output"):
            check(node(gettxout=None), PAYOUT, 2)
        # The network may be further on than a node that has lost it.
        with self.assertRaisesRegex(RegtestError, "no block for 181 minutes"):
            check(at(103, minutes=181), PAYOUT, 2)

    def test_tells_the_payout_from_any_other_transaction(self):
        made = {}

        def create(inputs, outputs, locktime, replaceable, version, psbt_version):
            made.update(inputs=inputs, outputs=outputs, version=version, rest=(locktime, replaceable, psbt_version))
            return "payout"

        decoded = {"payout": {"tx": {"txid": "01"}}, "signed": {"tx": {"txid": "01"}}, "other": {"tx": {"txid": "02"}},
                   "version 2": {"psbt_version": 2}}
        rpc = node(createpsbt=create, decodepsbt=decoded.get, decodescript=lambda script: {"address": script})
        self.assertEqual([same(rpc, psbt, PAYOUT) for psbt in ("signed", "other", "version 2")], [True, False, False])
        self.assertEqual(made, {
            "inputs": [{"txid": "aa" * 32, "vout": 0, "sequence": 0xFFFFFFFD}], "version": 3, "rest": (0, True, 0),
            "outputs": [{PAYOUT["script"]: "0.00001000"}, {light_wallet.ANCHOR: "0"}]})

    def test_pays_the_fee_from_the_coin_that_pays_it_already(self):
        coins = [{"txid": "c1", "vout": 0, "amount": Decimal("0.1"), "spendable": False},
                 {"txid": "c2", "vout": 1, "amount": Decimal("0.02"), "spendable": True},
                 {"txid": "c3", "vout": 2, "amount": Decimal("0.03"), "spendable": True}]
        self.assertEqual(light_wallet._coin(wallet(gettxspendingprevout=[{}], listunspent=coins), "01"),
                         ({"txid": "c3", "vout": 2}, Decimal("0.03")))
        # Something in the mempool spends the payout's anchor, and so it does with the coin that it pays with.
        held = {"value": Decimal("0.01"), "scriptPubKey": {"address": "own"}}
        paying = {"gettxspendingprevout": lambda asked: [{"spendingtxid": "02"} if asked == [{"txid": "01", "vout": 1}]
                                                         else {}],
                  "listunspent": lambda least: coins if least < 2 else [],
                  "getrawtransaction": {"vin": [{"txid": "01", "vout": 1}, {"txid": "c4", "vout": 0}]},
                  "gettxout": lambda txid, vout, mempool: held if (txid, vout, mempool) == ("c4", 0, False) else None}
        for ismine, coin in ((True, "c4"), (False, "c3")):
            found, _ = light_wallet._coin(wallet(**paying, getaddressinfo={"ismine": ismine}), "01")
            self.assertEqual(found["txid"], coin)
        with self.assertRaisesRegex(RegtestError, "no confirmed coin"):
            light_wallet._coin(wallet(gettxspendingprevout=[{}], listunspent=coins[:1]), "01")

    def test_signs_only_with_a_key_of_the_release(self):
        found = {"musig2_participant_pubkeys": [{"participant_pubkeys": ["02", "03"]}]}
        nonces = []
        own = wallet(utxoupdatepsbt="asked", walletprocesspsbt=lambda psbt, *_: {"psbt": f"{psbt} and signed"},
                     decodepsbt=lambda _: {"inputs": [{**found, "musig2_pubnonces": nonces}]},
                     finalizepsbt={"complete": False})
        with mock.patch.multiple(light_wallet, check=mock.DEFAULT, unsigned=mock.DEFAULT, same=lambda *_: True):
            for psbt in (None, "given"):
                nonces.clear()
                with self.assertRaisesRegex(RegtestError, "does not hold a key of the output's release"):
                    light_wallet.sign(own, PAYOUT, 2, psbt)
                nonces.append("nonce")
                self.assertEqual(light_wallet.sign(own, PAYOUT, 2, psbt), {
                    "psbt": f"{psbt or 'asked'} and signed", "signers": 2, "nonces": 1, "signatures": 0,
                    "complete": False})

    def test_the_fee_leaves_an_output_that_nodes_relay(self):
        """Both transactions that pay their own fee here have one output, which takes what the fee leaves."""
        made = []

        def create(inputs, outputs, *rest):
            made.append((inputs, outputs, rest))
            return "raw"

        sizes = {"final": {"txid": "01", "vsize": 100}, "child": {"txid": "02", "vsize": 151}}
        shared = {"decoderawtransaction": sizes.get, "createrawtransaction": create, "createpsbt": create}
        own = wallet(**shared, getrawchangeaddress="change", finalizepsbt={"complete": True, "hex": "final"},
                     signrawtransactionwithwallet={"complete": True, "hex": "child"},
                     submitpackage={"package_msg": "success", "tx-results": {}})

        def send(sats):
            coin = {"txid": "c1", "vout": 3}, Decimal(sats) / 10**8
            with mock.patch.multiple(light_wallet, same=lambda *_: True, _coin=lambda *_: coin):
                return light_wallet.send(own, PAYOUT, "psbt", 1.5)

        # The package has 251 bytes, and a part of a satoshi counts as a whole one.
        self.assertEqual(send(330 + 377), {"txid": "01", "feeTxid": "02", "fee": 377})
        self.assertEqual(made[-1], ([{"txid": "01", "vout": 1}, {"txid": "c1", "vout": 3}],
                                    [{"change": "0.00000330"}], (0, True, 3)))
        for sats, fee in ((329 + 377, 377), (329, 0)):
            with self.assertRaisesRegex(RegtestError, f"The coin of {sats} sats cannot pay {fee} sats"):
                send(sats)

        # A refund, whose output somebody has moved behind one without an address and one of the wallet's own.
        labels = {"savings": ["savings"], "deposit": ["vault 3"]}
        found = [{}, {"address": "savings"}, {"address": "deposit"}]

        def back(sats, before=None, later=(), spent=0, known=False):
            """The output lies behind so many that somebody has spent already."""
            held = [None] * spent + [{"scriptPubKey": script, "value": Decimal(sats) / 10**8, "confirmations": 6}
                                     for script in found]

            def paid(txid):
                if not known:
                    raise RPCError("gettransaction", -5)
                return {"hex": "payment"}

            sizes["payment"] = {"vout": held}
            return light_wallet.back(wallet(
                **shared, gettxout=lambda txid, vout, mempool: held[vout] if vout < len(held) and not mempool else None,
                gettransaction=paid,
                getaddressinfo=lambda address: {"labels": labels[address]}, getnewaddress="own", utxoupdatepsbt="psbt",
                walletprocesspsbt={"complete": True, "hex": "child"}, getblockcount=105, sendrawtransaction="02",
                testmempoolaccept=[{"allowed": True, "txid": "02"}], getmempooldescendants=lambda txid: list(later),
                gettxspendingprevout=[{} if before is None else {"spendingtxid": before}]), "aa" * 32, 6, 1.5)

        self.assertEqual(back(330 + 227), {"txid": "02", "sent": True, "sats": 330})
        self.assertEqual(made[-1], ([{"txid": "aa" * 32, "vout": 2, "sequence": 6}], [{"own": "0.00000330"}],
                                    (0, True, 2)))
        self.assertEqual(back(330 + 227, "03"), {"txid": "02", "sent": True, "sats": 330})
        # In a payment with thousands of outputs it can lie anywhere.
        for spent, known in ((3_000, False), (3_000, True), (0, True)):
            self.assertEqual(back(330 + 227, spent=spent, known=known)["sats"], 330)
            self.assertEqual(made[-1][0][0]["vout"], spent + 2)
        self.assertEqual(back(330 + 227, "03", ["04"])["dropped"], ["04"])
        with self.assertRaisesRegex(RegtestError, "The output of 556 sats cannot pay 227 sats"):
            back(329 + 227)
        # None of what is left is a deposit's, or nothing is left.
        found.pop()
        with self.assertRaisesRegex(RegtestError, "The wallet knows no deposit among the outputs that this payment still"):
            back(330 + 227)
        found.clear()
        for known in (False, True):
            with self.assertRaisesRegex(RegtestError, "The chain holds no output of this payment, or something has spent"):
                back(330 + 227, spent=3, known=known)

    def test_pays_with_no_output_of_a_deposit(self):
        """Core counts them among the wallet's coins, but the wallet alone cannot sign for them."""
        coins = [{"txid": "c1", "vout": 0, "label": "vault 7", "amount": Decimal("0.1"), "spendable": True},
                 {"txid": "c2", "vout": 1, "label": "savings", "amount": Decimal("0.02"), "spendable": True},
                 {"txid": "c3", "vout": 2, "amount": Decimal("0.03"), "spendable": True}]
        locked = []

        def lock(unlock, held, persistent):
            self.assertEqual((unlock, persistent), (False, True))
            locked.extend(coin["txid"] for coin in held)

        def unspent(least):
            """A coin that a block has waits for none, and what no block has yet needs the lock as well."""
            return [coin for coin in coins if coin["txid"] not in locked and least <= coin.get("confirmations", 6)]

        paying = wallet(gettxspendingprevout=[{}], listunspent=unspent, lockunspent=lock)
        self.assertEqual(light_wallet._coin(paying, "01")[0], {"txid": "c3", "vout": 2})
        self.assertEqual(locked, ["c1"])

        # Before the payment, and then what the payment itself has made.
        def send(*_):
            self.assertEqual(locked, ["c1"])
            return {"complete": True, "txid": "c4", "hex": "raw c4"}

        def broadcast(raw):
            self.assertEqual(raw, "raw c4")
            coins.append({"txid": "c4", "vout": 0, "label": "vault 8", "amount": Decimal("0.01"), "spendable": True,
                          "confirmations": 0})

        locked.clear()
        found = light_wallet.pay(
            wallet(getaddressinfo={"ismine": True}, listreceivedbyaddress=[], listunspent=unspent,
                   lockunspent=lock, send=send, testmempoolaccept=[{"allowed": True}],
                   sendrawtransaction=broadcast),
            {"outputs": [{"bc1p": "0.01"}, {"data": "00"}], "options": {}}, 5)
        self.assertEqual((found, locked), ({"txid": "c4", "replaced": None}, ["c1", "c4"]))

    def test_an_output_that_is_spent_meanwhile_needs_no_lock(self):
        coins = [{"txid": txid, "vout": 0, "label": "vault 7"} for txid in ("c1", "c2")]
        for code, wanted in ((-8, ["c2"]), (-4, None)):
            locked = []

            def lock(unlock, held, persistent):
                if held == [{"txid": "c1", "vout": 0}]:
                    raise RPCError("lockunspent", code)
                locked.extend(coin["txid"] for coin in held)

            keeping = wallet(listunspent=coins, lockunspent=lock)
            if wanted is None:
                with self.assertRaisesRegex(RPCError, "-4"):
                    keeping.keep()
            else:
                keeping.keep()
                self.assertEqual(locked, wanted)

    def test_pays_no_address_that_it_has_not_joined(self):
        with self.assertRaisesRegex(RegtestError, "has not joined this deposit"):
            light_wallet.pay(wallet(getaddressinfo={"ismine": False}),
                             {"outputs": [{"bc1p": "0.01"}], "options": {}}, 5)

    def test_a_payment_takes_the_coins_of_the_one_before(self):
        own, others = {"confirmations": 0, "fee": Decimal("-0.1")}, {"confirmations": 0}
        more = {**own, "fee": Decimal("-0.2")}
        lost = {"confirmations": -6, "fee": Decimal("-0.1")}

        def pays(mempool, refused=None, later=(), **known):
            asked = []

            def send(*given):
                asked.append(given[-1])
                return {"complete": True, "txid": "new", "hex": "raw"}

            def broadcast(raw):
                self.assertEqual((raw, refused), ("raw", None))

            def received(least, *_):
                """Core lists those that have at least so many confirmations, and none below that."""
                return [{"txids": [txid for txid, shown in known.items() if shown["confirmations"] >= least]}]

            found = light_wallet.pay(
                wallet(getaddressinfo={"ismine": True}, getmempoolentry=holding(mempool), listunspent=[], send=send,
                       listreceivedbyaddress=received, sendrawtransaction=broadcast,
                       testmempoolaccept=[{"allowed": refused is None, "reject-details": refused}],
                       gettransaction=lambda txid: {**known[txid], "hex": txid},
                       getmempooldescendants=lambda txid: later,
                       decoderawtransaction=lambda raw: {"vin": [{"txid": f"coin of {raw}", "vout": 1}]}),
                {"outputs": [{"bc1p": "0.01"}, {"data": "00"}], "options": {"change_position": 2}}, 5)
            coins = asked[0].get("inputs")
            before = {"inputs": coins, "add_inputs": True} if coins else {}
            # Core's own command would keep a payment that the node refuses.
            self.assertEqual(asked[0], {"change_position": 2, "add_to_wallet": False, "minconf": 1, **before})
            return found["replaced"], coins and [coin["txid"] for coin in coins]

        self.assertEqual(pays([]), (None, None))
        self.assertEqual(pays(["b", "x"], a=own, b=own), ("b", ["coin of b"]))
        # The mempool has dropped them, but they can still come into a block.
        self.assertEqual(pays(["x"], a=own), ("a", ["coin of a"]))
        self.assertEqual(pays([], a=own, b=more), ("b", ["coin of b"]))
        self.assertEqual(pays([], a=more, b=own), ("a", ["coin of a"]))
        self.assertEqual(pays(["b"], a=more, b=own), ("b", ["coin of b"]))
        # One that lost its coins to a block, and one of another wallet's that nobody waits for, are out of the way.
        self.assertEqual(pays([], a=lost, b=others), (None, None))
        # Unless that block could still give way to another one.
        for deep in (1, 5):
            with self.assertRaisesRegex(RegtestError, f"payment a has lost its coins .* which has {deep} blocks"):
                pays([], a={**lost, "confirmations": -deep}, b=own)
            with self.assertRaisesRegex(RegtestError, "A block already has the payment b"):
                pays([], a={**lost, "confirmations": -deep}, b={**own, "confirmations": deep})
        with self.assertRaisesRegex(RegtestError, "Another wallet has made the payment b"):
            pays(["b"], a=own, b=others)
        # Something else that the wallet has paid with the change would be gone without a word.
        with self.assertRaisesRegex(RegtestError, "The payment x spends the change of a, .* Raise the fee of that one"):
            pays(["a", "x"], later=["x"], a=own)
        self.assertEqual(pays(["x"], later=["x"], a=own), ("a", ["coin of a"]))
        with self.assertRaisesRegex(RegtestError, "refuses the payment: too little. The one before, a, still counts$"):
            pays(["a"], "too little", a=own)
        with self.assertRaisesRegex(RegtestError, "refuses the payment: too little$"):
            pays([], "too little")
        with self.assertRaisesRegex(RegtestError, "A block already has the payment a"):
            pays([], a={**own, "confirmations": 1})

    def test_says_what_the_wallet_has_if_it_cannot_pay(self):
        coins = [{"txid": f"c{at}", "vout": 0, "amount": Decimal(amount), "spendable": at != 1}
                 for at, amount in enumerate(("0.004", "0.5", "0.0001"))]
        confirmed = {0: [], 1: coins}

        def pays(code, *before):
            def send(*_):
                raise RPCError("send", code)

            waits = {"confirmations": 0, "fee": Decimal("-0.1"), "hex": "a"}
            light_wallet.pay(
                wallet(getaddressinfo={"ismine": True}, getmempoolentry=holding(["a"]), listunspent=confirmed.get,
                       send=send,
                       listreceivedbyaddress=[{"txids": before}], gettransaction=waits,
                       getmempooldescendants=[], decoderawtransaction={"vin": [{"txid": "c9", "vout": 1}]}),
                {"outputs": [{"bc1p": "0.0125"}, {"data": "00"}], "options": {}}, 2.5)

        for code in (-4, -6):
            with self.assertRaisesRegex(RegtestError, r"^The wallet cannot pay 0\.0125 BTC at 2\.5 sats for a virtual "
                                        r"byte\. It has 0\.00410000 BTC in blocks, without the deposits$"):
                pays(code)
        with self.assertRaisesRegex(RegtestError, r"without the deposits and that payment\. The one before, a, still "
                                    r"counts$"):
            pays(-4, "a")
        # Of anything else its number says enough, and its words could hold a key.
        with self.assertRaisesRegex(RPCError, "send: RPC error -8"):
            pays(-8)

    def test_a_block_may_take_a_payment_while_the_wallet_looks(self):
        """Of another wallet's payment this one knows only whether it waits and whether a block has it. Between these
        two questions a block takes it, and it must not look like one that nobody waits for."""
        asked = []

        def shown(before, after):
            def answer(txid):
                asked.append(txid)
                if len(asked) == 1:
                    return before
                if isinstance(after, Exception):
                    raise after
                return after
            return answer

        with self.assertRaisesRegex(RegtestError, "A block already has the payment a"):
            light_wallet.pay(
                wallet(getaddressinfo={"ismine": True}, listreceivedbyaddress=[{"txids": ["a"]}],
                       getmempoolentry=shown({"vsize": 150}, RPCError("getmempoolentry", -5)),
                       gettransaction=shown({"confirmations": 0}, {"confirmations": 1})),
                {"outputs": [{"bc1p": "0.01"}, {"data": "00"}], "options": {}}, 5)
        self.assertEqual(asked, ["a", "a"])

    def test_asks_again_where_the_node_does_not_know_whether_a_payment_waits(self):
        """Only one of its errors says that the mempool does not hold it."""
        def entry(_):
            raise RPCError("getmempoolentry", -28)

        knows = node(getmempoolentry=holding(["a"]))
        self.assertEqual([light_wallet.waits(knows, txid) for txid in "ab"], [True, False])
        with self.assertRaisesRegex(RPCError, "-28"):
            light_wallet.waits(node(getmempoolentry=entry), "a")


class ProgramTests(unittest.TestCase):
    def test_says_what_is_missing(self):
        def says(*arguments):
            done = subprocess.run([sys.executable, "-B", "-m", "vault_evidence.light_wallet", "--rpc-port", "1",
                                   "--cookie", "/nowhere/.cookie", "--wallet", "vault", *arguments],
                                  capture_output=True, text=True, cwd=PAGE.parents[3])
            self.assertEqual((done.returncode, done.stdout), (1, ""))
            return done.stderr

        self.assertEqual(says("share", "0"),
                         "share: The Bitcoin node does not run, or its cookie is not /nowhere/.cookie\n")
        with self.assertRaisesRegex(RegtestError, "^/nowhere/payment.json: No such file or directory$"):
            light_wallet.read(Path("/nowhere/payment.json"), "payment")


class VersionTests(unittest.TestCase):
    def test_it_stops_before_a_node_that_is_too_old_for_a_shared_key(self):
        rpc = mock.Mock()
        for version in (320_100, 320_200, 330_000):
            rpc.call.return_value = {"version": version}
            light_wallet.able(rpc)
        rpc.call.assert_called_with("getnetworkinfo")
        for version, said in ((320_000, "32.0"), (310_400, "31.4"), (290_500, "29.5")):
            rpc.call.return_value = {"version": version}
            with self.assertRaisesRegex(RegtestError, f"^The node is Bitcoin Core {said}, and a shared key takes 32.1 "
                                        "or newer$"):
                light_wallet.able(rpc)


class PageTests(unittest.TestCase):
    def test_takes_every_command_that_the_page_shows(self):
        part = PAGE.read_text(encoding="utf-8").split("\n## Sharing the release's key\n")[1].split("\n## ")[0]
        function, = re.findall(r"^wallet\(\) \{\n(.*?)^\}$", part, re.M | re.S)
        start, options = function.replace("\\\n", " ").split("vault_evidence.light_wallet")
        self.assertEqual(start.split(), ["PYTHONPATH=/opt/zenon-btc-vault", "python3", "-B", "-m"])
        *options, rest = shlex.split(options)
        self.assertEqual(rest, "$@")
        steps = mock.Mock()
        steps.BitcoinRPC.return_value.call.return_value = {"version": 320_100}
        for step in (steps.Wallet.return_value.share, steps.join, steps.pay, steps.sign, steps.send, steps.back):
            step.return_value = {}
        blocks = "".join(re.findall(r"^ *```sh\n(.*?)^ *```$", part, re.M | re.S))
        shown = [*re.findall(r"^ *(wallet .+)$", blocks, re.M), *re.findall(r"`(wallet [^`]+)`", part)]
        with mock.patch.multiple(light_wallet, BitcoinRPC=steps.BitcoinRPC, Wallet=steps.Wallet, join=steps.join,
                                 pay=steps.pay, sign=steps.sign, send=steps.send, back=steps.back), \
                mock.patch.object(Path, "read_text", lambda path, **_: f'"{path}"'), redirect_stdout(io.StringIO()):
            for command in shown:
                with mock.patch("sys.argv", ["light_wallet", *options, *shlex.split(command)[1:]]):
                    light_wallet.main()
        steps.BitcoinRPC.assert_called_with(8332, Path("/var/lib/bitcoind/.cookie"))
        steps.Wallet.assert_called_with(steps.BitcoinRPC.return_value, "vault")
        own = steps.Wallet.return_value
        own.share.assert_called_once_with(0)
        steps.join.assert_called_once_with(own, 0, ["$release1", "$release2"], "$refund", 1_008)
        steps.pay.assert_called_once_with(own, "$HOME/payment.json", 5)
        self.assertEqual(steps.sign.call_args_list, [
            mock.call(own, "$HOME/payout.json", 144, psbt, light_wallet.AGE) for psbt in (None, "$psbt")])
        steps.send.assert_called_once_with(own, "$HOME/payout.json", "$psbt", 5)
        steps.back.assert_called_once_with(own, "$txid", 1_008, 5)

    def test_the_files_hold_what_the_programs_print(self):
        page = PAGE.read_text(encoding="utf-8")
        found = re.findall(r'^ *node --import tsx flows/(\S+) \S+ \| tee "\$HOME/(\S+)"\n'
                           r' *(sed .+ > "\$HOME/(\S+)")$', page, re.M)
        self.assertEqual([(program, name) for program, _, _, name in found],
                         [("light-deposit.ts", "payment.json"), ("light-release.ts", "payout.json")])
        for program, log, command, name in found:
            marks = re.findall(r'console\.log\("(\w+)", JSON', (PAGE.parents[1] / program).read_text(encoding="utf-8"))
            with self.subTest(program=program), TemporaryDirectory() as home:
                home = Path(home)
                (home / log).write_text("".join(f'{mark} {{"mark": "{mark}"}}\n' for mark in marks), encoding="utf-8")
                subprocess.run(["sh", "-c", command], env={**os.environ, "HOME": str(home)}, check=True)
                self.assertEqual(light_wallet.read(home / name, "file"), {"mark": marks[-1]})
                (home / name).write_text("", encoding="utf-8")
                with self.assertRaisesRegex(RegtestError, "does not hold the payment"):
                    light_wallet.read(home / name, "payment")


if __name__ == "__main__":
    unittest.main()
