"""Hold the bitcoin of the vault on a light client with the wallets of Bitcoin Core.

A deposit's output takes the key of the cooperative release, or the depositor's refund key once the CSV delay has
passed. Whoever holds the first key alone can take the bitcoin at any time. So several signers share it with MuSig2,
each with a wallet on a node of their own, and nothing goes out unless all of them sign. The depositor should be one of
them, and can hold the refund key in the same wallet.

- `share` shows the two public keys that a wallet gives to the others for a deposit;
- `join` makes the deposit's output from everybody's keys and lets the wallet watch it and sign for it. All of them have
  to see the same address and keys;
- `pay` pays what the depositor's program has asked for, with coins that a block has, so that nothing else has to
  confirm before. Called again before a block has the payment, it replaces that for a higher fee. Core's `bumpfee` would
  do so too, but may put the change before the deposit's output, and then the vault does not take the deposit;
- `sign` adds the wallet's part to a payout that `light_release.py` has released. Each signer calls it twice: first for
  a nonce, and once everybody's is there for a signature. It signs nothing but that payout, and looks again whether the
  payout still has the next blocks for itself, on a node that has seen one lately;
- `send` sends the signed payout. The recipient gets the whole deposit, since a second transaction pays the fee, from
  any wallet. Sent again with a higher rate it replaces that one, and nobody has to sign again;
- `back` takes the bitcoin back with the refund key.

Called again for a higher fee, `back` can drop payments that spend the refund before. It names them as `dropped`, and
the wallet has to make them again.

A wallet that has joined counts the deposit's output among its own coins, but it cannot sign for that alone. Core would
take it for another payment all the same, and that payment then fails. So `pay` and `send` lock the outputs of all
deposits in the wallet, which keeps it from choosing them. What `sign` and `back` do needs no unlocking.

The nonces lie in the node's memory only. After a restart between the two rounds the signers start again without a PSBT.
`join` hands the wallet's own private key back to it in the output's descriptor, since the wallet takes none without.
The wallet needs a new backup after that. An older one is enough together with everybody's keys, since `join` can be
called again at any time.
"""

from __future__ import annotations

import argparse
import json
from math import ceil
from pathlib import Path
import re

from regtest import BitcoinRPC, RegtestError, RPCError, bitcoin_amount, require, unanswered
from vault_evidence import taproot
from vault_evidence.light_release import AGE, silence
from vault_evidence.spv_deposit import DUST

# A wallet's first Taproot account: its place below the wallet's master key, and its public key.
ACCOUNT = re.compile(r"tr\((\[[0-9a-f]{8}(?:/[0-9]+h)+\])(\w+)/0/\*\)#\w{8}")
KEY = re.compile(r"\[[0-9a-f]{8}(?:/[0-9]+h)+\]\w+/([23])/([0-9]+)")
# The wallet's own addresses have the branches 0 and 1 of the account.
RELEASE, REFUND = 2, 3
# A payout can be replaced, which only all of its signers together could do.
SEQUENCE = 0xFFFFFFFD
# Anybody can spend this output of the payout, to pay for it.
ANCHOR = "51024e73"
# After how many blocks a wallet takes for granted that a transaction stays in the chain.
SETTLED = 6
# How `join` names a deposit's output in the wallet, and among how many outputs `back` looks for it in a payment that
# the wallet does not know. Nodes relay none with more: a common one takes at least 124 of the 400,000 units of weight.
LABEL, OUTPUTS = "vault ", 400_000 // 124
# How long the list of a wallet's coins may be. One coin takes some 700 bytes of it.
COINS_LIMIT = 64 * 1024 * 1024
# The first version of Bitcoin Core with which the tests share a key. 28.4 and 29.5 do not know such a key, and 30.6 and
# 31.4 crash at it.
LEAST_CORE = 320_100
# What the node's numbers mean for whoever calls this. It does not say more, since its words can hold a private key.
REASONS = {
    -13: "The wallet is locked. Unlock it with `walletpassphrase` and try again",
    -18: "The node has not loaded a wallet of this name",
}


def able(rpc):
    """Stops before a node that is too old for a shared key."""
    version = rpc.call("getnetworkinfo")["version"]
    require(version >= LEAST_CORE, f"The node is Bitcoin Core {version // 10_000}.{version // 100 % 100}, and a shared "
            f"key takes {LEAST_CORE // 10_000}.{LEAST_CORE // 100 % 100} or newer")


def waits(rpc, txid):
    """Whether the mempool holds a transaction. The list of all of them takes megabytes where tens of thousands wait."""
    try:
        rpc.call("getmempoolentry", txid)
    except RPCError as error:
        if error.code != -5:
            raise
        return False
    return True


class Wallet:
    def __init__(self, rpc, name):
        self.rpc, self.name = rpc, name

    def call(self, method, *params, **options):
        return self.rpc.call(method, *params, wallet=self.name, **options)

    def account(self, private=False):
        """The place and the public key of the wallet's Taproot account, and the wallet's private key if asked for."""
        for key in self.call("gethdkeys", {"active_only": True, "private": private}):
            for shown in key["descriptors"]:
                if found := ACCOUNT.fullmatch(shown["desc"]):
                    return (*found.groups(), key.get("xprv"))
        raise RegtestError("The wallet has no Taproot account of its own")

    def coins(self, least):
        """What the wallet can spend with so many confirmations."""
        return self.call("listunspent", least, limit=COINS_LIMIT)

    def keep(self):
        """Locks the outputs of deposits for good, so that the wallet pays for nothing with them."""
        for coin in self.coins(0):
            if coin.get("label", "").startswith(LABEL):
                try:
                    self.call("lockunspent", False, [{"txid": coin["txid"], "vout": coin["vout"]}], True)
                except RPCError as error:
                    # Somebody has spent it since the wallet listed it.
                    if error.code != -8:
                        raise

    def share(self, index):
        place, key, _ = self.account()
        return {"release": f"{place}{key}/{RELEASE}/{index}", "refund": f"{place}{key}/{REFUND}/{index}"}


def descriptor(rpc, keys, refund, csv_delay):
    text = f"tr(musig({','.join(keys)}),and_v(v:pk({refund}),older({csv_delay})))"
    return f"{text}#{rpc.call('getdescriptorinfo', text)['checksum']}"


def output(rpc, shown):
    """The address of an output's descriptor, its cooperative key and its refund key, as Bitcoin Core derives them."""
    address, = rpc.call("deriveaddresses", shown)
    psbt = rpc.call("descriptorprocesspsbt", rpc.call("createpsbt", [], [{address: bitcoin_amount(DUST)}]), [shown])
    found, = rpc.call("decodepsbt", psbt["psbt"])["outputs"]
    leaf, = found["taproot_tree"]
    return address, bytes.fromhex(found["taproot_internal_key"]), bytes.fromhex(leaf["script"])[1:33]


def join(wallet, index, keys, refund, csv_delay):
    require(1 <= csv_delay <= 0xffff, "The CSV delay is a number of blocks up to 65,535")
    require(len(set(keys)) == len(keys) >= 2, "Expected the keys of at least two signers, and each only once")
    for key, branch in (*((key, RELEASE) for key in keys), (refund, REFUND)):
        found = KEY.fullmatch(key)
        require(found and (int(found[1]), int(found[2])) == (branch, index),
                f"Expected keys as `share {index}` shows them, not {key}")
    own = wallet.share(index)
    require(own["release"] in keys or own["refund"] == refund, "None of the keys is the wallet's")
    address, cooperative, back = output(wallet.rpc, descriptor(wallet.rpc, keys, refund, csv_delay))
    # The vault derives the output from the two keys in this way.
    script = f"5120{taproot.output_key(cooperative, taproot.refund_leaf(back, csv_delay)).hex()}"
    require(wallet.rpc.call("decodescript", script)["address"] == address, "The vault does not take such an output")
    place, _, private = wallet.account(private=True)
    require(private is not None, "The wallet has no private keys")
    # The place without the fingerprint leads from the wallet's master key to the account.
    held = {own["release"]: f"{private}{place[9:-1]}/{RELEASE}/{index}",
            own["refund"]: f"{private}{place[9:-1]}/{REFUND}/{index}"}
    shown = descriptor(wallet.rpc, [held.get(key, key) for key in keys], held.get(refund, refund), csv_delay)
    answer, = wallet.call("importdescriptors", [{"desc": shown, "timestamp": "now", "label": f"{LABEL}{index}"}],
                          timeout=60)
    require(answer["success"], "The wallet did not take the output's descriptor")
    return {"address": address, "cooperativeKey": cooperative.hex(), "refundKey": back.hex()}


def _still(before):
    return f". The one before, {before}, still counts" if before else ""


def pay(wallet, payment, feerate):
    """Pays for a deposit that the wallet has joined, or replaces the payment that waits."""
    address, = payment["outputs"][0]
    require(wallet.call("getaddressinfo", address)["ismine"], "The wallet has not joined this deposit")
    # One that has lost its coins to a transaction in a block has less than no confirmations, and is no longer listed
    # once that block is deep enough. Before, it counts again if another block replaces that one.
    received = wallet.call("listreceivedbyaddress", 1 - SETTLED, False, False, address)
    # The mempool comes first. If a block takes the payment between the two calls, the second one tells of it.
    made = {txid: (waits(wallet.rpc, txid), wallet.call("gettransaction", txid))
            for each in received for txid in each["txids"]}
    for txid, (_, known) in made.items():
        require(known["confirmations"] <= 0, f"A block already has the payment {txid}")
    versions = []
    for txid, (waiting, known) in made.items():
        if "fee" not in known:
            require(not waiting, f"Another wallet has made the payment {txid}, which waits for a block")
            continue
        lost = -known["confirmations"]
        require(lost == 0, f"The payment {txid} has lost its coins to something else, which has {lost} blocks. Before "
                f"it has {SETTLED} the payment could still count, so pay again then")
        versions.append((waiting, -known["fee"], txid, known["hex"]))
    # A payment that stood on the change of another one would be gone once somebody raises the fee of that.
    options, before = {**payment["options"], "add_to_wallet": False, "minconf": 1}, None
    if versions:
        # Of several that have replaced each other the mempool holds the last one, which pays most. It drops that too
        # once it asks for a higher fee, but others may still have it. So the new payment spends the same coins, and
        # only one of them all can confirm.
        waiting, _, before, raw = max(versions)
        later = wallet.rpc.call("getmempooldescendants", before) if waiting else []
        require(not later, f"The payment {', '.join(later)} spends the change of {before}, and a higher fee here would "
                "drop it. Raise the fee of that one instead, since a block then takes both, or wait for a block")
        coins = wallet.rpc.call("decoderawtransaction", raw)["vin"]
        options["inputs"] = [{"txid": coin["txid"], "vout": coin["vout"]} for coin in coins]
        options["add_inputs"] = True
    wallet.keep()
    try:
        sent = wallet.call("send", payment["outputs"], None, "unset", feerate, options)
    except RPCError as error:
        if error.code not in (-4, -6):
            raise
        # Mostly it has too little, but Core's number says no more than that it cannot.
        left = sum(coin["amount"] for coin in wallet.coins(1) if coin["spendable"])
        raise RegtestError(f"The wallet cannot pay {payment['outputs'][0][address]} BTC at {feerate:g} sats for a "
                           f"virtual byte. It has {left:.8f} BTC in blocks, without the deposits"
                           f"{' and that payment' if before else ''}"
                           f"{_still(before)}") from None
    require(sent["complete"], "The wallet cannot sign the payment")
    # Core's own command would keep the payment and name it even if no node takes it, as one that adds too little fee.
    checked, = wallet.rpc.call("testmempoolaccept", [sent["hex"]])
    require(checked["allowed"], "The node refuses the payment: "
            f"{checked.get('reject-details') or checked.get('reject-reason')}{_still(before)}")
    wallet.rpc.call("sendrawtransaction", sent["hex"])
    # The wallet may pay for something else before anybody calls this again.
    wallet.keep()
    return {"txid": sent["txid"], "replaced": before}


def unsigned(rpc, payout):
    """The payout as every signer makes it: the whole deposit to the recipient, and the anchor for the fee. A PSBT of
    version 0 holds the transaction itself, and so its txid."""
    recipient, anchor = (rpc.call("decodescript", script)["address"] for script in (payout["script"], ANCHOR))
    return rpc.call("createpsbt", [{"txid": payout["txid"], "vout": payout["vout"], "sequence": SEQUENCE}],
                    [{recipient: bitcoin_amount(payout["sats"])}, {anchor: "0"}], 0, True, 3, 0)


def same(rpc, psbt, payout):
    """Whether a PSBT holds the payout. The txid stands for all of it but the signatures."""
    first, second = (rpc.call("decodepsbt", each).get("tx") for each in (psbt, unsigned(rpc, payout)))
    return first is not None and first["txid"] == second["txid"]


def check(rpc, payout, blocks, age=AGE):
    """Whether what `light_release.py` has said of the payment still holds."""
    held = rpc.call("gettxout", payout["txid"], payout["vout"], True)
    require(held is not None, "Something has spent the output, or waits in the mempool to do so, or the node does not "
            "have the payment's block yet")
    newest = rpc.call("getblockheader", held["bestblock"])
    tip, silent = newest["height"], silence(newest, age)
    require(tip - held["confirmations"] + 1 == payout["height"], "The payment lies in another block now. Ask again")
    left = payout["before"] - tip - 1
    require(left >= blocks, f"The payout has {max(left, 0)} blocks for itself, and it needs {blocks}")
    require(silent is None, silent)


def sign(wallet, payout, blocks, psbt=None, age=AGE):
    rpc = wallet.rpc
    check(rpc, payout, blocks, age)
    require(psbt is None or same(rpc, psbt, payout), "The PSBT holds another transaction than the payout")
    # The node adds the output that the payout spends. A wallet that joined later than the payment does not know it.
    psbt = psbt or rpc.call("utxoupdatepsbt", unsigned(rpc, payout))
    psbt = wallet.call("walletprocesspsbt", psbt, True, "DEFAULT", True, False)["psbt"]
    found, = rpc.call("decodepsbt", psbt)["inputs"]
    nonces, signatures = (len(found.get(f"musig2_{name}", [])) for name in ("pubnonces", "partial_sigs"))
    signers = sum(len(group["participant_pubkeys"]) for group in found.get("musig2_participant_pubkeys", []))
    require(nonces > 0, "The wallet does not hold a key of the output's release. Has it joined?")
    return {"psbt": psbt, "signers": signers, "nonces": nonces, "signatures": signatures,
            "complete": rpc.call("finalizepsbt", psbt)["complete"]}


def _coin(wallet, payout_txid):
    """A confirmed coin that pays the fee: the one of the transaction that pays it so far, or the largest."""
    spender = wallet.rpc.call("gettxspendingprevout", [{"txid": payout_txid, "vout": 1}])[0].get("spendingtxid")
    if spender is not None:
        for spent in wallet.rpc.call("getrawtransaction", spender, 1)["vin"]:
            if spent["txid"] != payout_txid:
                coin = wallet.rpc.call("gettxout", spent["txid"], spent["vout"], False)
                if coin is not None and wallet.call("getaddressinfo", coin["scriptPubKey"]["address"])["ismine"]:
                    return {"txid": spent["txid"], "vout": spent["vout"]}, coin["value"]
    wallet.keep()
    coins = [coin for coin in wallet.coins(1) if coin["spendable"]]
    require(coins, "The wallet has no confirmed coin that could pay the fee")
    coin = max(coins, key=lambda coin: coin["amount"])
    return {"txid": coin["txid"], "vout": coin["vout"]}, coin["amount"]


def send(wallet, payout, psbt, feerate):
    rpc = wallet.rpc
    require(same(rpc, psbt, payout), "The PSBT holds another transaction than the payout")
    final = rpc.call("finalizepsbt", psbt)
    require(final["complete"], "Not everybody has signed the payout yet")
    shown = rpc.call("decoderawtransaction", final["hex"])
    (coin, value), change = _coin(wallet, shown["txid"]), wallet.call("getrawchangeaddress", "bech32m")
    sats, anchor = int(value * 10**8), {"txid": shown["txid"], "vout": 1}

    def child(fee):
        require(sats - fee >= DUST, f"The coin of {sats} sats cannot pay {fee} sats")
        raw = rpc.call("createrawtransaction", [anchor, coin], [{change: bitcoin_amount(sats - fee)}], 0, True, 3)
        signed = wallet.call("signrawtransactionwithwallet", raw, [{**anchor, "scriptPubKey": ANCHOR, "amount": 0}])
        require(signed["complete"], "The wallet cannot sign the transaction that pays the fee")
        return signed["hex"]

    size = shown["vsize"] + rpc.call("decoderawtransaction", child(0))["vsize"]
    fee = ceil(feerate * size)
    paying = child(fee)
    answer = rpc.call("submitpackage", [final["hex"], paying])
    if answer["package_msg"] != "success":
        reasons = {result["error"] for result in answer["tx-results"].values() if "error" in result}
        waiting = waits(rpc, shown["txid"])
        raise RegtestError(f"The node refuses {'this fee' if waiting else 'the payout'}: "
                           f"{', '.join(sorted(reasons)) or answer['package_msg']}"
                           f"{'. The payout waits for a block with the fee of before' if waiting else ''}")
    return {"txid": shown["txid"], "feeTxid": rpc.call("decoderawtransaction", paying)["txid"], "fee": fee}


def _outputs(wallet, txid):
    """How many outputs a payment has, or could have if the wallet does not know it."""
    try:
        return len(wallet.rpc.call("decoderawtransaction", wallet.call("gettransaction", txid)["hex"])["vout"])
    except RPCError as error:
        if error.code != -5:
            raise
    return OUTPUTS


def _joined(wallet, txid):
    """The output of a payment that `join` has named, and what the chain holds in it. The vault asks for it to be the
    first, but a wallet that has raised the payment's fee can have moved it, and one that pays many at once can have put
    it anywhere."""
    held = False
    for vout in range(_outputs(wallet, txid)):
        output = wallet.rpc.call("gettxout", txid, vout, False)
        if output is None:
            continue
        held, address = True, output["scriptPubKey"].get("address")
        if address and any(label.startswith(LABEL) for label in wallet.call("getaddressinfo", address)["labels"]):
            return vout, output
    require(held, "The chain holds no output of this payment, or something has spent it")
    raise RegtestError("The wallet knows no deposit among the outputs that this payment still has. Something has spent "
                       "it, or the wallet has not joined it")


def back(wallet, txid, csv_delay, feerate):
    """One input and one output, as the vault asks for a refund."""
    rpc = wallet.rpc
    vout, held = _joined(wallet, txid)
    sats, address = int(held["value"] * 10**8), wallet.call("getnewaddress", "", "bech32m")

    def refund(fee):
        require(sats - fee >= DUST, f"The output of {sats} sats cannot pay {fee} sats")
        psbt = rpc.call("createpsbt", [{"txid": txid, "vout": vout, "sequence": csv_delay}],
                        [{address: bitcoin_amount(sats - fee)}], 0, True, 2)
        signed = wallet.call("walletprocesspsbt", rpc.call("utxoupdatepsbt", psbt), True, "DEFAULT", True, True)
        require(signed["complete"],
                "The wallet does not hold the output's refund key. Has it joined, with this CSV delay?")
        return signed["hex"]

    fee = ceil(feerate * rpc.call("decoderawtransaction", refund(0))["vsize"])
    signed = refund(fee)
    checked, = rpc.call("testmempoolaccept", [signed])
    sent = checked["allowed"]
    require(sent or checked["reject-reason"] == "non-BIP68-final",
            f"The node refuses the refund: {checked.get('reject-reason')}")
    # The next try takes another address, so a refund that has not gone out has no txid to remember.
    first = rpc.call("getblockcount") + 1 - held["confirmations"] + csv_delay
    if not sent:
        return {"txid": None, "sent": False, "from": first}
    # The wallet may have paid for something else with what a refund for a lower fee gives it. That goes, since this one
    # cannot wait. The payout's fee has no such payments: its transaction is of version 3, which takes none on top.
    before = rpc.call("gettxspendingprevout", [{"txid": txid, "vout": vout}])[0].get("spendingtxid")
    later = [] if before is None else rpc.call("getmempooldescendants", before)
    rpc.call("sendrawtransaction", signed)
    return {"txid": checked["txid"], "sent": True, "sats": sats - fee, **({"dropped": later} if later else {})}


def read(path, name):
    """What light-deposit.ts or light-release.ts has printed. The file is empty if the program printed no such line."""
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except OSError as error:
        raise RegtestError(f"{path}: {error.strerror}") from error
    except ValueError as error:
        raise RegtestError(f"{path} does not hold the {name} that the program prints") from error


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--rpc-port", type=int, required=True)
    parser.add_argument("--cookie", type=Path, required=True)
    parser.add_argument("--wallet", required=True, help="the name of a wallet that the node has loaded and unlocked")
    commands = parser.add_subparsers(dest="command", required=True)
    each = {name: commands.add_parser(name) for name in ("share", "join", "pay", "sign", "send", "back")}
    for name in ("share", "join"):
        each[name].add_argument("index", type=int, help="the deposit's number. Take another one for each")
    each["join"].add_argument("keys", nargs="+", help="the signers' `release` keys, in any order")
    each["join"].add_argument("--refund", required=True, help="the depositor's `refund` key")
    each["pay"].add_argument("payment", type=Path, help="a file with what light-deposit.ts has printed as the payment")
    for name in ("sign", "send"):
        each[name].add_argument("payout", type=Path, help="a file with what light-release.ts has printed as the payout")
    each["sign"].add_argument("--psbt", help="what the others have signed so far")
    each["sign"].add_argument("--blocks", type=int, required=True,
                              help="how many of the next blocks the payout has to have for itself")
    each["sign"].add_argument("--age", type=int, default=AGE,
                              help="for how many minutes the node may have seen no block")
    each["send"].add_argument("psbt", help="the payout with all signatures")
    each["back"].add_argument("txid", help="the payment")
    for name in ("join", "back"):
        each[name].add_argument("--csv-delay", type=int, required=True, help="the module's CSV_DELAY")
    for name in ("pay", "send", "back"):
        each[name].add_argument("--feerate", type=float, required=True, help="sats for a virtual byte")
    args = parser.parse_args()
    rpc = BitcoinRPC(args.rpc_port, args.cookie)
    wallet = Wallet(rpc, args.wallet)
    try:
        able(rpc)
        payment, payout = (read(vars(args)[name], name) if name in args else None for name in ("payment", "payout"))
        answer = {
            "share": lambda: wallet.share(args.index),
            "join": lambda: join(wallet, args.index, args.keys, args.refund, args.csv_delay),
            "pay": lambda: pay(wallet, payment, args.feerate),
            "sign": lambda: sign(wallet, payout, args.blocks, args.psbt, args.age),
            "send": lambda: send(wallet, payout, args.psbt, args.feerate),
            "back": lambda: back(wallet, args.txid, args.csv_delay, args.feerate),
        }[args.command]()
    except RPCError as error:
        parser.exit(1, f"{args.command}: {REASONS.get(error.code) or unanswered(error)}\n")
    except (RegtestError, OSError) as error:
        parser.exit(1, f"{args.command}: {unanswered(error)}\n")
    print(json.dumps(answer))


if __name__ == "__main__":
    main()
