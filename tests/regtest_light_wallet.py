"""A deposit of the vault on a light client whose release key lies in several wallets of Bitcoin Core.

The depositor and an operator each have a wallet, and the operator's has a passphrase and is locked now and then. They
exchange public keys, find the same output, and the depositor pays into it as the owner's program says. Once the
signer's decision releases the payout, both sign it, in two rounds that survive a restart of the node. It pays the
recipient the whole deposit, and a second transaction pays the fee, first too little and then more. For another deposit
three wallets share the key and one of them never signs. The depositor's wallet alone takes the bitcoin back once the
CSV delay has passed, mainnet's 1,008 blocks. It has just been restored from a backup that is older than the deposit,
and raises the fee of the refund once. A payment whose outputs Core's `bumpfee` has moved can be made again, and comes
back as well once a block has it. One that the node's mempool has dropped is made again with the same coins, and one
that has lost its coins to something else only once six blocks have that. In the end each of the two has a node of its
own, as the vault's page asks for, and the operator's lags for a while. The vault's record is written here by hand.

    python3 -B -m tests.regtest_light_wallet <empty directory> <bitcoind> [--record <file>]

`--record` writes the last refund to a file. `vault-spv/tests/csv-refund.txt` is one.
"""

import argparse
from decimal import Decimal
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

from regtest import RegtestError, require, start_regtest
from tests import regtest_vault_spv_core as core
from tests.light_records import record
from tests.light_wallets import Party
from vault_evidence.light_owner import AUTHORIZED, Node, agreed
from vault_evidence.light_wallet import LABEL
from vault_evidence.spv_deposit import payment

DEPOSIT, SATS, BLOCKS = 700_000_000, 1_250_000, 2
# The delay of the last deposit is mainnet's, a number of two bytes in the output's script. That of the others is the
# devnet's, six blocks, which an opcode stands for.
CSV_DELAY = 1_008


class Deposit:
    """One deposit, with the same number in every wallet."""

    def __init__(self, rpc, index, depositor, others, recipient, files, payer=None, csv_delay=core.CSV_DELAY):
        # The depositor's only backup, from before the wallet knew anything of the deposit.
        self.backup = files / f"depositor-{index}.dat"
        rpc.call("backupwallet", str(self.backup), wallet=depositor.name)
        self.rpc, self.index, self.depositor, self.signers = rpc, index, depositor, [depositor, *others]
        self.csv_delay = csv_delay
        self.file = files / f"payout-{index}.json"
        shares = [signer.call("share", index) for signer in self.signers]
        self.keys, self.refund = [share["release"] for share in shares], shares[0]["refund"]
        # The order in which somebody names the keys changes nothing.
        found = [self.join(signer, self.keys if at else self.keys[::-1]) for at, signer in enumerate(self.signers)]
        require(all(each == found[0] for each in found), "The wallets found different outputs")
        self.terms = {
            "chain": core.CHAIN_ID.hex(), "contract": core.CONTRACT_ID.hex(), "owner": core.DEPOSITOR.hex(),
            "asset": core.ZNN.hex(), "amount": DEPOSIT, "sats": SATS, "recipient": recipient,
            "refundKey": found[0]["refundKey"], "cooperativeKey": found[0]["cooperativeKey"]}
        asked = payment(rpc, agreed(self.terms, self.csv_delay))
        require(found[0]["address"] in asked["outputs"][0], "The vault expects another output than the wallets")
        payment_file = files / f"payment-{index}.json"
        payment_file.write_text(json.dumps(asked))
        self.payment = payment_file
        if payer is not None:
            if payer == "miner":
                empty = "It has 0.00000000 BTC in blocks, without the deposits\n"
                others[-1].call("pay", payment_file, "--feerate", 5, fails=empty)
            self.txid = rpc.call("send", asked["outputs"], None, "unset", 5, asked["options"], wallet=payer)["txid"]
            return
        # As the program prints it. The first fee is too low.
        first = depositor.call("pay", payment_file, "--feerate", 2)
        depositor.call("pay", payment_file, "--feerate", 2.05, fails=f"The one before, {first['txid']}, still counts")
        # At this rate it could not even with all of its coins.
        depositor.call("pay", payment_file, "--feerate", 90_000,
                       fails=f"without the deposits and that payment. The one before, {first['txid']}, still counts")
        second = depositor.call("pay", payment_file, "--feerate", 9)
        require((first["replaced"], second["replaced"]) == (None, first["txid"]), "Expected one to replace the other")
        waiting = rpc.call("getrawmempool")
        require(second["txid"] in waiting and first["txid"] not in waiting, "Expected one payment only")
        outputs = rpc.call("getrawtransaction", second["txid"], 1)["vout"]
        require(outputs[0]["scriptPubKey"]["address"] == found[0]["address"], "Expected the deposit's output first")
        self.txid = second["txid"]
        # Core labels the wallet's other coins as well, if with nothing.
        coins = rpc.call("listunspent", 0, wallet=depositor.name)
        require(not any(coin.get("label", "").startswith(LABEL) for coin in coins),
                "The wallet would pay for something else with the deposit's output")

    def join(self, signer, keys, **options):
        return signer.call("join", self.index, "--csv-delay", self.csv_delay, "--refund", self.refund, *keys, **options)

    def decision(self):
        """What the signer's decision says once the vault holds the authorized deposit."""
        kept = record(agreed(self.terms, self.csv_delay), AUTHORIZED).hex()
        answer = json.loads(subprocess.run(
            [sys.executable, "-B", "-m", "vault_evidence.light_release", "--rpc-port", str(self.rpc.port), "--cookie",
             str(self.rpc.cookie)], check=True, capture_output=True, text=True,
            input=json.dumps({"record": kept, "terms": self.terms, "txid": self.txid, "blocks": BLOCKS,
                              "rules": {"depth": 2, "csvDelay": self.csv_delay}})).stdout)
        if answer["payout"] is not None:
            # As the program prints it.
            self.file.write_text(json.dumps({**answer["payout"], "before": answer["before"]}))
        return answer["step"]

    def sign(self, signer, psbt=None, **options):
        given = () if psbt is None else ("--psbt", psbt)
        return signer.call("sign", self.file, "--blocks", BLOCKS, *given, **options)


def unlock(rpc, party):
    rpc.call("walletpassphrase", "a passphrase", 600, wallet=party.name)


def first(rpc, miner, deposit, restart):
    """Both sign, and the payout goes out."""
    depositor, operator = deposit.signers
    require(deposit.decision() == "wait", "Expected the decision to wait for the payment's second block")
    miner(1)
    require(deposit.decision() == "release", "Expected the decision to release the payout")

    # The operator's wallet has a passphrase. It may lock itself between the two rounds.
    rpc.call("walletlock", wallet=operator.name)
    deposit.sign(operator, fails="The wallet is locked")
    unlock(rpc, operator)

    # Whoever starts again gets another nonce, and either of the two leads on.
    require(deposit.sign(depositor)["psbt"] != (begun := deposit.sign(depositor))["psbt"], "Expected a new nonce")
    require((begun["signers"], begun["nonces"], begun["signatures"]) == (2, 1, 0), "Expected one nonce")
    both = deposit.sign(operator, begun["psbt"])
    require((both["nonces"], both["signatures"]) == (2, 0), "Expected both nonces before any signature")
    # Another node of the same wallets has no nonces, so they start again.
    rpc = restart()
    unlock(rpc, operator)
    lost = deposit.sign(depositor, both["psbt"])
    require(lost["signatures"] == 0 and not lost["complete"], "Expected no signature after the restart")

    psbt = deposit.sign(operator, deposit.sign(depositor)["psbt"])["psbt"]
    rpc.call("walletlock", wallet=operator.name)
    half = deposit.sign(depositor, psbt)
    unlock(rpc, operator)
    require((half["signatures"], half["complete"]) == (1, False), "Expected one signature, which is not enough")
    depositor.call("send", deposit.file, half["psbt"], "--feerate", 2, fails="Not everybody has signed")
    whole = deposit.sign(operator, half["psbt"])
    require(whole["complete"], "Expected the whole signature")

    # Nobody signs or sends anything else.
    recipient = f"5120{deposit.terms['recipient']}"
    for version in (0, 2):
        other = rpc.call("createpsbt", [{"txid": deposit.txid, "vout": 0}], [
            {rpc.call("decodescript", recipient)["address"]: "0.01"}], 0, True, 3, version)
        deposit.sign(operator, other, fails="another transaction than the payout")
        operator.call("send", deposit.file, other, "--feerate", 2, fails="another transaction than the payout")

    operator.call("send", deposit.file, whole["psbt"], "--feerate", 0.01, fails="The node refuses the payout: ")
    slow = operator.call("send", deposit.file, whole["psbt"], "--feerate", 2)
    operator.call("send", deposit.file, whole["psbt"], "--feerate", 2, fails="waits for a block with the fee of")
    fast = operator.call("send", deposit.file, whole["psbt"], "--feerate", 20)
    require(slow["txid"] == fast["txid"] and slow["feeTxid"] != fast["feeTxid"] and fast["fee"] == 10 * slow["fee"],
            "Expected the same payout with a higher fee")
    require(set(rpc.call("getrawmempool")) == {fast["txid"], fast["feeTxid"]}, "Expected the first fee to be replaced")
    deposit.sign(operator, fails="spent the output")
    miner(1)
    paid = rpc.call("getrawtransaction", fast["txid"], 1, rpc.call("getbestblockhash"))["vout"][0]
    require(paid["value"] * 10**8 == SATS and paid["scriptPubKey"]["hex"] == recipient,
            "Expected the whole deposit at the recipient")
    print(f"PASS: two wallets signed the payout of {SATS} sats, and a fee of {fast['fee']} replaced {slow['fee']}",
          flush=True)
    return rpc


def moved(rpc, miner, deposit):
    """The depositor raises the payment's fee with Core's own command, which can move the deposit's output."""
    depositor, _ = deposit.signers
    terms = agreed(deposit.terms, deposit.csv_delay)

    def bump(feerate):
        for step in range(40):
            deposit.txid = rpc.call("bumpfee", deposit.txid, {"fee_rate": feerate + 2 * step},
                                    wallet=depositor.name)["txid"]
            waiting = Node(rpc).waiting(bytes.fromhex(deposit.txid)[::-1])
            if not terms.paid_by(waiting):
                return feerate + 2 * step
        raise RegtestError("Bitcoin Core has not moved the output once")

    # The payment can still be made again, in the right order.
    paid = depositor.call("pay", deposit.payment, "--feerate", bump(12) + 2)
    require(paid["replaced"] == deposit.txid, "Expected the program to replace the payment")
    deposit.txid = paid["txid"]
    require(terms.paid_by(Node(rpc).waiting(bytes.fromhex(deposit.txid)[::-1])), "Expected the deposit's output first")
    # Once a block has it the vault takes no deposit, but the bitcoin comes back.
    bump(100)
    miner(1)
    depositor.call("pay", deposit.payment, "--feerate", 300, fails="A block already has the payment")
    miner(deposit.csv_delay - 2)
    options = ("back", deposit.txid, "--csv-delay", deposit.csv_delay, "--feerate", 3)
    early = depositor.call(*options)
    require(early == {"txid": None, "sent": False, "from": rpc.call("getblockcount") + 2},
            "Expected the refund to wait for one block more")
    miner(1)
    refund = depositor.call(*options)
    require(refund["sent"], "Expected the refund to go out")
    miner(1)
    rpc.call("getrawtransaction", refund["txid"], 0, rpc.call("getblockhash", early["from"]))
    depositor.call(*options, fails="Something has spent it")
    print(f"PASS: the depositor's wallet took {refund['sats']} sats back from an output that `bumpfee` had moved",
          flush=True)


def dropped(miner, deposit, restart):
    """The node asks for a higher fee than the payment has, and drops it."""
    depositor, _ = deposit.signers
    rpc = restart("-persistmempool=0", "-minrelaytxfee=0.0002", "-incrementalrelayfee=0.0002")
    require(rpc.call("getrawmempool") == [], "Expected the node to drop the payment")
    paid = depositor.call("pay", deposit.payment, "--feerate", 30)
    require(paid["replaced"] == deposit.txid, "Expected the program to know the payment before")
    coins = [{(coin["txid"], coin["vout"]) for coin in rpc.call("decoderawtransaction", rpc.call(
        "gettransaction", txid, wallet=depositor.name)["hex"])["vin"]} for txid in (deposit.txid, paid["txid"])]
    require(coins[0] & coins[1], "Both payments could confirm")
    # A node that takes both keeps the one with the higher fee.
    rpc = restart()
    require(rpc.call("getrawmempool") == [paid["txid"]], "Expected one payment only")
    miner(1)
    depositor.call("pay", deposit.payment, "--feerate", 60, fails=f"A block already has the payment {paid['txid']}")
    print("PASS: a payment that the mempool had dropped was made again with the same coins", flush=True)
    return rpc


def lost(rpc, miner, depositor, pays):
    """The payment stands on the change of something that the wallet had paid before, and loses it."""
    def own(method, *params):
        return rpc.call(method, *params, wallet=depositor.name)

    own("sendall", [own("getnewaddress")])
    miner(1)
    before = own("sendtoaddress", rpc.call("getnewaddress", wallet="miner"), "0.001")
    deposit = pays()
    rpc.call("sendtoaddress", own("getnewaddress"), "0.02", wallet="miner")
    coin, = rpc.call("getrawtransaction", before, 1)["vin"]
    require(any(each["txid"] == before for each in rpc.call("getrawtransaction", deposit.txid, 1)["vin"]),
            "Expected the payment to stand on what the wallet had paid before")
    # The same coin pays for something else, for a higher fee.
    value = rpc.call("gettxout", coin["txid"], coin["vout"], False)["value"]
    raw = rpc.call("createrawtransaction", [{"txid": coin["txid"], "vout": coin["vout"]}],
                   [{rpc.call("getnewaddress", wallet="miner"): f"{value - Decimal('0.001')}"}])
    rpc.call("sendrawtransaction", own("signrawtransactionwithwallet", raw)["hex"])
    for blocks, more in ((1, 1), (5, 4)):
        miner(more)
        depositor.call("pay", deposit.payment, "--feerate", 5, fails=f"to something else, which has {blocks} blocks")
    # If the block goes, the payment counts again, and a second one with other coins could confirm beside it.
    miner(1)
    require(depositor.call("pay", deposit.payment, "--feerate", 5)["replaced"] is None, "Expected a new payment")
    miner(1)
    print("PASS: a payment that had lost its coins was made again only after six blocks", flush=True)


def beside(rpc, miner, depositor, pays):
    """The wallet pays for something else with the change of a deposit's payment."""
    def own(method, *params):
        return rpc.call(method, *params, wallet=depositor.name)

    rpc.call("sendtoaddress", own("getnewaddress"), "0.02", wallet="miner")
    miner(1)
    own("sendall", [own("getnewaddress")])
    miner(1)
    deposit = pays()
    other = own("sendtoaddress", rpc.call("getnewaddress", wallet="miner"), "0.001")
    waiting = set(rpc.call("getrawmempool"))
    depositor.call("pay", deposit.payment, "--feerate", 40,
                   fails=f"The payment {other} spends the change of {deposit.txid}, and a higher fee here would drop")
    require(set(rpc.call("getrawmempool")) == waiting == {other, deposit.txid}, "Expected both to wait")
    miner(1)
    require(rpc.call("getrawmempool") == [], "Expected a block to take both")
    print("PASS: a payment did not drop another one that spends its change", flush=True)


def second(rpc, miner, deposit):
    """One of three never signs, and the depositor takes the bitcoin back."""
    miner(1)
    require(deposit.decision() == "release", "Expected the decision to release the payout")
    psbt = None
    for signer in deposit.signers[:2] * 2:
        signed = deposit.sign(signer, psbt)
        psbt = signed["psbt"]
    require((signed["signers"], signed["nonces"], signed["signatures"]) == (3, 2, 0) and not signed["complete"],
            "Expected no signature without the third nonce")
    depositor, operator, _ = deposit.signers
    options = ("back", deposit.txid, "--csv-delay", deposit.csv_delay, "--feerate", 3)
    operator.call(*options, fails="does not hold the output's refund key")
    require(not depositor.call(*options)["sent"], "The refund went out before the CSV delay")
    # The payment has two confirmations.
    miner(deposit.csv_delay - 2 - BLOCKS)
    require(deposit.decision() == "release", "Expected enough blocks for the payout")
    miner(1)
    require(deposit.decision() == "late", "Expected the payout to be late")
    deposit.sign(depositor, fails="and it needs 2")
    require(not depositor.call(*options)["sent"], "The refund went out before the CSV delay")
    # Some hours later the depositor's machine is lost. The old backup and everybody's keys are enough, although another
    # wallet has paid, and one that joins looks no more than two hours back for payments to the output.
    rpc.call("setmocktime", int(time.time()) + 4 * 3_600)
    miner(7)
    rpc.call("unloadwallet", depositor.name)
    depositor = Party("restored", rpc)
    rpc.call("restorewallet", depositor.name, str(deposit.backup), timeout=60)
    depositor.call(*options, fails="the wallet has not joined it")
    require(deposit.join(depositor, deposit.keys)["refundKey"] == deposit.terms["refundKey"], "Expected the same keys")
    slow = depositor.call(*options)
    spent = {"inputs": [{"txid": slow["txid"], "vout": 0}]}
    other = rpc.call("send", [{rpc.call("getnewaddress", wallet="miner"): "0.001"}], None, "unset", 3, spent,
                     wallet=depositor.name)["txid"]
    refund = depositor.call(*options[:-1], 30)
    require(refund["dropped"] == [other], "Expected to hear what the higher fee drops")
    require(slow["sent"] and refund["sent"] and slow["sats"] > refund["sats"], "Expected the refund to go out twice")
    require(rpc.call("getrawmempool") == [refund["txid"]], "Expected the higher fee to replace the first refund")
    require([Node(rpc).waiting(bytes.fromhex(each["txid"])[::-1]) is None for each in (slow, refund)] == [True, False],
            "Expected the owner's node to know which refund waits")
    miner(1)
    shown = rpc.call("getrawtransaction", refund["txid"], 1, rpc.call("getbestblockhash"))
    require((len(shown["vin"]), len(shown["vout"]), len(shown["vin"][0]["txinwitness"])) == (1, 1, 3),
            "Expected a refund with one input and one output through the leaf")
    print(f"PASS: without the third signer the depositor's wallet took {refund['sats']} sats back, restored from a "
          "backup that is older than the deposit", flush=True)
    return {"refund_key": deposit.terms["refundKey"], "refund": shown["hex"],
            "funding": rpc.call("gettransaction", deposit.txid, wallet="miner")["hex"]}


def apart(bitcoind, files):
    """Each wallet is on a node of its own. Nothing connects the two, so what one has is handed to the other."""
    with TemporaryDirectory() as one, TemporaryDirectory() as two, start_regtest(bitcoind, Path(one)) as rpc, \
            start_regtest(bitcoind, Path(two)) as other:
        depositor, operator = Party("depositor", rpc), Party("operator", other)
        for party in (Party("miner", rpc), depositor, operator):
            party.rpc.call("createwallet", party.name, timeout=60)
        address = rpc.call("getnewaddress", "", "bech32m", wallet="miner")

        def mine(blocks, late=False):
            rpc.call("generatetoaddress", blocks, address, timeout=60)
            while not late and (height := other.call("getblockcount")) < rpc.call("getblockcount"):
                block = rpc.call("getblock", rpc.call("getblockhash", height + 1), 0)
                require(other.call("submitblock", block) is None, f"The operator's node refuses block {height + 1}")

        mine(101)
        for party in (depositor, operator):
            coin = party.rpc.call("getnewaddress", "", "bech32m", wallet=party.name)
            rpc.call("sendtoaddress", coin, "0.05", wallet="miner")
        mine(1)
        recipient = rpc.call("validateaddress", address)["witness_program"]
        deposit = Deposit(rpc, 0, depositor, [operator], recipient, files)
        mine(1, late=True)
        mine(1, late=True)
        require(deposit.decision() == "release", "Expected the depositor's node to release the payout")
        shown = deposit.file.read_text()
        deposit.sign(operator, fails="the node does not have the payment's block yet")
        begun = deposit.sign(depositor)["psbt"]
        mine(1)
        # The operator goes by its own node, and comes to the same payout.
        deposit.rpc = other
        require(deposit.decision() == "release" and deposit.file.read_text() == shown, "The nodes let out two payouts")
        half = deposit.sign(depositor, deposit.sign(operator, begun)["psbt"])
        whole = deposit.sign(operator, half["psbt"])
        require((half["signatures"], whole["complete"]) == (1, True), "Expected a signature from each node")
        # Either of them can send it and pay the fee. The miner's node has that of the depositor.
        sent = [party.call("send", deposit.file, whole["psbt"], "--feerate", 5) for party in (operator, depositor)]
        require(sent[0]["txid"] == sent[1]["txid"] and sent[0]["feeTxid"] != sent[1]["feeTxid"], "Expected two fees")
        mine(1)
        for each in (rpc, other):
            found = each.call("getrawtransaction", sent[0]["txid"], 1, each.call("getbestblockhash"))
            require(found["vout"][0]["scriptPubKey"]["hex"] == f"5120{recipient}", "Expected the recipient's output")
            require(each.call("getrawmempool") == [], "Expected no other fee to wait")
        print("PASS: two wallets on nodes of their own signed a payout", flush=True)


def run(bitcoind, datadir, files):
    parties = depositor, operator, auditor = [Party(name) for name in ("depositor", "operator", "auditor")]
    node = start_regtest(bitcoind, datadir)
    rpc = node.__enter__()

    def attach(new):
        for party in parties:
            party.rpc = new
        return new

    def mine(blocks):
        # The coins of many blocks go to no wallet, which would keep each of them on the disk.
        call = ("generatetodescriptor", blocks, "raw(51)") if blocks > 200 else ("generatetoaddress", blocks, address)
        parties[0].rpc.call(*call, timeout=300)

    def restart(*options):
        nonlocal node, rpc
        node.__exit__(None, None, None)
        node = start_regtest(bitcoind, datadir, resume=True, options=options)
        rpc = node.__enter__()
        for name in ("miner", *(party.name for party in parties)):
            rpc.call("loadwallet", name, timeout=60)
        return attach(rpc)

    try:
        attach(rpc)
        for name in ("miner", *(party.name for party in parties)):
            rpc.call("createwallet", name, timeout=60)
        rpc.call("encryptwallet", "a passphrase", wallet=operator.name, timeout=60)
        address = rpc.call("getnewaddress", "", "bech32m", wallet="miner")
        mine(104)
        for party in (depositor, operator):
            for _ in range(3):
                rpc.call("sendtoaddress", rpc.call("getnewaddress", "", "bech32m", wallet=party.name), "0.02",
                         wallet="miner")
        mine(1)
        recipient = rpc.call("validateaddress", address)["witness_program"]

        unlock(rpc, operator)
        deposit = Deposit(rpc, 0, depositor, [operator], recipient, files)
        deposit.join(auditor, deposit.keys, fails="None of the keys is the wallet's")
        deposit.join(Party("nobody", rpc), deposit.keys, fails="has not loaded a wallet of this name")
        deposit.join(operator, [*deposit.keys, deposit.keys[0]], fails="each only once")
        deposit.join(operator, [operator.call("share", 1)["release"], deposit.keys[0]], fails="as `share 0` shows them")
        mine(1)
        rpc = first(rpc, mine, deposit, restart)

        rpc = dropped(mine, Deposit(rpc, 3, depositor, [operator], recipient, files), restart)
        unlock(rpc, operator)
        moved(rpc, mine, Deposit(rpc, 2, depositor, [operator], recipient, files))
        # The wallet's own command pays with change that no block has yet.
        lost(rpc, mine, depositor, lambda: Deposit(rpc, 4, depositor, [operator], recipient, files, depositor.name))
        beside(rpc, mine, depositor, lambda: Deposit(rpc, 5, depositor, [operator], recipient, files))

        deposit = Deposit(rpc, 1, depositor, [operator, auditor], recipient, files, "miner", CSV_DELAY)
        mine(1)
        return second(rpc, mine, deposit)
    finally:
        node.__exit__(None, None, None)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("datadir", type=Path)
    parser.add_argument("bitcoind", type=Path)
    parser.add_argument("--record", type=Path, help="a file for the last refund, which the contract's tests read")
    args = parser.parse_args()
    with TemporaryDirectory() as files:
        refund = run(args.bitcoind, args.datadir, Path(files))
        apart(args.bitcoind, Path(files))
    if args.record is not None:
        args.record.write_text("".join(f"{name} {value}\n" for name, value in refund.items()), encoding="utf-8")


if __name__ == "__main__":
    main()
