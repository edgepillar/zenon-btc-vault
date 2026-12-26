"""The wallets of the second deposit in the devnet run of the vault on a light client.

The run's Bitcoin node has a wallet of the depositor's and one of an operator's. `keys` makes both, brings them coins
and lets them share the deposit's release key. `pay` sends what the depositor's program has asked for. `payout` lets
both sign what `light-release.ts` has released, in two rounds, and the operator pays the fee. The wallets work through
the program that the vault's page describes, `vault_evidence.light_wallet`. Each command mines the blocks that it needs.
"""

import argparse
import json
from pathlib import Path
import subprocess
import sys

from regtest import BitcoinRPC, bitcoin_amount, require
from tests import regtest_vault_spv_core as core

NAMES = ("depositor", "operator")
COINS_SATS, FEE_SATS = 10_000_000, 10_000
FEERATE = 5


class Party:
    """Somebody with a wallet, who calls the program as its page says."""

    def __init__(self, name, rpc=None):
        self.name, self.rpc = name, rpc

    def call(self, *arguments, fails=None):
        done = subprocess.run(
            [sys.executable, "-B", "-m", "vault_evidence.light_wallet", "--rpc-port", str(self.rpc.port), "--cookie",
             str(self.rpc.cookie), "--wallet", self.name, *map(str, arguments)], capture_output=True, text=True)
        if fails is not None:
            require(done.returncode == 1 and fails in done.stderr, f"Expected '{fails}', not '{done.stderr}'")
            return None
        require(done.returncode == 0, f"{self.name} could not {arguments[0]}: {done.stderr}")
        return json.loads(done.stdout)


def mine(rpc, transactions=()):
    """Mines a block with these transactions, by their txids or whole, at the time that the run's blocks have."""
    height = rpc.call("getblockcount") + 1
    rpc.call("setmocktime", core.GENESIS_TIME + 600 * height + 1)
    address = rpc.call("decodescript", core.MINER_SCRIPT.hex())["address"]
    rpc.call("generateblock", address, list(transactions))
    require(rpc.call("getblockcount") == height, "Expected the next block")
    return height


def keys(rpc):
    """The keys that the deposit's terms name."""
    scripts = []
    for name in NAMES:
        rpc.call("createwallet", name, timeout=60)
        address = rpc.call("getnewaddress", "", "bech32m", wallet=name)
        scripts.append(bytes.fromhex(rpc.call("getaddressinfo", address, wallet=name)["scriptPubKey"]))
    # Its coinbase pays for nothing else in the run.
    coinbase = core.coinbase_txid(rpc, rpc.call("getblockhash", 3))
    left = core.SUBSIDY_SATS - len(scripts) * COINS_SATS - FEE_SATS
    coins = core.Transaction([(coinbase, 0, 0xFFFFFFFD, [b"\x51"])],
                             [*((COINS_SATS, script) for script in scripts), (left, core.MINER_SCRIPT)])
    mine(rpc, [coins.serialize().hex()])
    parties = [Party(name, rpc) for name in NAMES]
    shares = [party.call("share", 0) for party in parties]
    found = [party.call("join", 0, "--csv-delay", core.CSV_DELAY, "--refund", shares[0]["refund"],
                        *(share["release"] for share in shares)) for party in parties]
    require(found[0] == found[1], "The wallets found different outputs")
    return found[0]


def pay(rpc, asked):
    """Pays the outputs that the depositor's program asks for, and mines another block on theirs."""
    sent = rpc.call("send", asked["outputs"], None, "unset", FEERATE, asked["options"], wallet=NAMES[0])
    require(sent["complete"], "The depositor's wallet could not pay")
    height = mine(rpc, [sent["txid"]])
    return {"fundingTxidRpc": sent["txid"], "fundingHeight": height, "tip": mine(rpc)}


def payout(rpc, file, blocks):
    """Lets both sign, sends the payout and mines it."""
    parties, given = [Party(name, rpc) for name in NAMES], ()
    for party in parties * 2:
        signed = party.call("sign", file, "--blocks", blocks, *given)
        given = "--psbt", signed["psbt"]
    require(signed["complete"] and signed["signers"] == len(parties), "Expected the payout with all signatures")
    sent = parties[-1].call("send", file, signed["psbt"], "--feerate", FEERATE)
    height = mine(rpc, [sent["txid"], sent["feeTxid"]])
    paid = rpc.call("getrawtransaction", sent["txid"], 1, rpc.call("getbestblockhash"))["vout"][0]
    asked = json.loads(file.read_text(encoding="utf-8"))
    require((bitcoin_amount(asked["sats"]), asked["script"]) == (f"{paid['value']:.8f}", paid["scriptPubKey"]["hex"]),
            "Expected the whole deposit at the recipient")
    return {"payoutTxidRpc": sent["txid"], "payoutHeight": height, "signers": signed["signers"],
            "feeTxidRpc": sent["feeTxid"], "feeSats": sent["fee"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--rpc-port", type=int, required=True)
    parser.add_argument("--cookie", type=Path, required=True)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("keys", help="make the wallets and their shared key")
    commands.add_parser("pay", help="pay for the deposit").add_argument(
        "asked", type=json.loads, help="what light-deposit.ts has printed as the payment")
    signing = commands.add_parser("payout", help="sign, send and mine the payout")
    signing.add_argument("file", type=Path, help="a file with what light-release.ts has printed as the payout")
    signing.add_argument("--blocks", type=int, required=True)
    args = parser.parse_args()
    rpc = BitcoinRPC(args.rpc_port, args.cookie)
    answer = {"keys": lambda: keys(rpc), "pay": lambda: pay(rpc, args.asked),
              "payout": lambda: payout(rpc, args.file, args.blocks)}[args.command]()
    print(json.dumps(answer), flush=True)


if __name__ == "__main__":
    main()
