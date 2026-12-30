"""The wallets of the two deposits in the devnet run of the vault on a light client.

The run's Bitcoin node has a wallet of the depositor's and one of an operator's. `start` mines a chain with coins for
both, and `keys` lets them share the release key of a deposit. `pay` sends what the depositor's program has asked for.
`back` lets the depositor's wallet take the bitcoin back once the CSV delay has passed, and `fork` mines a heavier
branch that confirms this refund one block later, in a block with a long coinbase as a pool has that pays its miners
from it. `payout` lets both sign what `light-release.ts` has released, in two rounds, and the operator pays the fee. The
wallets work through the program that the vault's page describes, `vault_evidence.light_wallet`. Each command mines the
blocks that it needs.
"""

import argparse
import json
from pathlib import Path
import subprocess
import sys
from tempfile import NamedTemporaryFile

from regtest import BitcoinRPC, bitcoin_amount, require
from tests import regtest_vault_spv_core as core
from vault_evidence.spv_evidence import Block, hash256, merkle_branch

NAMES = ("depositor", "operator")
COINS_SATS, FEE_SATS = 10_000_000, 10_000
FEERATE = 5
# The first coinbase is mature after a hundred more blocks.
MATURE = 101
# The blocks on top of a refund, and how many more its heavier branch has than the chain before.
ABOVE, HEAVIER = 6, 6
# How many bytes the coinbase above the branch's refund has without its witness. The refund's program hands it to the
# vault in two calls.
COINBASE = 12_000
# The run's blocks have times right after regtest's genesis block, so that every run is alike. In minutes, a century.
AGE = 100 * 366 * 24 * 60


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


def lengthened(raw, size):
    """A block of Bitcoin Core's whose coinbase has so many bytes without its witness, mined again for regtest."""
    block = Block(raw)
    coinbase = block.transactions[0].stripped
    # It has one input, whose script is short, and behind that the number of its outputs in one byte.
    outputs = 4 + 1 + 36 + 1 + coinbase[41] + 4
    script = size - len(coinbase) - 8 - 3
    require(coinbase[4] == 1 and coinbase[outputs] < 0xFC and 0xFD <= script < 1 << 16, "Expected Core's own coinbase")
    longer = (coinbase[:outputs] + bytes([coinbase[outputs] + 1]) + coinbase[outputs + 1:-4] + bytes(8) + b"\xfd"
              + script.to_bytes(2, "little") + b"\x6a" * script + coinbase[-4:])
    require(len(longer) == size, "The coinbase has another length")
    leaf = root = hash256(longer)
    for sibling in merkle_branch([leaf, *(each.txid for each in block.transactions[1:])], 0):
        root = hash256(root + sibling)
    # The witness of a coinbase is one item, the reserved value.
    whole = longer[:4] + b"\0\1" + longer[4:-4] + b"\1\x20" + block.transactions[0].witnesses[0][0] + longer[-4:]
    header, nonce = raw[:36] + root + raw[68:76], 0
    # Regtest's target leaves the hash's highest bit free.
    while hash256(header + nonce.to_bytes(4, "little"))[31] > 0x7F:
        nonce += 1
    first = 81 + len(block.transactions[0].raw)
    return header + nonce.to_bytes(4, "little") + raw[80:81] + whole + raw[first:]


def mine(rpc, transactions=(), coinbase=None):
    """Mines a block with these transactions, by their txids or whole, at the time that the run's blocks have. With
    `coinbase` its first one has so many bytes."""
    height = rpc.call("getblockcount") + 1
    rpc.call("setmocktime", core.GENESIS_TIME + 600 * height + 1)
    address = rpc.call("decodescript", core.MINER_SCRIPT.hex())["address"]
    if coinbase is None:
        rpc.call("generateblock", address, list(transactions))
    else:
        made = rpc.call("generateblock", address, list(transactions), False)
        refused = rpc.call("submitblock", lengthened(bytes.fromhex(made["hex"]), coinbase).hex())
        require(refused is None, f"The node refuses the block: {refused}")
    require(rpc.call("getblockcount") == height, "Expected the next block")
    return height


def more(rpc, blocks):
    """Mines empty blocks."""
    return {"tip": [mine(rpc) for _ in range(blocks)][-1]}


def start(rpc):
    """Mines the chain up to a block with a coin for each wallet."""
    require(rpc.call("getblockcount") == 0, "Expected a chain without blocks above genesis")
    scripts = []
    for name in NAMES:
        rpc.call("createwallet", name, timeout=60)
        address = rpc.call("getnewaddress", "", "bech32m", wallet=name)
        scripts.append(bytes.fromhex(rpc.call("getaddressinfo", address, wallet=name)["scriptPubKey"]))
    for _ in range(MATURE):
        mine(rpc)
    coinbase = core.coinbase_txid(rpc, rpc.call("getblockhash", 1))
    left = core.SUBSIDY_SATS - len(scripts) * COINS_SATS - FEE_SATS
    coins = core.Transaction([(coinbase, 0, 0xFFFFFFFD, [b"\x51"])],
                             [*((COINS_SATS, script) for script in scripts), (left, core.MINER_SCRIPT)])
    return {"tip": mine(rpc, [coins.serialize().hex()])}


def keys(rpc, index):
    """The keys that the terms of the deposit with this number name."""
    parties = [Party(name, rpc) for name in NAMES]
    shares = [party.call("share", index) for party in parties]
    found = [party.call("join", index, "--csv-delay", core.CSV_DELAY, "--refund", shares[0]["refund"],
                        *(share["release"] for share in shares)) for party in parties]
    require(found[0] == found[1], "The wallets found different outputs")
    return found[0]


def pay(rpc, asked):
    """Pays what the depositor's program asks for, and mines another block on that."""
    with NamedTemporaryFile("w", suffix=".json") as file:
        json.dump(asked, file)
        file.flush()
        sent = Party(NAMES[0], rpc).call("pay", file.name, "--feerate", FEERATE)
    height = mine(rpc, [sent["txid"]])
    output = rpc.call("gettxout", sent["txid"], 0)["scriptPubKey"]["hex"]
    require(output.startswith("5120"), "Expected the vault's Taproot output first")
    return {"fundingTxidRpc": sent["txid"], "fundingHeight": height, "outputKey": output[4:], "tip": mine(rpc)}


def back(rpc, txid):
    """Lets the depositor take the bitcoin back in the first block that the CSV delay allows, and mines more on it."""
    depositor = Party(NAMES[0], rpc)
    first = rpc.call("getblockcount") + 1 - rpc.call("gettxout", txid, 0)["confirmations"] + core.CSV_DELAY
    refund = depositor.call("back", txid, "--csv-delay", core.CSV_DELAY, "--feerate", FEERATE)
    while not refund["sent"]:
        require(refund == {"txid": None, "sent": False, "from": first}, f"Expected block {first}, not {refund}")
        require(mine(rpc) < first, "Expected the refund in the first block that the delay allows")
        refund = depositor.call("back", txid, "--csv-delay", core.CSV_DELAY, "--feerate", FEERATE)
    height = mine(rpc, [refund["txid"]])
    require(height == first, f"Expected the refund in block {first}, not {height}")
    for _ in range(ABOVE):
        mine(rpc)
    return {"refundTxidRpc": refund["txid"], "refundHeight": height, "refundSats": refund["sats"],
            "tip": rpc.call("getblockcount")}


def fork(rpc, txid, height):
    """Replaces the refund's block by an empty one, confirms the refund in the next one and mines a longer branch."""
    tip, block = rpc.call("getblockcount"), rpc.call("getblockhash", height)
    refund = rpc.call("getrawtransaction", txid, 0, block)
    rpc.call("invalidateblock", block)
    require(mine(rpc) == height and mine(rpc, [refund], COINBASE) == height + 1,
            "Expected the branch from below the refund")
    while rpc.call("getblockcount") < tip + HEAVIER:
        mine(rpc)
    shown = rpc.call("getrawtransaction", txid, 1, rpc.call("getblockhash", height + 1))
    require(shown["in_active_chain"], "Expected the refund one block later")
    return {"refundHeight": height + 1, "tip": rpc.call("getblockcount")}


def payout(rpc, file, blocks):
    """Lets both sign, sends the payout and mines it."""
    parties, given = [Party(name, rpc) for name in NAMES], ()
    for party in parties * 2:
        signed = party.call("sign", file, "--blocks", blocks, "--age", AGE, *given)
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
    commands.add_parser("start", help="make the wallets and a chain with their coins")
    commands.add_parser("mine", help="mine empty blocks").add_argument("blocks", type=int)
    commands.add_parser("keys", help="let the wallets share a release key").add_argument(
        "index", type=int, help="the deposit's number")
    commands.add_parser("pay", help="pay for the deposit").add_argument(
        "asked", type=json.loads, help="what light-deposit.ts has printed as the payment")
    commands.add_parser("back", help="take the bitcoin back and mine it").add_argument("txid", help="the payment")
    branch = commands.add_parser("fork", help="confirm the refund on a heavier branch, one block later")
    branch.add_argument("txid", help="the refund")
    branch.add_argument("height", type=int, help="the refund's block")
    signing = commands.add_parser("payout", help="sign, send and mine the payout")
    signing.add_argument("file", type=Path, help="a file with what light-release.ts has printed as the payout")
    signing.add_argument("--blocks", type=int, required=True)
    args = parser.parse_args()
    rpc = BitcoinRPC(args.rpc_port, args.cookie)
    answer = {"start": lambda: start(rpc), "mine": lambda: more(rpc, args.blocks),
              "keys": lambda: keys(rpc, args.index), "pay": lambda: pay(rpc, args.asked),
              "back": lambda: back(rpc, args.txid), "fork": lambda: fork(rpc, args.txid, args.height),
              "payout": lambda: payout(rpc, args.file, args.blocks)}[args.command]()
    print(json.dumps(answer), flush=True)


if __name__ == "__main__":
    main()
