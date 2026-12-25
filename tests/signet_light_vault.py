"""The Bitcoin side of the light vault's run on the public Signet, for `light-signet.ts`.

The vault's Zenon side runs on an isolated devnet, and its client follows the public Signet. `start` runs a node on a
synced data directory until somebody stops it. `root` pins a recent block of that node in the checkout, as the owner of
a deployment would: it writes the root's constants into `contract-light-client/src/signet.rs`, and the headers up to
the tip into the file that the contract's own test follows.

The run spends the pilot's coins, whose key is in the environment variable LANE_A_SIGNET_FUNDING. `terms` says what the
depositor locks, `pay` makes the payment that the depositor's program has asked for, and `refund` takes the bitcoin
back alone, as soon as the CSV delay lets it. The keys of the vault's output follow from the pilot's key and the
contract's ID, so no bitcoin is lost with a run that breaks off: `sweep` brings it back at once through the output's
key path. What comes back goes to the pilot's own address.
"""

import argparse
from hashlib import sha256
import hmac
import json
from math import ceil
import os
from pathlib import Path
import subprocess
import time

from regtest import CURVE_ORDER, BitcoinRPC, RegtestError, require, test_wif
from signet_node import command, wait_synced
from tests.lane_a_operators import Purse
from tests.regtest_vault_spv_core import point_mul, xonly
from vault_evidence.light_root import ANCESTORS, derive, pin
from vault_evidence.mainnet_headers import PERIOD
from vault_evidence.spv_deposit import DUST
from vault_evidence.spv_evidence import hash256

VAULT = Path(__file__).resolve().parents[1] / "research/zeno-multi-asset-vault"
RULES, HEADERS = VAULT / "contract-light-client/src/signet.rs", VAULT / "vault-spv/tests/signet.txt"
# How far below the tip the root lies. The contract is ready some four blocks later.
DEEP = 12
# In signet.rs.
CSV_DELAY = 12
# Sats for a virtual byte. Signet's blocks take a tenth, the least that nodes relay.
FEERATE = 0.15
# The most that a run locks, so that a rich purse keeps its change.
MOST = 1_000
SYNC_SECONDS = 30 * 60


def start(bitcoind, datadir, port):
    """Starts a node that outlives this process, and waits until it has caught up."""
    subprocess.Popen(command(bitcoind, datadir, port, 450), cwd=datadir, stdin=subprocess.DEVNULL,
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    rpc = BitcoinRPC(port, datadir / "signet" / ".cookie")
    deadline = time.monotonic() + 600
    while True:
        try:
            rpc.call("getblockchaininfo")
            break
        except (OSError, RegtestError):
            require(time.monotonic() < deadline, "The Signet node is not ready")
            time.sleep(1)
    info, peers, seconds, done = wait_synced(rpc, SYNC_SECONDS)
    require(done, "The node did not catch up with Signet")
    return {"rpcPort": port, "cookie": str(rpc.cookie), "height": info["blocks"], "tip": info["bestblockhash"],
            "peers": peers, "seconds": round(seconds)}


def pin_root(rpc):
    """Writes the root and the headers from its difficulty period's first block on into the checkout."""
    tip = rpc.call("getblockcount")
    height = tip - DEEP
    first = min(height - height % PERIOD, height - ANCESTORS)
    headers = [bytes.fromhex(rpc.call("getblockheader", rpc.call("getblockhash", at), False))
               for at in range(first, tip + 1)]
    root, times = derive(b"".join(headers), first, height)
    RULES.write_text(pin(RULES.read_text(encoding="utf-8"), height, root, times), encoding="utf-8")
    HEADERS.write_text("".join(f"{at} {hash256(header)[::-1].hex()} {header.hex()}\n"
                               for at, header in enumerate(headers, first)), encoding="ascii")
    return {"root": height, "hash": root[:32][::-1].hex(), "tip": tip}


class Depositor:
    """The depositor's Bitcoin side: the purse, and the two keys of the vault's output."""

    def __init__(self, rpc, funding, contract):
        require(len(bytes.fromhex(contract)) == 32, "Expected the contract's ID")
        self.rpc, self.purse, self._funding = rpc, Purse(rpc, funding, FEERATE), funding
        self._secrets = [self._secret(name, contract) for name in ("cooperative", "refund")]
        self.cooperative_key, self.refund_key = (xonly(point_mul(secret)).hex() for secret in self._secrets)

    def _secret(self, name, contract):
        seed = hmac.new(self._funding.encode(), f"zenon-btc-vault/light-signet/{name}/{contract}".encode(), sha256)
        return int.from_bytes(seed.digest(), "big") % (CURVE_ORDER - 1) + 1

    def terms(self):
        coins = self.purse.coins()
        # The payment has one more output than the two that `rest` counts with change.
        amount = min(MOST, self.purse.rest(coins, {"vault": 0, "commitment": 0}))
        require(amount >= DUST, f"The purse lacks {DUST - amount} sats")
        program = self.rpc.call("validateaddress", self.purse.address)["witness_program"]
        return {"amount": amount, "recipient": program, "refundKey": self.refund_key,
                "cooperativeKey": self.cooperative_key}

    def pay(self, outputs):
        """Pays the outputs that the depositor's program has asked for, in their order. The change comes behind them."""
        coins = self.purse.coins()
        spent = {str(at): round(float(value) * 10**8) for at, output in enumerate(outputs)
                 for name, value in output.items() if name != "data"}
        sums = {**spent, "commitment": 0}
        require(self.purse.rest(coins, sums) >= 0, "The purse cannot pay that")
        change = self.purse.rest(coins, sums, change=True)
        outputs = [*outputs, *([{self.purse.address: f"{change / 10**8:.8f}"}] if change >= DUST else [])]
        return {"txid": self._send([coin for coin, _ in coins], outputs, self._funding)}

    def _output(self, cooperative, refund):
        return f"tr({cooperative},and_v(v:pk({refund}),older({CSV_DELAY})))"

    def _send(self, coins, outputs, descriptor, wait=False):
        """Signs with the descriptor's keys and sends. With `wait` a payment that has to wait stays here, and its txid
        comes with None."""
        checksum = self.rpc.call("getdescriptorinfo", descriptor)["checksum"]
        signed = self.rpc.call("descriptorprocesspsbt", self.rpc.call("createpsbt", coins, outputs),
                               [f"{descriptor}#{checksum}"])
        require(signed["complete"], "The payment could not be signed")
        checked, = self.rpc.call("testmempoolaccept", [signed["hex"]])
        if wait and checked.get("reject-reason") == "non-BIP68-final":
            return checked["txid"], None
        require(checked["allowed"], f"The node refuses the payment: {checked.get('reject-reason')}")
        txid = self.rpc.call("sendrawtransaction", signed["hex"])
        return (txid, True) if wait else txid

    def refund(self, txid, amount):
        """The refund's txid, and whether it went out: before the CSV delay has passed no node takes it."""
        # One input through the leaf, and one output.
        back = amount - ceil(130 * FEERATE)
        refund, sent = self._send(
            [{"txid": txid, "vout": 0, "sequence": CSV_DELAY}], [{self.purse.address: f"{back / 10**8:.8f}"}],
            self._output(self.cooperative_key, test_wif(self._secrets[1])), wait=True)
        return {"txid": refund, "sent": sent is not None, "amount": back}

    def sweep(self, txid, feerate=FEERATE):
        """Brings the bitcoin back through the key path, unless something has spent it. The vault's recipient is the
        pilot's own address, so this is the payout too, which must not wait for its block."""
        coin = self.rpc.call("gettxout", txid, 0)
        if coin is None:
            return {"txid": None}
        back = int(coin["value"] * 10**8) - ceil(111 * feerate)
        return {"txid": self._send([{"txid": txid, "vout": 0}], [{self.purse.address: f"{back / 10**8:.8f}"}],
                                   self._output(test_wif(self._secrets[0]), self.refund_key))}


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    starting = commands.add_parser("start")
    starting.add_argument("bitcoind", type=Path)
    starting.add_argument("datadir", type=Path)
    starting.add_argument("port", type=int)
    for name in ("root", "terms", "pay", "refund", "sweep"):
        each = commands.add_parser(name)
        each.add_argument("--rpc-port", type=int, required=True)
        each.add_argument("--cookie", type=Path, required=True)
        if name != "root":
            each.add_argument("--contract", required=True, help="the vault's contract ID, in hex")
        if name == "pay":
            each.add_argument("outputs", type=json.loads, help="what the depositor's program has asked for")
        if name in ("refund", "sweep"):
            each.add_argument("txid", help="the payment")
        if name == "refund":
            each.add_argument("amount", type=int)
        if name == "sweep":
            each.add_argument("--feerate", type=float, default=FEERATE, help="sats for a virtual byte")
    args = parser.parse_args()
    key = os.environ.pop("LANE_A_SIGNET_FUNDING", "")
    try:
        if args.command == "start":
            answer = start(args.bitcoind, args.datadir, args.port)
        elif args.command == "root":
            answer = pin_root(BitcoinRPC(args.rpc_port, args.cookie))
        else:
            require(key, "Set LANE_A_SIGNET_FUNDING to the descriptor of the pilot's coins")
            depositor = Depositor(BitcoinRPC(args.rpc_port, args.cookie), key, args.contract)
            answer = {"terms": lambda: depositor.terms(), "pay": lambda: depositor.pay(args.outputs),
                      "refund": lambda: depositor.refund(args.txid, args.amount),
                      "sweep": lambda: depositor.sweep(args.txid, args.feerate)}[args.command]()
    except (RegtestError, OSError) as error:
        parser.exit(1, f"The Signet side failed: {error}\n")
    print(json.dumps(answer))


if __name__ == "__main__":
    main()
