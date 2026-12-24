"""A Bitcoin Core wallet pays what the program for a deposit asks for, and the owner's refund key alone gets it back.

The wallet's `send` takes the program's own answer. The program then finds the transaction in the chain, proves it and
lets the deposit go out. No payout comes, so the refund key spends the output once the CSV delay has passed, and not a
block earlier, and the program for a refund proves that to the vault. The vault's state is written here by hand.

    python3 -B -m tests.regtest_spv_deposit <empty directory> <bitcoind>
"""

import argparse
import json
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

from regtest import require, start_regtest
from tests import regtest_vault_spv_core as core

CHECKPOINT = 48
WALLET = "owner"


class Owner:
    """The owner's programs and wallet, with a vault that has stored block 48 and seen no chain yet."""

    def __init__(self, rpc):
        self.rpc, self.vault = rpc, core.Vault()
        rpc.call("createwallet", WALLET, timeout=60)
        self.address = rpc.call("getnewaddress", "", "bech32m", wallet=WALLET)
        self.mine(101)

    def mine(self, blocks):
        self.rpc.call("generatetoaddress", blocks, self.address, timeout=60)

    def ask(self, module, **state):
        """The next step of `vault_evidence`'s module, which runs as the programs run it."""
        stored = bytes.fromhex(self.rpc.call("getblockhash", CHECKPOINT))[::-1].hex()
        vault = {"checkpoint": CHECKPOINT, "checkpointHash": stored, "momentum": "400", "bestHash": None,
                 "bestWork": None, "moved": None, "reorganized": None}
        answer = subprocess.run(
            [sys.executable, "-B", "-m", f"vault_evidence.{module}", "--rpc-port", str(self.rpc.port), "--cookie",
             str(self.rpc.cookie), json.dumps({"vault": vault, **state})], check=True, capture_output=True, text=True)
        return json.loads(answer.stdout)

    def deposit(self, txid=None, admitted=False):
        refund_key = self.vault.refund_key.hex()
        terms = {
            "chain": core.CHAIN_ID.hex(), "contract": core.CONTRACT_ID.hex(), "owner": core.DEPOSITOR.hex(),
            "asset": core.ZNN.hex(), "amount": core.VAULT_SATS, "recipient": core.RECIPIENT.hex(),
            "refundKey": refund_key, "cooperativeKey": core.xonly(self.vault.internal).hex()}
        held = {"refundKey": refund_key if admitted else None, "registered": False, "prepaid": "0", "quota": None}
        return self.ask("spv_deposit", terms=terms, deposit=held, txid=txid, confirmations=3)

    def refund(self, txid, refund):
        held = {"registered": True, "funded": 0, "delivered": False, **dict.fromkeys(
            ("recorded", "anchor", "anchorHeight", "anchorWork", "revision", "claim", "claimed"))}
        return self.ask("spv_refund", deposit=held, refunds=[refund])


def expect(step, name, reason=""):
    require(step["step"] == name and reason in step["reason"],
            f"Expected {name}, not {step['step']}: {step['reason']}")
    return step


def run(rpc):
    owner = Owner(rpc)
    asked = expect(owner.deposit(), "pay")["payment"]
    sent = rpc.call("send", asked["outputs"], None, "unset", None, asked["options"], wallet=WALLET)
    require(sent["complete"], "Expected the wallet to sign its transaction")
    txid = sent["txid"]
    expect(owner.deposit(txid), "wait", "does not hold the transaction")
    owner.mine(1)
    expect(owner.deposit(txid), "wait", "2 confirmations")
    owner.mine(1)
    expect(owner.deposit(txid), "admit")
    expect(owner.deposit(txid, admitted=True), "wait", "2 of the 3 confirmations")
    owner.mine(1)
    expect(owner.deposit(txid, admitted=True), "register")
    print("PASS: a Bitcoin Core wallet paid what the program asked for, and the vault can admit it", flush=True)

    refund = owner.vault.refund(SimpleNamespace(txid=lambda: bytes.fromhex(txid)[::-1])).serialize().hex()
    early = lambda: rpc.call("testmempoolaccept", [refund])[0]
    owner.mine(core.CSV_DELAY - 4)
    require(early().get("reject-reason") == "non-BIP68-final", "Expected the refund to wait out the CSV delay")
    owner.mine(1)
    returned = rpc.call("sendrawtransaction", refund)
    owner.mine(1)
    expect(owner.refund(txid, returned), "wait", "7 confirmations")
    owner.mine(6)
    expect(owner.refund(txid, returned), "record")
    print(f"PASS: the refund key alone took the bitcoin back after {core.CSV_DELAY} blocks, and the vault can record "
          "that", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("datadir", type=Path)
    parser.add_argument("bitcoind", type=Path)
    args = parser.parse_args()
    with start_regtest(args.bitcoind, args.datadir) as rpc:
        run(rpc)


if __name__ == "__main__":
    main()
