"""The Bitcoin side of the light vault's Signet run, tried on Bitcoin Core regtest with as few coins as the pilot has.

The purse pays what the depositor's program asks for, the refund goes out once the CSV delay has passed and not
before, and a second run gets its bitcoin back at once through the key path.

    python3 -B -m tests.regtest_signet_light_vault <empty directory> <bitcoind>
"""

import argparse
from pathlib import Path

from regtest import require, start_regtest, synthetic_wif
from tests.signet_light_vault import CSV_DELAY, Depositor
from vault_evidence.light_owner import LightTerms
from vault_evidence.spv_deposit import payment

COINS = 446


def run(rpc):
    rpc.call("createwallet", "miner", timeout=60)
    address = rpc.call("getnewaddress", "", "bech32m", wallet="miner")

    def mine(blocks):
        rpc.call("generatetoaddress", blocks, address, timeout=60)

    def held(depositor):
        return sum(sats for _, sats in depositor.purse.coins())

    mine(101)
    key = f"tr({synthetic_wif()})"
    first, second = (Depositor(rpc, key, contract * 32) for contract in ("ab", "cd"))
    rpc.call("sendtoaddress", first.purse.address, f"{COINS / 10**8:.8f}", wallet="miner")
    mine(1)
    require(held(first) == COINS, "Expected the pilot's coins")

    def paid(depositor, contract):
        terms = depositor.terms()
        asked = payment(rpc, LightTerms(
            bytes(32), bytes.fromhex(contract * 32), bytes(20), bytes(32), 700_000_000,
            *(bytes.fromhex(terms[name]) for name in ("recipient", "refundKey", "cooperativeKey")), CSV_DELAY,
            terms["sats"]))
        txid = depositor.pay(asked["outputs"])["txid"]
        fee = rpc.call("getmempoolentry", txid)
        require(fee["vsize"] == 154, f"Expected 154 vbytes, not {fee['vsize']}")
        mine(1)
        return txid, terms["sats"]

    txid, amount = paid(first, "ab")
    mine(CSV_DELAY - 2)
    early = first.refund(txid, amount)
    require(not early["sent"], "The refund went out before the CSV delay")
    mine(1)
    refund = first.refund(txid, amount)
    require(refund["sent"] and refund["txid"] == early["txid"], "Expected the same refund to go out")
    require(rpc.call("getmempoolentry", refund["txid"])["vsize"] <= 130, "Expected a refund of up to 130 vbytes")
    mine(1)
    left = held(first)
    require(left == refund["sats"] < amount, "Expected the refund in the purse")
    print(f"PASS: a deposit of {amount} sats came back as {left} with the refund key after {CSV_DELAY} blocks",
          flush=True)

    txid, amount = paid(second, "cd")
    swept = second.sweep(txid)["txid"]
    require(rpc.call("getmempoolentry", swept)["vsize"] <= 111, "Expected a sweep of up to 111 vbytes")
    mine(1)
    require(second.sweep(txid)["txid"] is None and held(second) > amount - 30, "Expected the bitcoin back at once")
    print(f"PASS: a second run on these coins locked {amount} sats, and the key path brought them back", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("datadir", type=Path)
    parser.add_argument("bitcoind", type=Path)
    args = parser.parse_args()
    with start_regtest(args.bitcoind, args.datadir) as rpc:
        run(rpc)


if __name__ == "__main__":
    main()
