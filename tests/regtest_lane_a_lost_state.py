"""A depositor that has lost its machine takes its BTC back by hand.

The program keeps the swap in a directory that nobody may copy. Without it the depositor still has the copies of its two
wallets. As the guide says, another node gets them and makes the refund with Bitcoin Core's own commands. Before the CSV
delay is over, the node refuses it, and nothing is lost by the attempt. Later a higher fee takes the first one's place.

    python3 -B -m tests.regtest_lane_a_lost_state <bitcoind> <empty directory>
"""

import argparse
from pathlib import Path

from lane_a.depositor import REFUND_WALLET, WALLET
from lane_a.swap import Vault, open_wallet
from regtest import RegtestError, public_key, require, start_regtest, synthetic_wif
from regtest_taproot import REFUND_DELAY, import_vault_descriptor, vault_descriptor

SATS, FEES = 100_000, (600, 2_000)


def bitcoin(sats):
    return f"{sats / 100_000_000:.8f}"


def vault_with_copies(rpc, miner, copies):
    """The depositor's wallets with a vault that a block holds, as `meet` and `fund` leave them, and their copies."""
    open_wallet(rpc, WALLET)
    open_wallet(rpc, REFUND_WALLET, blank=True)
    rpc.call("generatetoaddress", 1, rpc.call("getnewaddress", "", "bech32m", wallet=WALLET))
    rpc.call("generatetoaddress", 100, miner, timeout=60)
    refund_wif, *others = (synthetic_wif() for _ in range(3))
    keys = [public_key(rpc, each) for each in others]
    vault = Vault.derive(rpc, *keys, public_key(rpc, refund_wif))
    import_vault_descriptor(rpc, REFUND_WALLET, vault_descriptor(*keys, refund_wif), vault.address)
    rpc.call("sendtoaddress", vault.address, bitcoin(SATS), wallet=WALLET)
    for name, copy in copies.items():
        rpc.call("backupwallet", str(copy), wallet=name)
    rpc.call("generatetoaddress", 1, miner)


def refund(rpc, coin, address, fee):
    """The guide's three commands."""
    psbt = rpc.call("createpsbt", [{"txid": coin["txid"], "vout": coin["vout"], "sequence": REFUND_DELAY}],
                    [{address: bitcoin(SATS - fee)}])
    return rpc.call("sendrawtransaction", rpc.call("walletprocesspsbt", psbt, wallet=REFUND_WALLET)["hex"])


def run(bitcoind, directory):
    lost, other = directory / "lost", directory / "other"
    copies = {name: directory / f"{name}.dat" for name in (REFUND_WALLET, WALLET)}
    for each in (lost, other):
        each.mkdir()
    with start_regtest(bitcoind, lost) as rpc:
        miner = rpc.call("decodescript", "51")["segwit"]["address"]
        vault_with_copies(rpc, miner, copies)
        blocks = [rpc.call("getblock", rpc.call("getblockhash", height), 0)
                  for height in range(1, rpc.call("getblockcount") + 1)]
    with start_regtest(bitcoind, other) as rpc:
        for block in blocks:
            rpc.call("submitblock", block)
        for name, copy in copies.items():
            rpc.call("restorewallet", name, str(copy), timeout=60)
        coin, = rpc.call("listunspent", wallet=REFUND_WALLET)
        address = rpc.call("getnewaddress", wallet=WALLET)
        while not rpc.call("listunspent", REFUND_DELAY, wallet=REFUND_WALLET):
            try:
                refund(rpc, coin, address, FEES[0])
            except RegtestError as error:
                require(str(error).endswith("RPC error -26"), f"Expected a refusal, not '{error}'")
            else:
                raise RegtestError("The node took the refund before its time")
            rpc.call("generatetoaddress", 1, miner)
        funded = rpc.call("getblockcount") - REFUND_DELAY + 1
        for fee in FEES:
            sent = refund(rpc, coin, address, fee)
            require(rpc.call("getrawmempool") == [sent], "The higher fee has not taken the first one's place")
        rpc.call("generatetoaddress", 1, miner)
        held = rpc.call("gettransaction", sent, wallet=WALLET)
        require(held["blockheight"] == funded + REFUND_DELAY and f"{held['amount']:.8f}" == bitcoin(SATS - FEES[-1]),
                "The refund did not come in the first block that can hold it")
        print(f"PASS: with the copies of its wallets the depositor had its BTC back after {REFUND_DELAY} blocks")


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("bitcoind", type=Path)
    parser.add_argument("directory", type=Path, help="an empty directory")
    args = parser.parse_args()
    run(args.bitcoind.resolve(), args.directory.resolve())


if __name__ == "__main__":
    main()
