"""A payout from the vault on a light client goes out on Bitcoin Core only when the signer's decision says so.

Core mines the vault's payment. The decision waits for the payment's second block, the deposit and its authorization.
Then the cooperative key signs, and Core takes the payout. Another payment is left alone until its refund could come
first, and then the decision lets no payout out. The vault's record is written here by hand.

    python3 -B -m tests.regtest_light_release <empty directory> <bitcoind>
"""

import argparse
import json
from pathlib import Path
import subprocess
import sys

from regtest import require, start_regtest
from tests import regtest_vault_spv_core as core
from vault_evidence.light_owner import AUTHORIZED, REGISTERED


class Signer:
    """The program of whoever holds the cooperative key."""

    def __init__(self, rpc):
        self.rpc, self.vault = rpc, core.Vault()

    def decides(self, expected, txid, state, blocks=2):
        vault = self.vault
        record = None if state is None else (
            core.DEPOSITOR + core.ZNN[-10:] + core.VAULT_SATS.to_bytes(8, "big") + core.RECIPIENT + vault.refund_key
            + bytes([state]) + (9).to_bytes(8, "big")).hex()
        terms = {
            "chain": core.CHAIN_ID.hex(), "contract": core.CONTRACT_ID.hex(), "owner": core.DEPOSITOR.hex(),
            "asset": core.ZNN.hex(), "amount": core.VAULT_SATS, "recipient": core.RECIPIENT.hex(),
            "refundKey": vault.refund_key.hex(), "cooperativeKey": core.xonly(vault.internal).hex()}
        answer = json.loads(subprocess.run(
            [sys.executable, "-B", "-m", "vault_evidence.light_release", "--rpc-port", str(self.rpc.port), "--cookie",
             str(self.rpc.cookie)], check=True, capture_output=True, text=True,
            input=json.dumps({"record": record, "terms": terms, "txid": txid, "blocks": blocks})).stdout)
        require(answer["step"] == expected, f"Expected {expected}, not {answer['step']}: {answer['reason']}")
        return answer


def run(rpc):
    signer = Signer(rpc)
    vault = signer.vault
    core.mine_live(rpc, vault, "main")
    core.mine_live(rpc, vault, "fork")
    address = rpc.call("decodescript", core.MINER_SCRIPT.hex())["address"]
    payment = core.mine_funding(rpc, vault)
    txid, height = payment["fundingTxidRpc"], payment["fundingHeight"]
    for state, step in ((None, "wait"), (REGISTERED, "wait"), (AUTHORIZED, "release")):
        answer = signer.decides(step, txid, state)
    require(answer["before"] == height + core.CSV_DELAY and answer["payout"]["script"] == f"5120{core.RECIPIENT.hex()}",
            "Expected the recipient and the refund's first block")
    payout = vault.payout(bytes.fromhex(txid)[::-1])
    # In the mempool the payout has spent the output already.
    rpc.call("sendrawtransaction", payout.serialize().hex())
    signer.decides("over", txid, AUTHORIZED)
    core.mine(rpc, address, payment["tip"] + 1, [payout], branch=1)
    signer.decides("over", txid, AUTHORIZED)
    print(f"PASS: Bitcoin Core took the payout at {payment['tip'] + 1}, before a refund at {answer['before']}", flush=True)

    # Core refuses a refund until the decision's last block has passed.
    funding = vault.funding(core.coinbase_txid(rpc, rpc.call("getblockhash", 4)))
    refund = vault.refund(funding).serialize().hex()
    height = rpc.call("getblockcount") + 1
    core.mine(rpc, address, height, [funding], branch=1)
    shown = funding.txid()[::-1].hex()
    for tip in range(height + 1, height + core.CSV_DELAY):
        core.mine(rpc, address, tip, branch=1)
        left = height + core.CSV_DELAY - tip - 1
        signer.decides("release" if left >= 2 else "late", shown, AUTHORIZED)
        takes = rpc.call("testmempoolaccept", [refund])[0]["allowed"]
        require(takes == (left == 0), f"Expected the refund to wait for {left} more blocks")
    print("PASS: once fewer than two blocks were left before the refund, the decision let no payout out", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("datadir", type=Path)
    parser.add_argument("bitcoind", type=Path)
    args = parser.parse_args()
    with start_regtest(args.bitcoind, args.datadir, disable_wallet=True) as rpc:
        run(rpc)


if __name__ == "__main__":
    main()
