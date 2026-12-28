"""A payout from the vault on a light client goes out on Bitcoin Core only when the signer's decision says so.

Two wallets share the release's key and pay as in the devnet run, with the commands of `tests.light_wallets`. The first
payment comes back to the depositor after the CSV delay, and a heavier branch confirms this refund one block later. For
the second one the decision waits for the payment's second block, the deposit and its authorization. Then both sign,
and Core takes the payout. Another payment, to the fixture's vault, is left alone until its refund could come first, and
then the decision lets no payout out. The vault's record is written here by hand.

    python3 -B -m tests.regtest_light_release <empty directory> <bitcoind>
"""

import argparse
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from regtest import require, start_regtest
from tests import light_wallets, regtest_vault_spv_core as core
from tests.light_records import record
from vault_evidence.light_owner import AUTHORIZED, REGISTERED, agreed
from vault_evidence.spv_deposit import payment


class Signer:
    """The program of whoever signs with the release's key."""

    def __init__(self, rpc, refund_key, cooperative_key):
        self.rpc = rpc
        self.terms = {
            "chain": core.CHAIN_ID.hex(), "contract": core.CONTRACT_ID.hex(), "owner": core.DEPOSITOR.hex(),
            "asset": core.ZNN.hex(), "amount": 700_000_000, "sats": core.VAULT_SATS,
            "recipient": core.RECIPIENT.hex(), "refundKey": refund_key, "cooperativeKey": cooperative_key}

    def decides(self, expected, txid, state, blocks=2, age=light_wallets.AGE):
        kept = None if state is None else record(agreed(self.terms, core.CSV_DELAY), state).hex()
        answer = json.loads(subprocess.run(
            [sys.executable, "-B", "-m", "vault_evidence.light_release", "--rpc-port", str(self.rpc.port), "--cookie",
             str(self.rpc.cookie)], check=True, capture_output=True, text=True,
            input=json.dumps({"record": kept, "terms": self.terms, "txid": txid, "blocks": blocks,
                              "age": age, "rules": {"depth": 2, "csvDelay": core.CSV_DELAY}})).stdout)
        require(answer["step"] == expected, f"Expected {expected}, not {answer['step']}: {answer['reason']}")
        return answer


def run(rpc, files):
    light_wallets.start(rpc)

    def pay(index):
        shared = light_wallets.keys(rpc, index)
        signer = Signer(rpc, shared["refundKey"], shared["cooperativeKey"])
        return signer, light_wallets.pay(rpc, payment(rpc, agreed(signer.terms, core.CSV_DELAY)))

    signer, paid = pay(0)
    signer.decides("release", paid["fundingTxidRpc"], AUTHORIZED)
    # The chain's newest block is years old, so the node seems to have lost its network.
    require("no block for" in signer.decides("wait", paid["fundingTxidRpc"], AUTHORIZED, age=180)["reason"],
            "Expected the decision to wait for a node with a new block")
    back = light_wallets.back(rpc, paid["fundingTxidRpc"])
    signer.decides("over", paid["fundingTxidRpc"], AUTHORIZED)
    fork = light_wallets.fork(rpc, back["refundTxidRpc"], back["refundHeight"])
    first = paid["fundingHeight"] + core.CSV_DELAY
    require((back["refundHeight"], fork["refundHeight"]) == (first, first + 1),
            "Expected the refund after the CSV delay, and one block later on the heavier branch")
    signer.decides("over", paid["fundingTxidRpc"], AUTHORIZED)
    print(f"PASS: the depositor's wallet took {back['refundSats']} sats back at {back['refundHeight']}, and a heavier "
          f"branch confirmed that at {fork['refundHeight']}", flush=True)

    signer, paid = pay(1)
    txid, height = paid["fundingTxidRpc"], paid["fundingHeight"]
    for state, step in ((None, "wait"), (REGISTERED, "wait"), (AUTHORIZED, "release")):
        answer = signer.decides(step, txid, state)
    require(answer["before"] == height + core.CSV_DELAY and answer["payout"]["script"] == f"5120{core.RECIPIENT.hex()}",
            "Expected the recipient and the refund's first block")
    # As the program prints it.
    file = files / "payout.json"
    file.write_text(json.dumps({**answer["payout"], "before": answer["before"]}), encoding="utf-8")
    sent = light_wallets.payout(rpc, file, 2)
    signer.decides("over", txid, AUTHORIZED)
    print(f"PASS: Bitcoin Core took the payout of {sent['signers']} signers at {sent['payoutHeight']}, before a refund "
          f"at {answer['before']}", flush=True)

    # Core refuses a refund until the decision's last block has passed.
    vault = core.Vault()
    signer = Signer(rpc, vault.refund_key.hex(), core.xonly(vault.internal).hex())
    # The fixture's own commitment is that of the other vault.
    commitment = agreed(signer.terms, core.CSV_DELAY).commitment
    vault.commitment = lambda: commitment
    address = rpc.call("decodescript", core.MINER_SCRIPT.hex())["address"]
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
    with TemporaryDirectory() as files, start_regtest(args.bitcoind, args.datadir) as rpc:
        run(rpc, Path(files))


if __name__ == "__main__":
    main()
