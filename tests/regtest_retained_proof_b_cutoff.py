"""Check the release window and funding block for the original Proof B payouts."""

import argparse
from hashlib import sha256
from pathlib import Path

from mock_release import Withdrawal
from regtest import require, start_regtest
from regtest_taproot import register_taproot_release
from tests.regtest_staged_taproot import require_refusal
from vault_evidence.proofs import read_json
from vault_evidence.regtest_release import confirm_taproot_release, taproot_funding_block
from withdrawal_authorization import REGTEST_GENESIS, encode_bitcoin_target


def require_payouts_refused(rpc, payouts, reason):
    mempool = set(rpc.call("getrawmempool"))
    for withdrawal, funding, item in payouts:
        require_refusal(lambda: confirm_taproot_release(rpc, withdrawal, item, funding=funding), reason)
        output = rpc.call("gettxout", withdrawal.txid, withdrawal.vout, True)
        require(output is not None and output["confirmations"] > 0,
                "The refused release spent an original funding output")
    require(set(rpc.call("getrawmempool")) == mempool, "The refused releases changed the Bitcoin mempool")


def check_release_guards(work, bitcoind, datadir):
    witness = read_json(work / "witness.json")
    registrations = read_json(work / "bitcoin" / "registrations.json", 8192)
    anchor = witness["bitcoin"]
    require(len(registrations) == len(witness["claims"]) == 2, "Expected both original registrations")

    payouts = []
    for item, claim in zip(registrations, witness["claims"]):
        withdrawal = Withdrawal(**item["withdrawal"])
        funding = taproot_funding_block(item)
        require((funding.height, funding.block_hash, item["refundHeight"]) ==
                (anchor["fundingHeight"], anchor["fundingBlock"], anchor["refundHeight"]),
                "The regtest funding window differs from the verified witness")
        require(encode_bitcoin_target(withdrawal, REGTEST_GENESIS).hex() == claim["targetBytes"] and
                sha256(bytes.fromhex(item["signed"])).hexdigest() == claim["signedBytesSha256"] and
                sha256(bytes.fromhex(item["signedChild"])).hexdigest() == claim["signedChildSha256"],
                "The package differs from the verified Proof B witness")
        payouts.append((withdrawal, funding, item))

    funding_hash = anchor["fundingBlock"]
    funding_height = anchor["fundingHeight"]
    with start_regtest(bitcoind, datadir, resume_tip=funding_hash) as rpc:
        require(not rpc.call("listwallets") and not rpc.call("getrawmempool"),
                "The original funding chain must have no loaded wallets or pending transactions")
        for withdrawal, funding, item in payouts:
            register_taproot_release(rpc, withdrawal, item["signed"], funding, item["signedChild"])
        cutoff = anchor["refundHeight"] - 1
        rpc.call("generatetoaddress", cutoff - rpc.call("getblockcount"), registrations[0]["miner"])
        require(rpc.call("getblockcount") == cutoff, "Bitcoin did not reach the original CSV cutoff")
        require_payouts_refused(rpc, payouts, "The release window has closed")
        require(not rpc.call("getrawmempool") and rpc.call("getblockcount") == cutoff,
                "The closed release window changed the Bitcoin mempool or chain")
        print(f"PASS: both Proof B payouts remained unspent at tip {cutoff}, before refund height {anchor['refundHeight']}")

        funding_transactions = [
            rpc.call("getrawtransaction", withdrawal.txid, False, funding_hash)
            for withdrawal, _, _ in payouts
        ]
        rpc.call("invalidateblock", funding_hash)
        require(rpc.call("getblockcount") == funding_height - 1, "The original funding block was not disconnected")
        replacement = rpc.call("generateblock", "raw(51)", funding_transactions)["hash"]
        require(replacement != funding_hash and rpc.call("getblockhash", funding_height) == replacement and
                rpc.call("getblockcount") == funding_height < cutoff,
                "The original funding transactions must reconfirm at the same height in a different block")
        require_payouts_refused(rpc, payouts, "The confirmed vault block changed")
        require(rpc.call("getbestblockhash") == replacement, "The refused releases changed the replacement chain")
        print(f"PASS: the release refused both Proof B payouts after same-height funding reconfirmation at {funding_height}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path)
    parser.add_argument("bitcoind", type=Path)
    parser.add_argument("datadir", type=Path)
    args = parser.parse_args()
    check_release_guards(args.work, args.bitcoind, args.datadir)


if __name__ == "__main__":
    main()
