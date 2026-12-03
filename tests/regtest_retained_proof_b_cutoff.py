"""Check the release cutoff using the original Proof B regtest funding chain."""

import argparse
from hashlib import sha256
from pathlib import Path

from mock_release import Withdrawal
from regtest import RegtestError, require, start_regtest
from regtest_taproot import register_taproot_release
from vault_evidence.proofs import read_json
from vault_evidence.regtest_release import confirm_taproot_release, taproot_funding_block
from withdrawal_authorization import REGTEST_GENESIS, encode_bitcoin_target


def check_cutoff(work, bitcoind, datadir):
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

    with start_regtest(bitcoind, datadir, resume_tip=anchor["fundingBlock"]) as rpc:
        require(not rpc.call("listwallets") and not rpc.call("getrawmempool"),
                "The original funding chain must have no loaded wallets or pending transactions")
        for withdrawal, funding, item in payouts:
            register_taproot_release(rpc, withdrawal, item["signed"], funding, item["signedChild"])
        cutoff = anchor["refundHeight"] - 1
        rpc.call("generatetoaddress", cutoff - rpc.call("getblockcount"), registrations[0]["miner"])
        require(rpc.call("getblockcount") == cutoff, "Bitcoin did not reach the original CSV cutoff")
        for withdrawal, funding, item in payouts:
            try:
                confirm_taproot_release(rpc, withdrawal, item, funding=funding)
            except RegtestError as exc:
                require(str(exc) == "The release window has closed", "The release refused for an unexpected reason")
            else:
                raise RegtestError("The release accepted an original payout at the CSV cutoff")
            require(rpc.call("gettxout", withdrawal.txid, withdrawal.vout, True),
                    "The closed release window spent the original output")
        require(not rpc.call("getrawmempool") and rpc.call("getblockcount") == cutoff,
                "The closed release window changed the Bitcoin mempool or chain")

    print(f"PASS: both Proof B payouts remained unspent at tip {cutoff}, before refund height {anchor['refundHeight']}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path)
    parser.add_argument("bitcoind", type=Path)
    parser.add_argument("datadir", type=Path)
    args = parser.parse_args()
    check_cutoff(args.work, args.bitcoind, args.datadir)


if __name__ == "__main__":
    main()
