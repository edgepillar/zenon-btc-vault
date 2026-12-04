"""Exercise ordinary Bitcoin Core MuSig2 wallet recovery on regtest."""

import argparse
from pathlib import Path

from mock_release import Withdrawal
from regtest import VAULT_SATS, bitcoin_amount, fund_vault, require, start_regtest
from regtest_fee_paths import submit_release_package
from regtest_taproot import (
    P2A_SCRIPT,
    RELEASE_SEQUENCE,
    SPONSOR_SATS,
    FundingBlock,
    create_vault_wallets,
    fund_depositor_vault,
    install_vault_descriptor,
    register_taproot_release,
    require_confirmed_payout,
    require_open_window,
    sign_sponsor,
)


SIGNERS = ("depositor", "recipient")


def wallet_contribution(rpc, psbt, signer):
    result = rpc.call("walletprocesspsbt", psbt, True, "DEFAULT", True, False, wallet=signer)
    require(not result["complete"], "A single wallet finalized the MuSig2 payout")
    return result["psbt"]


def signing_round(rpc, psbt):
    return rpc.call("combinepsbt", [wallet_contribution(rpc, psbt, signer) for signer in SIGNERS])


def public_nonces(rpc, psbt):
    decoded, = rpc.call("decodepsbt", psbt)["inputs"]
    nonces = {item["participant_pubkey"]: item["pubnonce"] for item in decoded.get("musig2_pubnonces", [])}
    require(len(nonces) == 2 and not decoded.get("musig2_partial_sigs"),
            "Expected two public nonces and no partial signatures")
    return nonces


def require_stale_refused(rpc, stale):
    attempted = signing_round(rpc, stale)
    decoded, = rpc.call("decodepsbt", attempted)["inputs"]
    require(not decoded.get("musig2_partial_sigs") and not rpc.call("finalizepsbt", attempted)["complete"],
            "A stale public-nonce PSBT received a signature")


def run_control(bitcoind, datadir):
    with start_regtest(bitcoind, datadir) as rpc:
        create_vault_wallets(rpc)
        miner = rpc.call("getnewaddress", "", "bech32", wallet="miner")
        depositor = rpc.call("getnewaddress", "", "bech32", wallet="depositor")
        recipient = rpc.call("getnewaddress", "", "bech32m", wallet="recipient")
        relayer = rpc.call("getnewaddress", "", "bech32", wallet="relayer")
        anchor = rpc.call("decodescript", P2A_SCRIPT)["address"]
        vault = install_vault_descriptor(rpc)
        rpc.call("generatetoaddress", 103, miner)
        coin = fund_vault(rpc, depositor, amount_sats=VAULT_SATS + 25_000, wallet="miner")
        sponsor = fund_vault(rpc, relayer, amount_sats=SPONSOR_SATS, wallet="miner")
        rpc.call("generatetoaddress", 1, miner)
        outpoint = fund_depositor_vault(rpc, coin, vault, VAULT_SATS)
        funding_hash, = rpc.call("generatetoaddress", 1, miner)
        funding = FundingBlock(rpc.call("getblockcount"), funding_hash, rpc.call("validateaddress", vault)["scriptPubKey"])
        withdrawal = Withdrawal("zenon:1777", "lane-a", "nonce-restart", **outpoint, amount_sats=VAULT_SATS,
                                recipient_script_pubkey=rpc.call("validateaddress", recipient)["scriptPubKey"])
        psbt = rpc.call("createpsbt", [{**outpoint, "sequence": RELEASE_SEQUENCE}],
                        [{recipient: bitcoin_amount(VAULT_SATS)}, {anchor: 0}], 0, True, 3, 0)
        unsigned_txid = rpc.call("decodepsbt", psbt)["tx"]["txid"]
        stale = signing_round(rpc, psbt)
        old_nonces = public_nonces(rpc, stale)
        require(not rpc.call("finalizepsbt", stale)["complete"] and not rpc.call("getrawmempool"),
                "The wallet must stop before any partial signature or broadcast")

    with start_regtest(bitcoind, datadir, resume_tip=funding.block_hash) as rpc:
        loaded = rpc.call("listwallets")
        for wallet in ("miner", "relayer", *SIGNERS):
            if wallet not in loaded:
                rpc.call("loadwallet", wallet)
        require_stale_refused(rpc, stale)
        fresh = signing_round(rpc, psbt)
        new_nonces = public_nonces(rpc, fresh)
        require(new_nonces.keys() == old_nonces.keys() and set(new_nonces.values()).isdisjoint(old_nonces.values()),
                "Both signers must contribute fresh public nonces to the same transaction")
        require_stale_refused(rpc, stale)
        print("PASS: the reopened wallets refused the stale PSBT before and after a fresh nonce round", flush=True)

        signed = signing_round(rpc, fresh)
        decoded, = rpc.call("decodepsbt", signed)["inputs"]
        require(len(decoded.get("musig2_partial_sigs", [])) == 2, "Expected two new partial signatures")
        final = rpc.call("finalizepsbt", signed)
        require(final["complete"], "The fresh MuSig2 session must finalize")
        raw = final["hex"]
        txid = rpc.call("decoderawtransaction", raw)["txid"]
        require(txid == unsigned_txid, "Restart recovery changed the unsigned transaction")
        child = sign_sponsor(rpc, txid, sponsor, relayer, 2_000)
        registered = register_taproot_release(rpc, withdrawal, raw, funding, child)
        rpc.call("unloadwallet", "recipient", False)
        require_open_window(rpc, withdrawal, funding)
        package = submit_release_package(rpc, registered.release_signed_transaction(withdrawal), child, 2_000)
        block, = rpc.call("generatetoaddress", 1, miner)
        require(package == set(rpc.call("getblock", block)["tx"][1:]) and
                rpc.call("getrawtransaction", txid, False, block) == raw,
                "Bitcoin must confirm the exact recovered signing session and its sponsor")
        require_confirmed_payout(rpc, txid, withdrawal.recipient_script_pubkey, VAULT_SATS)
        print("PASS: the same Taproot payout confirmed using the fresh MuSig2 session", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bitcoind", type=Path)
    parser.add_argument("datadir", type=Path)
    args = parser.parse_args()
    run_control(args.bitcoind, args.datadir)


if __name__ == "__main__":
    main()
