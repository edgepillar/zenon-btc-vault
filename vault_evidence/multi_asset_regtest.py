"""Register and confirm two Bitcoin outputs in the isolated multi-asset run."""

import argparse
from dataclasses import asdict
from hashlib import sha256
import json
from pathlib import Path

from mock_release import Withdrawal
from regtest import bitcoin_amount, fund_vault, require, start_regtest
from regtest_taproot import (
    P2A_SCRIPT, REFUND_DELAY, SPONSOR_SATS, FundingBlock, create_vault_wallets,
    fund_depositor_vault, install_vault_descriptor, register_taproot_release,
    require_open_window, sign_key_path, sign_sponsor,
)
from withdrawal_authorization import REGTEST_GENESIS

from .proofs import read_json, write_private
from .regtest_release import confirm_taproot_release


def emit(path, item):
    write_private(path, (json.dumps(item, separators=(",", ":")) + "\n").encode("ascii"))


def target(withdrawal):
    script = withdrawal.recipient_script_pubkey
    require(len(script) == 68 and script.startswith("5120"), "Expected a P2TR recipient program")
    return {
        "txid": withdrawal.txid, "vout": withdrawal.vout, "sats": withdrawal.amount_sats,
        "recipient": script[4:],
    }


def prepare(work, bitcoind):
    datadir = work / "bitcoin"
    datadir.mkdir(mode=0o700)
    with start_regtest(bitcoind, datadir) as rpc:
        create_vault_wallets(rpc)
        miner = rpc.call("getnewaddress", "", "bech32", wallet="miner")
        depositor = rpc.call("getnewaddress", "", "bech32", wallet="depositor")
        relayer = rpc.call("getnewaddress", "", "bech32", wallet="relayer")
        anchor = rpc.call("decodescript", P2A_SCRIPT)["address"]
        rpc.call("generatetoaddress", 105, miner)
        funded = []
        for sats in (1_000_000, 1_250_000):
            vault = install_vault_descriptor(rpc)
            recipient = rpc.call("getnewaddress", "", "bech32m", wallet="recipient")
            deposit = fund_vault(rpc, depositor, amount_sats=sats + 25_000, wallet="miner")
            sponsor = fund_vault(rpc, relayer, amount_sats=SPONSOR_SATS, wallet="miner")
            funded.append((sats, vault, recipient, deposit, sponsor))
        rpc.call("generatetoaddress", 1, miner)
        outpoints = [fund_depositor_vault(rpc, deposit, vault, sats) for sats, vault, _, deposit, _ in funded]
        funding_hash, = rpc.call("generatetoaddress", 1, miner)
        height = rpc.call("getblockcount")
        registrations = []
        for index, ((sats, vault, recipient, _, sponsor), outpoint) in enumerate(zip(funded, outpoints)):
            vault_script = rpc.call("validateaddress", vault)["scriptPubKey"]
            funding = FundingBlock(height, funding_hash, vault_script)
            withdrawal = Withdrawal("zenon:69", "1", f"multi-asset-{index}", amount_sats=sats,
                                    recipient_script_pubkey=rpc.call("validateaddress", recipient)["scriptPubKey"],
                                    **outpoint)
            raw = sign_key_path(rpc, outpoint, [{recipient: bitcoin_amount(sats)}, {anchor: 0}])
            parent = rpc.call("decoderawtransaction", raw)["txid"]
            child = sign_sponsor(rpc, parent, sponsor, relayer, 2_000)
            register_taproot_release(rpc, withdrawal, raw, funding, child)
            registrations.append({
                "withdrawal": asdict(withdrawal), "signed": raw, "vaultScript": vault_script,
                "height": height, "tip": funding_hash, "refundHeight": height + REFUND_DELAY,
                "miner": miner, "relayer": relayer, "sponsor": sponsor,
            })
        rpc.call("unloadwallet", "recipient", False)
        require(not rpc.call("getrawmempool"), "Preparing the vaults changed the mempool")
    emit(work / "registrations.json", registrations)
    emit(work / "targets.json", [target(Withdrawal(**item["withdrawal"])) for item in registrations])


def confirm(work, bitcoind):
    registrations = read_json(work / "registrations.json", 8192)
    require(len(registrations) == 2, "Expected exactly two Bitcoin registrations")
    withdrawals = [Withdrawal(**item["withdrawal"]) for item in registrations]
    approval = read_json(work / "verified-authorizations.json")
    require(approval["schema"] == 1 and approval["chainId"] == 69 and approval["domain"] == 1,
            "Unexpected authorization profile")
    claims = approval["claims"]
    require(len(claims) == 2 and [item["target"] for item in claims] == [target(item) for item in withdrawals],
            "The verified authorizations differ from the Bitcoin registrations")
    for key in ("owner", "asset", "input"):
        require(len({item[key] for item in claims}) == 2, "Expected distinct asset-scoped authorizations")
    require(len({(item.txid, item.vout) for item in withdrawals}) == 2, "A funding outpoint was reused")
    results = []
    with start_regtest(bitcoind, work / "bitcoin", resume_tip=registrations[0]["tip"]) as rpc:
        require(rpc.call("getblockhash", 0) == REGTEST_GENESIS and not rpc.call("getrawmempool"),
                "Unexpected Bitcoin chain or mempool")
        for withdrawal, item in zip(withdrawals, registrations):
            funding = FundingBlock(item["height"], item["tip"], item["vaultScript"])
            require_open_window(rpc, withdrawal, funding)
        rpc.call("generatetoaddress", 1, registrations[0]["miner"])
        for withdrawal, item, claim in zip(withdrawals, registrations, claims):
            txid, block, details = confirm_taproot_release(rpc, withdrawal, item)
            actual = rpc.call("getrawtransaction", txid, False, block)
            require(bytes.fromhex(actual) == bytes.fromhex(item["signed"]),
                    "Bitcoin confirmed different signed bytes")
            require(rpc.call("getblockcount") < item["refundHeight"], "The payout missed the refund window")
            results.append({
                **claim, "txid": txid, "block": block, "height": rpc.call("getblockcount"),
                "refundHeight": item["refundHeight"], "signedBytesSha256": sha256(bytes.fromhex(actual)).hexdigest(),
                **details,
            })
    emit(work / "multi-asset-release.json", {**approval, "payouts": results})
    print("MULTI_ASSET_REGTEST_CONFIRMED", json.dumps(results, separators=(",", ":")))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("prepare", "confirm"))
    parser.add_argument("work", type=Path)
    parser.add_argument("bitcoind", type=Path)
    args = parser.parse_args()
    (prepare if args.mode == "prepare" else confirm)(args.work, args.bitcoind)
