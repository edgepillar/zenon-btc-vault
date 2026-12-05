"""Register and confirm two Bitcoin outputs in the isolated multi-asset run."""

import argparse
from dataclasses import asdict
from hashlib import sha256
import json
from pathlib import Path
import re

from mock_release import Withdrawal
from regtest import (
    bitcoin_amount, fund_vault, public_key, require, start_regtest, synthetic_wif, vault_address,
)
from regtest_taproot import (
    P2A_SCRIPT, REFUND_DELAY, SPONSOR_SATS, FundingBlock, create_vault_wallets,
    fund_depositor_vault, install_vault_descriptor, register_taproot_release,
    require_open_window, sign_key_path, sign_sponsor, vault_descriptor,
)
from withdrawal_authorization import REGTEST_GENESIS

from .native_checkpoint import GENESIS as ZENON_DEVNET_GENESIS
from .proofs import read_json, write_private
from .regtest_release import confirm_taproot_release, taproot_funding_block


def emit(path, item):
    write_private(path, (json.dumps(item, separators=(",", ":")) + "\n").encode("ascii"))


def target(withdrawal):
    script = withdrawal.recipient_script_pubkey
    require(len(script) == 68 and script.startswith("5120"), "Expected a P2TR recipient program")
    return {
        "txid": withdrawal.txid, "vout": withdrawal.vout, "sats": withdrawal.amount_sats,
        "recipient": script[4:],
    }


def refund_key_message(scope, claim, withdrawal, funding, signed):
    require(scope["schema"] == 1 and scope["chainId"] == 69 and scope["domain"] == 1,
            "Unexpected authorization profile")
    require(withdrawal.source_network == "zenon:69" and withdrawal.domain_id == "1",
            "Unexpected withdrawal network or domain")
    for name, value in (("contract", scope["contract"]), ("module", scope["module"]),
                        ("caller", claim["owner"]), ("asset", claim["asset"])):
        require(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None,
                f"Invalid funding authorization {name}")
    fields = {
        "bitcoinGenesis": REGTEST_GENESIS,
        "zenonGenesis": ZENON_DEVNET_GENESIS,
        "chainId": scope["chainId"], "domain": scope["domain"],
        "contract": scope["contract"], "module": scope["module"],
        "caller": claim["owner"], "asset": claim["asset"],
        "target": target(withdrawal),
        "fundingBlock": funding.block_hash, "fundingHeight": funding.height,
        "vaultScript": funding.vault_script, "csvDelay": REFUND_DELAY,
        "signedBytesSha256": sha256(bytes.fromhex(signed)).hexdigest(),
    }
    return "Zenon BTC Vault regtest funding authorization v1\n" + json.dumps(
        fields, ensure_ascii=True, sort_keys=True, separators=(",", ":"),
    )


def verify_refund_key_authorization(rpc, approval, claim, withdrawal, item, funding):
    proof = item["fundingAuthorization"]
    keys = proof["publicKeys"]
    require(isinstance(keys, list) and len(keys) == 3 and
            all(isinstance(key, str) and re.fullmatch(r"0[23][0-9a-f]{64}", key) for key in keys) and
            len(set(keys)) == 3, "Expected three distinct compressed vault public keys")
    vault = vault_address(rpc, vault_descriptor(*keys))
    require(rpc.call("validateaddress", vault)["scriptPubKey"] == funding.vault_script,
            "The declared refund key is outside the funded Taproot descriptor")
    signature = proof["signature"]
    require(isinstance(signature, str) and re.fullmatch(r"[A-Za-z0-9+/]{87}=", signature) is not None,
            "Malformed refund-key signature")
    signer = vault_address(rpc, f"pkh({keys[2]})")
    message = refund_key_message(approval, claim, withdrawal, funding, item["signed"])
    require(rpc.call("verifymessage", signer, signature, message) is True,
            "The refund key did not authorize these release terms")


def prepare(work, bitcoind):
    policy = read_json(work / "registration-policy.json", 4_096)
    terms = policy["authorizers"]
    require(len(terms) == 2, "Expected a funding policy for both vaults")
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
            keys = tuple(synthetic_wif() for _ in range(3))
            vault = install_vault_descriptor(rpc, keys)
            recipient = rpc.call("getnewaddress", "", "bech32m", wallet="recipient")
            deposit = fund_vault(rpc, depositor, amount_sats=sats + 25_000, wallet="miner")
            sponsor = fund_vault(rpc, relayer, amount_sats=SPONSOR_SATS, wallet="miner")
            funded.append((sats, vault, recipient, deposit, sponsor, keys))
        rpc.call("generatetoaddress", 1, miner)
        outpoints = [fund_depositor_vault(rpc, deposit, vault, sats) for sats, vault, _, deposit, _, _ in funded]
        funding_hash, = rpc.call("generatetoaddress", 1, miner)
        height = rpc.call("getblockcount")
        registrations = []
        for index, ((sats, vault, recipient, _, sponsor, keys), outpoint) in enumerate(zip(funded, outpoints)):
            vault_script = rpc.call("validateaddress", vault)["scriptPubKey"]
            funding = FundingBlock(height, funding_hash, vault_script)
            withdrawal = Withdrawal("zenon:69", "1", f"multi-asset-{index}", amount_sats=sats,
                                    recipient_script_pubkey=rpc.call("validateaddress", recipient)["scriptPubKey"],
                                    **outpoint)
            raw = sign_key_path(rpc, outpoint, [{recipient: bitcoin_amount(sats)}, {anchor: 0}])
            parent = rpc.call("decoderawtransaction", raw)["txid"]
            child = sign_sponsor(rpc, parent, sponsor, relayer, 2_000)
            register_taproot_release(rpc, withdrawal, raw, funding, child)
            message = refund_key_message(policy, terms[index], withdrawal, funding, raw)
            proof = {
                "publicKeys": [public_key(rpc, key) for key in keys],
                "signature": rpc.call("signmessagewithprivkey", keys[2], message),
            }
            registration = {
                "withdrawal": asdict(withdrawal), "signed": raw, "vaultScript": vault_script,
                "height": height, "tip": funding_hash, "refundHeight": height + REFUND_DELAY,
                "miner": miner, "relayer": relayer, "sponsor": sponsor, "fundingAuthorization": proof,
            }
            verify_refund_key_authorization(rpc, policy, terms[index], withdrawal, registration, funding)
            registrations.append(registration)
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
        for withdrawal, item, claim in zip(withdrawals, registrations, claims):
            funding = taproot_funding_block(item)
            require_open_window(rpc, withdrawal, funding)
            verify_refund_key_authorization(rpc, approval, claim, withdrawal, item, funding)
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
                "fundingBlock": item["tip"], "vaultScript": item["vaultScript"],
                "fundingAuthorization": item["fundingAuthorization"],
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
