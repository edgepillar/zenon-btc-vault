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
from .regtest_release import TAPROOT_SPONSOR_FEE_SATS, confirm_taproot_release


MAX_HANDOFF_HEIGHT = 120
MAX_BLOCK_BYTES = 16 * 1024
MAX_CHAIN_BYTES = 256 * 1024
HANDOFF_FILES = {"bitcoin-blocks.json": 2 * MAX_CHAIN_BYTES + 4096, "registrations.json": 8192, "targets.json": 2048}


def emit(path, item):
    write_private(path, (json.dumps(item, separators=(",", ":")) + "\n").encode("ascii"))


def target(withdrawal):
    script = withdrawal.recipient_script_pubkey
    require(len(script) == 68 and script.startswith("5120"), "Expected a P2TR recipient program")
    return {
        "txid": withdrawal.txid, "vout": withdrawal.vout, "sats": withdrawal.amount_sats,
        "recipient": script[4:],
    }


def capture_blocks(rpc, height, tip):
    require(0 < height <= MAX_HANDOFF_HEIGHT and rpc.call("getblockhash", 0) == REGTEST_GENESIS and
            rpc.call("getbestblockhash") == tip, "The handoff requires the selected short regtest chain")
    blocks = []
    total = 0
    for index in range(1, height + 1):
        block = rpc.call("getblock", rpc.call("getblockhash", index), 0)
        require(160 <= len(block) <= 2 * MAX_BLOCK_BYTES and len(block) % 2 == 0,
                "Unexpected regtest block size")
        total += len(block) // 2
        require(total <= MAX_CHAIN_BYTES, "Regtest handoff exceeded its chain size limit")
        blocks.append(block)
    return {"schema": 1, "genesis": REGTEST_GENESIS, "tip": tip, "height": height, "blocks": blocks}


def handoff_bytes(work, name):
    limit = HANDOFF_FILES[name]
    with (work / name).open("rb") as source:
        raw = source.read(limit + 1)
    require(0 < len(raw) <= limit, f"Unexpected handoff file size for {name}")
    return raw


def read_handoff(work):
    manifest = read_json(work / "bitcoin-handoff.json", 1024)
    require(manifest["schema"] == 1 and set(manifest["files"]) == set(HANDOFF_FILES),
            "Unexpected regtest handoff manifest")
    records = {}
    for name in HANDOFF_FILES:
        raw = handoff_bytes(work, name)
        require(sha256(raw).hexdigest() == manifest["files"][name], f"Regtest handoff digest differs for {name}")
        records[name] = json.loads(raw)
    registrations = records["registrations.json"]
    require(len(registrations) == 2 and [target(Withdrawal(**item["withdrawal"])) for item in registrations] ==
            records["targets.json"], "The handoff targets differ from their registrations")
    return registrations, records["bitcoin-blocks.json"], manifest["files"]


def restore_blocks(rpc, chain, registrations):
    blocks = chain["blocks"]
    require(chain["schema"] == 1 and chain["genesis"] == rpc.call("getblockhash", 0) == REGTEST_GENESIS and
            0 < chain["height"] == len(blocks) <= MAX_HANDOFF_HEIGHT and rpc.call("getblockcount") == 0 and
            all((item["height"], item["tip"]) == (chain["height"], chain["tip"]) for item in registrations),
            "A fresh regtest node and the selected funding tip are required")
    total = 0
    for block in blocks:
        require(160 <= len(block) <= 2 * MAX_BLOCK_BYTES and len(block) % 2 == 0, "Unexpected handoff block size")
        raw = bytes.fromhex(block)
        require(raw.hex() == block, "Expected canonical regtest block bytes")
        total += len(raw)
        require(total <= MAX_CHAIN_BYTES and rpc.call("submitblock", block) is None,
                "Bitcoin Core refused a block in the regtest handoff")
    require(rpc.call("getblockcount") == chain["height"] and rpc.call("getbestblockhash") == chain["tip"],
            "The walletless node did not restore the funding tip")


def prepare(work, bitcoind, *, handoff=False):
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
            child_fee = TAPROOT_SPONSOR_FEE_SATS if handoff else 2_000
            child = sign_sponsor(rpc, parent, sponsor, relayer, child_fee)
            register_taproot_release(rpc, withdrawal, raw, funding, child)
            registrations.append({
                "withdrawal": asdict(withdrawal), "signed": raw, "vaultScript": vault_script,
                "height": height, "tip": funding_hash, "refundHeight": height + REFUND_DELAY,
                "miner": miner, "relayer": relayer, "sponsor": sponsor,
            })
            if handoff:
                registrations[-1]["signedChild"] = child
        rpc.call("unloadwallet", "recipient", False)
        require(not rpc.call("getrawmempool"), "Preparing the vaults changed the mempool")
        if handoff:
            chain = capture_blocks(rpc, height, funding_hash)
    emit(work / "registrations.json", registrations)
    emit(work / "targets.json", [target(Withdrawal(**item["withdrawal"])) for item in registrations])
    if handoff:
        emit(work / "bitcoin-blocks.json", chain)
        emit(work / "bitcoin-handoff.json", {
            "schema": 1, "files": {name: sha256(handoff_bytes(work, name)).hexdigest() for name in HANDOFF_FILES},
        })


def check_handoff(work, bitcoind):
    registrations, chain, digests = read_handoff(work)
    datadir = work / "bitcoin-probe"
    datadir.mkdir(mode=0o700)
    with start_regtest(bitcoind, datadir, disable_wallet=True) as rpc:
        restore_blocks(rpc, chain, registrations)
        for item in registrations:
            withdrawal = Withdrawal(**item["withdrawal"])
            funding = FundingBlock(item["height"], item["tip"], item["vaultScript"])
            require_open_window(rpc, withdrawal, funding)
            register_taproot_release(rpc, withdrawal, item["signed"], funding, item["signedChild"])
        require(not rpc.call("getrawmempool") and rpc.call("getbestblockhash") == chain["tip"],
                "The package preflight changed the Bitcoin chain or mempool")
    print(f"REGTEST_HANDOFF_PREFLIGHT blocks={chain['height']} packages=2 tip={chain['tip']} sha256={digests['bitcoin-blocks.json']}")


def confirm(work, bitcoind, *, handoff=False):
    if handoff:
        registrations, chain, digests = read_handoff(work)
    else:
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
    datadir = work / ("bitcoin-replay" if handoff else "bitcoin")
    if handoff:
        datadir.mkdir(mode=0o700)
    with start_regtest(bitcoind, datadir, resume_tip=None if handoff else registrations[0]["tip"],
                       disable_wallet=handoff) as rpc:
        if handoff:
            restore_blocks(rpc, chain, registrations)
        require(rpc.call("getblockhash", 0) == REGTEST_GENESIS and not rpc.call("getrawmempool"),
                "Unexpected Bitcoin chain or mempool")
        for withdrawal, item in zip(withdrawals, registrations):
            funding = FundingBlock(item["height"], item["tip"], item["vaultScript"])
            require_open_window(rpc, withdrawal, funding)
        rpc.call("generatetoaddress", 1, registrations[0]["miner"])
        for withdrawal, item, claim in zip(withdrawals, registrations, claims):
            txid, block, details = confirm_taproot_release(rpc, withdrawal, item,
                                                          signed_child=item["signedChild"] if handoff else None)
            actual = rpc.call("getrawtransaction", txid, False, block)
            require(bytes.fromhex(actual) == bytes.fromhex(item["signed"]),
                    "Bitcoin confirmed different signed bytes")
            require(rpc.call("getblockcount") < item["refundHeight"], "The payout missed the refund window")
            if handoff:
                details["signedChildSha256"] = sha256(bytes.fromhex(item["signedChild"])).hexdigest()
            results.append({
                **claim, "txid": txid, "block": block, "height": rpc.call("getblockcount"),
                "refundHeight": item["refundHeight"], "signedBytesSha256": sha256(bytes.fromhex(actual)).hexdigest(),
                **details,
            })
    receipt = {**approval, "payouts": results}
    if handoff:
        receipt["bitcoinHandoff"] = {"walletSupport": "disabled", "height": chain["height"], "tip": chain["tip"],
                                     "sourceFileDigests": digests}
    emit(work / "multi-asset-release.json", receipt)
    print("MULTI_ASSET_REGTEST_CONFIRMED", json.dumps(results, separators=(",", ":")))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("prepare", "check-handoff", "confirm"))
    parser.add_argument("work", type=Path)
    parser.add_argument("bitcoind", type=Path)
    parser.add_argument("--handoff", action="store_true")
    args = parser.parse_args()
    if args.mode == "check-handoff":
        check_handoff(args.work, args.bitcoind)
    else:
        (prepare if args.mode == "prepare" else confirm)(args.work, args.bitcoind, handoff=args.handoff)
