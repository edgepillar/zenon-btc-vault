"""Confirm the registered Bitcoin payouts and prove the CSV refund in regtest."""

import argparse
from base64 import b64encode
from contextlib import ExitStack
from dataclasses import asdict
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess

from mock_release import Withdrawal
from regtest import (
    COIN, bitcoin_amount, fund_vault, mempool_result, public_key, require, start_regtest,
    synthetic_wif, vault_address,
)
from regtest_taproot import (
    P2A_SCRIPT, REFUND_DELAY, SPONSOR_SATS, FundingBlock, create_vault_wallets,
    fund_depositor_vault, install_vault_descriptor, register_taproot_release,
    require_open_window, sign_key_path, sign_refund, sign_sponsor, vault_descriptor,
)
from withdrawal_authorization import REGTEST_GENESIS

from .bitcoin_regtest_views import (
    mine_observer_view, observe_views, require_current_tips, require_primary_tip, share_regtest_prefix,
)
from .native_checkpoint import GENESIS as ZENON_DEVNET_GENESIS
from .proofs import read_json, write_private
from .regtest_release import confirm_taproot_release, taproot_funding_block


REFUND_FEE_SATS = 1_500
REFUND_DESCENDANTS = 6
REFUND_VIEWS = ("recorded", "reconfirmed", "delivery")
FUNDING_PROFILE = "regtest-vault-funding-v1"
MAX_HANDOFF_HEIGHT = 120
MAX_HANDOFF_BLOCK = 16 * 1024
MAX_HANDOFF_CHAIN = 256 * 1024
HANDOFF_LIMITS = {
    "bitcoin-blocks.json": 2 * MAX_HANDOFF_CHAIN + 4096,
    "registrations.json": 16_384,
    "targets.json": 2_048,
    "verified-funding.json": 64 * 1024,
}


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


def capture_handoff_chain(rpc, verified_tip):
    height = rpc.call("getblockcount")
    require(0 < height <= MAX_HANDOFF_HEIGHT and rpc.call("getblockhash", 0) == REGTEST_GENESIS and
            rpc.call("getbestblockhash") == verified_tip, "Expected the verified short regtest chain")
    blocks = []
    total = 0
    for index in range(1, height + 1):
        block = rpc.call("getblock", rpc.call("getblockhash", index), 0)
        require(160 <= len(block) <= 2 * MAX_HANDOFF_BLOCK and len(block) % 2 == 0,
                "Unexpected regtest block size")
        total += len(block) // 2
        require(total <= MAX_HANDOFF_CHAIN, "Regtest handoff exceeded its chain size limit")
        blocks.append(block)
    return {"schema": 1, "genesis": REGTEST_GENESIS, "tip": verified_tip, "height": height, "blocks": blocks}


def verify_handoff_packages(work, bitcoind, chain, registrations, policy):
    datadir = work / "bitcoin-probe"
    datadir.mkdir(mode=0o700)
    with start_regtest(bitcoind, datadir, disable_wallet=True) as rpc:
        require(rpc.call("getblockhash", 0) == chain["genesis"] and rpc.call("getblockcount") == 0,
                "Expected a fresh walletless Bitcoin regtest node")
        for block in chain["blocks"]:
            require(rpc.call("submitblock", block) is None, "Bitcoin Core refused a handoff block")
        require(rpc.call("getblockcount") == chain["height"] and rpc.call("getbestblockhash") == chain["tip"],
                "The walletless node did not restore the verified Bitcoin tip")
        for item, claim in zip(registrations, policy["authorizers"]):
            withdrawal = Withdrawal(**item["withdrawal"])
            funding = taproot_funding_block(item)
            verify_refund_key_authorization(rpc, policy, claim, withdrawal, item, funding)
            require_open_window(rpc, withdrawal, funding)
            register_taproot_release(rpc, withdrawal, item["signed"], funding, item["signedChild"])
        require(not rpc.call("getrawmempool"), "Checking the packages changed the walletless mempool")


def prepare(work, bitcoind, verifier=None, *, handoff=False):
    policy = read_json(work / "registration-policy.json", 4_096)
    terms = policy["authorizers"]
    require(len(terms) in (2, 3), "Expected two payouts with an optional refund vault")
    require((len(terms) == 2 and not handoff) or verifier is not None,
            "Vault admission requires a Bitcoin funding verifier")
    require(not handoff or len(terms) == 2, "The paired handoff requires two authorized payouts")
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
        for sats in (1_000_000, 1_250_000, 750_000)[:len(terms)]:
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
            if handoff:
                registration["signedChild"] = child
            if index == 2:
                registration["refund"] = sign_refund(rpc, outpoint, depositor, sats - REFUND_FEE_SATS)
                registration["refundScript"] = rpc.call("validateaddress", depositor)["scriptPubKey"]
            registrations.append(registration)
        rpc.call("unloadwallet", "recipient", False)
        require(not rpc.call("getrawmempool"), "Preparing the vaults changed the mempool")
        if len(terms) == 3 or handoff:
            rpc.call("generatetoaddress", 1, miner)
            observer_dir = work / "bitcoin-observer"
            observer_dir.mkdir(mode=0o700)
            with start_regtest(bitcoind, observer_dir) as observer:
                mine_observer_view(rpc, observer, height - 1)
                funding = prove_funding(rpc, observer, work, verifier, registrations)
            emit(work / "verified-funding.json", funding)
            print(f'PASS: verified {len(registrations)} Bitcoin funding outputs before vault admission at tip {funding["tip"]}')
        if handoff:
            chain = capture_handoff_chain(rpc, funding["tip"])
    emit(work / "registrations.json", registrations)
    emit(work / "targets.json", [target(Withdrawal(**item["withdrawal"])) for item in registrations])
    if handoff:
        verify_handoff_packages(work, bitcoind, chain, registrations, policy)
        emit(work / "bitcoin-blocks.json", chain)
        digests = {}
        for name, limit in HANDOFF_LIMITS.items():
            with (work / name).open("rb") as source:
                raw = source.read(limit + 1)
            require(0 < len(raw) <= limit, f"Bitcoin handoff file exceeds its limit: {name}")
            digests[name] = sha256(raw).hexdigest()
        emit(work / "bitcoin-handoff.json", {"schema": 1, "files": digests})
        print("PASS: walletless Bitcoin Core checked both original signed payout and sponsor packages")


def confirm_bitcoin_refund(rpc, withdrawal, item):
    raw = item["refund"]
    transaction = rpc.call("decoderawtransaction", raw)
    tx_input, = transaction["vin"]
    output, = transaction["vout"]
    require((tx_input["txid"], tx_input["vout"], tx_input["sequence"]) ==
            (withdrawal.txid, withdrawal.vout, REFUND_DELAY) and
            len(tx_input.get("txinwitness", [])) == 3, "Expected the selected CSV script-path spend")
    sats = withdrawal.amount_sats - REFUND_FEE_SATS
    require(output["scriptPubKey"]["hex"] == item["refundScript"] and output["value"] * COIN == sats,
            "Bitcoin refund changed the registered return output")
    first_height = item["refundHeight"]
    remaining = first_height - 2 - rpc.call("getblockcount")
    require(remaining >= 0, "The fixture must check the refund before CSV maturity")
    if remaining:
        rpc.call("generatetoaddress", remaining, item["miner"])
    early = mempool_result(rpc, raw)
    require(not early["allowed"] and early.get("reject-reason") == "non-BIP68-final",
            "Bitcoin Core did not refuse the early CSV refund")
    rpc.call("generatetoaddress", 1, item["miner"])
    require(rpc.call("sendrawtransaction", raw) == transaction["txid"], "Unexpected refund txid")
    block, = rpc.call("generatetoaddress", 1, item["miner"])
    require(rpc.call("getblockcount") == first_height, "The refund did not confirm at CSV maturity")
    rpc.call("generatetoaddress", REFUND_DESCENDANTS, item["miner"])
    return confirmed_refund(rpc, withdrawal, item, transaction["txid"], block, first_height)


def confirmed_refund(rpc, withdrawal, item, txid, block, height):
    require(rpc.call("getblockhash", height) == block and
            rpc.call("getblockhash", item["height"]) == item["tip"] and
            rpc.call("getblockheader", block)["confirmations"] == REFUND_DESCENDANTS + 1,
            "The funded branch must still contain the buried refund")
    actual = rpc.call("getrawtransaction", txid, False, block)
    require(bytes.fromhex(actual) == bytes.fromhex(item["refund"]) and
            rpc.call("gettxout", withdrawal.txid, withdrawal.vout, False) is None,
            "The confirmed refund must spend the original vault with its exact signed bytes")
    return {
        "target": target(withdrawal), "txid": txid, "block": block, "height": height,
        "descendants": REFUND_DESCENDANTS, "sats": withdrawal.amount_sats - REFUND_FEE_SATS,
        "signedBytesSha256": sha256(bytes.fromhex(actual)).hexdigest(),
    }


def registration_fields(registration):
    withdrawal = registration["withdrawal"]
    return [
        f'{withdrawal["txid"]}:{withdrawal["vout"]}', registration["tip"], str(withdrawal["amount_sats"]),
    ]


def write_proof_input(directory, name, raw, limit):
    data = bytes.fromhex(raw)
    require(0 < len(data) <= limit, f"Invalid size for {name}")
    write_private(directory / name, data)
    return b64encode(data).decode("ascii")


def capture_funding_inputs(rpc, directory, registration):
    txid = registration["withdrawal"]["txid"]
    block = registration["tip"]
    return {
        "funding.tx": write_proof_input(
            directory, "funding.tx", rpc.call("getrawtransaction", txid, False, block), 4_096,
        ),
        "funding.proof": write_proof_input(
            directory, "funding.proof", rpc.call("gettxoutproof", [txid], block), 4_096,
        ),
    }


def funding_proof_command(verifier, directory, headers, tip, registration):
    return [
        str(verifier), "--vault-funding", str(directory), str(headers), tip,
        *registration_fields(registration), registration["vaultScript"],
    ]


def prove_funding(rpc, observer, work, verifier, registrations):
    root = work / "bitcoin-funding-proof"
    root.mkdir(mode=0o700)
    headers = root / "chain.headers"
    tip, selection = observe_views(rpc, observer, root, verifier)
    proofs = []
    for index, registration in enumerate(registrations):
        directory = root / str(index)
        directory.mkdir(mode=0o700)
        inputs = capture_funding_inputs(rpc, directory, registration)
        checked = subprocess.run(
            funding_proof_command(verifier, directory, headers, tip, registration),
            capture_output=True, text=True, timeout=30, check=False,
        )
        require(checked.returncode == 0, f"Independent Bitcoin funding verification failed: {checked.stderr.strip()}")
        require(checked.stdout.strip() == str(registration["height"]),
                "The verified Bitcoin funding height must match registration")
        proofs.append({
            "height": registration["height"], "block": registration["tip"],
            "vaultScript": registration["vaultScript"], "filesBase64": inputs,
        })
    require_current_tips(rpc, observer, tip, selection["observerTip"])
    print("PASS: selected the higher-work Bitcoin tip before vault admission")
    return {
        "profile": FUNDING_PROFILE, "tip": tip, "headersBase64": b64encode(headers.read_bytes()).decode("ascii"),
        "targets": [target(Withdrawal(**item["withdrawal"])) for item in registrations], "proofs": proofs,
        "selection": selection,
    }


def refund_proof_command(verifier, directory, headers, tip, registration):
    return [
        str(verifier), "--csv-refund", str(directory), str(headers), tip,
        *registration_fields(registration), registration["fundingAuthorization"]["publicKeys"][2],
        sha256(bytes.fromhex(registration["refund"])).hexdigest(),
    ]


def verify_bitcoin_refund(rpc, observer, directory, verifier, registration, refund):
    directory.mkdir(mode=0o700)
    encoded = capture_funding_inputs(rpc, directory, registration)
    encoded["refund.block"] = write_proof_input(
        directory, "refund.block", rpc.call("getblock", refund["block"], 0), 32 * 1024,
    )
    tip, selection = verify_refund_views(rpc, observer, directory, verifier, registration, refund, directory)
    print("PASS: selected the higher-work Bitcoin tip before the Zenon refund relay")
    print(f'PASS: verified buried CSV refund at height {refund["height"]} on selected regtest tip {tip}')
    return {
        "profile": "regtest-csv-refund-v1", "tip": tip, "fundingBlock": registration["tip"],
        "refundPublicKey": registration["fundingAuthorization"]["publicKeys"][2], "chainWork": selection["work"],
        "selection": selection,
        "filesBase64": {**encoded, "chain.headers": b64encode((directory / "chain.headers").read_bytes()).decode("ascii")},
    }


def verify_refund_views(rpc, observer, snapshots, verifier, registration, refund, evidence):
    tip, selection = observe_views(rpc, observer, snapshots, verifier)
    checked = subprocess.run(
        refund_proof_command(verifier, evidence, snapshots / "chain.headers", tip, registration),
        capture_output=True, text=True, timeout=30, check=False,
    )
    require(checked.returncode == 0, f"Independent Bitcoin refund verification failed: {checked.stderr.strip()}")
    result = checked.stdout.split()
    require(result == [str(refund["height"]), refund["block"], refund["txid"], selection["work"]],
            "The verified Bitcoin block and transaction must match the relay receipt")
    require_current_tips(rpc, observer, tip, selection["observerTip"])
    return tip, selection


def registered_refund(work, view):
    registrations = read_json(work / "registrations.json", 16_384)
    require(len(registrations) == 3, "Expected a registered Bitcoin refund")
    registration = registrations[2]
    original = read_json(work / "multi-asset-bitcoin.json", 128 * 1024)["bitcoinRefund"]
    refund = original if view == "recorded" else read_json(work / f"bitcoin-refund-{view}.json", 96 * 1024)
    require(refund["target"] == target(Withdrawal(**registration["withdrawal"]))
            and refund["signedBytesSha256"] == sha256(bytes.fromhex(registration["refund"])).hexdigest()
            and refund["txid"] == original["txid"],
            "The refund recheck must use the registered target and signed transaction")
    return registration, refund


def refund_proof_directory(work, view):
    suffix = "" if view == "recorded" else f"-{view}"
    return work / f"bitcoin-refund{suffix}-proof"


def extend_refund_observer(work, bitcoind, view="recorded"):
    """Let the isolated observer's existing branch overtake the original refund branch."""
    _, refund = registered_refund(work, view)
    proof = refund["proof"]
    with start_regtest(bitcoind, work / "bitcoin", resume_tip=proof["tip"]) as rpc, \
            start_regtest(bitcoind, work / "bitcoin-observer", resume_tip=proof["selection"]["observerTip"]) as observer:
        blocks = rpc.call("getblockcount") - observer.call("getblockcount") + 1
        require(1 <= blocks <= REFUND_DESCENDANTS + 2, "Unexpected refund fork depth")
        for _ in range(blocks):
            observer.call("generateblock", "raw(51)", [])
        require(observer.call("getblockhash", refund["height"]) != refund["block"],
                "Expected a competing refund view")


def reconfirm_refund(work, bitcoind, verifier, view="recorded"):
    require(verifier is not None, "Refund reconfirmation requires the Bitcoin verifier")
    require(view in ("recorded", "reconfirmed"), "The fixture has no further refund views")
    destination = "reconfirmed" if view == "recorded" else "delivery"
    registration, original = registered_refund(work, view)
    withdrawal = Withdrawal(**registration["withdrawal"])
    with start_regtest(bitcoind, work / "bitcoin", resume=True) as rpc, \
            start_regtest(bitcoind, work / "bitcoin-observer", resume=True) as observer:
        height = observer.call("getblockcount")
        require(rpc.call("getblockcount") < height < 255 - REFUND_DESCENDANTS
                and rpc.call("getblockhash", original["height"]) == original["block"]
                and observer.call("getblockhash", original["height"]) != original["block"]
                and observer.call("getblockhash", registration["height"]) == registration["tip"],
                "Expected a higher-work fixture branch with the original funding and without the refund")
        share_regtest_prefix(observer, rpc, height)
        require(rpc.call("gettxout", withdrawal.txid, withdrawal.vout, False) is not None,
                "The refund outpoint must be available on the replacement branch")
        block = rpc.call("generateblock", registration["miner"], [registration["refund"]])["hash"]
        rpc.call("generatetoaddress", REFUND_DESCENDANTS, registration["miner"])
        refund = confirmed_refund(rpc, withdrawal, registration, original["txid"], block, height + 1)
        evidence = refund_proof_directory(work, destination)
        proof = verify_bitcoin_refund(rpc, observer, evidence, verifier, registration, refund)
    receipt = {**refund, "proof": proof}
    emit(work / f"bitcoin-refund-{destination}.json", receipt)
    return receipt


def recheck_refund(work, bitcoind, verifier, stage, snapshots, *, view="recorded"):
    require(verifier is not None, "Refund recheck requires the Bitcoin verifier")
    registration, refund = registered_refund(work, view)
    evidence = refund_proof_directory(work, view)
    proof = refund["proof"]
    require(proof["profile"] == "regtest-csv-refund-v1", "Unexpected Bitcoin refund proof profile")
    snapshots.mkdir(mode=0o700)
    with start_regtest(bitcoind, work / "bitcoin", resume=True) as rpc, \
            start_regtest(bitcoind, work / "bitcoin-observer", resume=True) as observer:
        tip, selection = verify_refund_views(
            rpc, observer, snapshots, verifier, registration, refund, evidence,
        )

    digests = {}
    new_headers = {}
    for name, path, original in (
        ("primary", snapshots / "chain.headers", proof["filesBase64"]["chain.headers"]),
        ("observer", snapshots / "observer.headers", proof["selection"]["observerHeadersBase64"]),
    ):
        raw = path.read_bytes()
        digest = sha256(raw).hexdigest()
        digests[name] = digest
        encoded = b64encode(raw).decode("ascii")
        if encoded != original:
            new_headers[digest] = encoded
    return {
        "stage": stage, "target": refund["target"], "txid": refund["txid"], "block": refund["block"],
        "tip": tip, "observerTip": selection["observerTip"], "work": selection["work"],
        "headersSha256": digests, "newHeaders": new_headers,
    }


def confirm(work, bitcoind, verifier=None):
    registrations = read_json(work / "registrations.json", 16_384)
    require(len(registrations) in (2, 3), "Expected two payouts with an optional refund vault")
    require(len(registrations) == 2 or verifier is not None, "The CSV refund requires a Bitcoin proof verifier")
    withdrawals = [Withdrawal(**item["withdrawal"]) for item in registrations]
    targets = [target(item) for item in withdrawals]
    funding_proof = None
    if len(registrations) == 3:
        funding_proof = read_json(work / "verified-funding.json", 64 * 1024)
        require(funding_proof["profile"] == FUNDING_PROFILE and funding_proof["targets"] == targets,
                "The verified funding differs from the registered vaults")
        require("selection" in funding_proof, "The handoff requires both Bitcoin funding views")
    approval = read_json(work / "verified-authorizations.json")
    require(approval["schema"] == 1 and approval["chainId"] == 69 and approval["domain"] == 1,
            "Unexpected authorization profile")
    claims = approval["claims"]
    require([item["target"] for item in claims] == targets,
            "The verified authorizations differ from the Bitcoin registrations")
    for key in ("owner", "asset", "input"):
        require(len({item[key] for item in claims[:2]}) == 2, "Expected distinct asset-scoped payouts")
    require(len({(item.txid, item.vout) for item in withdrawals}) == len(withdrawals),
            "A funding outpoint was reused")
    results = []
    resume_tip = funding_proof["tip"] if funding_proof is not None else registrations[0]["tip"]
    with start_regtest(bitcoind, work / "bitcoin", resume_tip=resume_tip) as rpc, ExitStack() as observers:
        require(rpc.call("getblockhash", 0) == REGTEST_GENESIS and not rpc.call("getrawmempool"),
                "Unexpected Bitcoin chain or mempool")
        for withdrawal, item, claim in zip(withdrawals, registrations, claims):
            funding = taproot_funding_block(item)
            require_open_window(rpc, withdrawal, funding)
            verify_refund_key_authorization(rpc, approval, claim, withdrawal, item, funding)
        if funding_proof is None:
            rpc.call("generatetoaddress", 1, registrations[0]["miner"])
        else:
            observer_tip = funding_proof["selection"]["observerTip"]
            observer = observers.enter_context(start_regtest(bitcoind, work / "bitcoin-observer", resume_tip=observer_tip))
            require_primary_tip(verifier, work / "bitcoin-funding-proof", resume_tip, observer_tip)
            require_current_tips(rpc, observer, resume_tip, observer_tip)
        for withdrawal, item, claim in zip(withdrawals[:2], registrations[:2], claims[:2]):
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
        refund = confirm_bitcoin_refund(rpc, withdrawals[2], registrations[2]) if len(withdrawals) == 3 else None
        if refund is not None:
            mine_observer_view(rpc, observer, refund["height"] - 1)
            proof = verify_bitcoin_refund(rpc, observer, work / "bitcoin-refund-proof", verifier, registrations[2], refund)
    receipt = {**approval, "payouts": results}
    if refund is None:
        emit(work / "multi-asset-release.json", receipt)
    else:
        emit(work / "multi-asset-bitcoin.json", {
            **receipt, "bitcoinFunding": funding_proof, "bitcoinRefund": {**refund, "proof": proof},
        })
        print("MULTI_ASSET_BITCOIN_REFUND_CONFIRMED", json.dumps(refund, separators=(",", ":")))
    print("MULTI_ASSET_REGTEST_CONFIRMED", json.dumps(results, separators=(",", ":")))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=(
        "prepare", "confirm", "extend-refund-observer", "reconfirm-refund",
        "recheck-record", "recheck-hold", "recheck-reanchor", "recheck-claim",
        "recheck-defer-release", "recheck-approve", "recheck-relay", "recheck-release",
    ))
    parser.add_argument("work", type=Path)
    parser.add_argument("bitcoind", type=Path)
    parser.add_argument("--bitcoin-proof-verifier", "--bitcoin-refund-verifier", type=Path)
    parser.add_argument("--handoff", action="store_true", help="Retain paired regtest packages and their funding chain")
    parser.add_argument("--refund-view", choices=REFUND_VIEWS, default="recorded")
    parser.add_argument("--reconfirmed", dest="refund_view", action="store_const", const="reconfirmed")
    args = parser.parse_args()
    if args.mode == "prepare":
        prepare(args.work, args.bitcoind, args.bitcoin_proof_verifier, handoff=args.handoff)
    elif args.mode == "confirm":
        confirm(args.work, args.bitcoind, args.bitcoin_proof_verifier)
    elif args.mode == "extend-refund-observer":
        extend_refund_observer(args.work, args.bitcoind, args.refund_view)
    elif args.mode == "reconfirm-refund":
        reconfirm_refund(args.work, args.bitcoind, args.bitcoin_proof_verifier, args.refund_view)
    else:
        stage = args.mode.removeprefix("recheck-")
        receipt = recheck_refund(
            args.work, args.bitcoind, args.bitcoin_proof_verifier, stage, args.work / f"refund-{stage}-views",
            view=args.refund_view,
        )
        print(json.dumps(receipt, separators=(",", ":")))
