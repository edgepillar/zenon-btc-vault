"""Exercise a fixed-recipient Taproot vault and its CSV refund on Bitcoin regtest."""

import argparse
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, TypeVar

from mock_release import RegisteredRelease, ReleaseRefused, Withdrawal
from regtest import (
    COIN,
    VAULT_SATS,
    RegtestError,
    bitcoin_amount,
    fund_vault,
    mempool_result,
    public_key,
    require,
    start_regtest,
    synthetic_wif,
    vault_address,
)
from regtest_fee_paths import require_mined, submit_release_package
from withdrawal_authorization import AuthorizedRelease, REGTEST_GENESIS, WithdrawalSource, encode_authorization, outbox_root


REFUND_DELAY = 6
RELEASE_SEQUENCE = 0xFFFFFFFD
P2A_SCRIPT = "51024e73"
SPONSOR_SATS = 100_000
ReleasePayload = TypeVar("ReleasePayload")


@dataclass(frozen=True)
class FundingBlock:
    height: int
    block_hash: str
    vault_script: str


def create_vault_wallets(rpc):
    for wallet in ("miner", "depositor", "recipient", "relayer"):
        rpc.call("createwallet", wallet)
    rpc.call("createwallet", "depositor-refund", False, True)


def vault_descriptor(first, second, recovery):
    return f"tr(musig({first},{second}),and_v(v:pk({recovery}),older({REFUND_DELAY})))"


def import_vault_descriptor(rpc, wallet, descriptor, address):
    require(vault_address(rpc, descriptor) == address, "Signer descriptor changed the vault address")
    checksum = rpc.call("getdescriptorinfo", descriptor)["checksum"]
    result, = rpc.call("importdescriptors", [{"desc": f"{descriptor}#{checksum}", "timestamp": "now"}], wallet=wallet)
    require(result["success"], "Bitcoin Core refused a vault descriptor")


def install_vault_descriptor(rpc, keys=None):
    depositor, recipient, refund = keys if keys is not None else (synthetic_wif() for _ in range(3))
    depositor_pub, recipient_pub, refund_pub = (public_key(rpc, key) for key in (depositor, recipient, refund))
    address = vault_address(rpc, vault_descriptor(depositor_pub, recipient_pub, refund_pub))
    for wallet, desc in (
        ("depositor", vault_descriptor(depositor, recipient_pub, refund_pub)),
        ("recipient", vault_descriptor(depositor_pub, recipient, refund_pub)),
        ("depositor-refund", vault_descriptor(depositor_pub, recipient_pub, refund)),
    ):
        import_vault_descriptor(rpc, wallet, desc, address)
    return address


def fund_depositor_vault(rpc, coin, address, amount_sats):
    outpoint = {field: coin[field] for field in ("txid", "vout")}
    funded = rpc.call("walletcreatefundedpsbt", [outpoint], [{address: bitcoin_amount(amount_sats)}],
                      0, {"add_inputs": False, "fee_rate": 2}, True, wallet="depositor")
    signed = rpc.call("walletprocesspsbt", funded["psbt"], wallet="depositor")
    require(signed["complete"], "The depositor could not sign the vault funding transaction")
    decoded = rpc.call("decoderawtransaction", signed["hex"])
    require(len(decoded["vin"]) == 1 and
            {field: decoded["vin"][0][field] for field in outpoint} == outpoint,
            "Vault funding must use only its confirmed depositor coin")
    outputs = [output for output in decoded["vout"] if output["scriptPubKey"].get("address") == address]
    require(len(outputs) == 1 and outputs[0]["value"] * COIN == amount_sats,
            "Vault funding changed the deposit amount")
    return {"txid": rpc.call("sendrawtransaction", signed["hex"]), "vout": outputs[0]["n"]}


def sign_key_path(rpc, outpoint, outputs):
    psbt = rpc.call("createpsbt", [{**outpoint, "sequence": RELEASE_SEQUENCE}], outputs, 0, True, 3, 0)
    signers = ("depositor", "recipient")

    def signing_round(round_psbt):
        contributions = []
        for wallet in signers:
            result = rpc.call("walletprocesspsbt", round_psbt, True, "DEFAULT", True, False, wallet=wallet)
            require(not rpc.call("finalizepsbt", result["psbt"])["complete"],
                    "A single signing wallet finalized the MuSig2 release")
            contributions.append(result["psbt"])
        return rpc.call("combinepsbt", contributions)

    with_nonces = signing_round(psbt)
    nonce_input, = rpc.call("decodepsbt", with_nonces)["inputs"]
    require(len(nonce_input.get("musig2_pubnonces", [])) == 2, "Expected two public nonce contributions")
    require(not rpc.call("finalizepsbt", with_nonces)["complete"], "Public nonces alone finalized the release")
    with_signatures = signing_round(with_nonces)
    signed_input, = rpc.call("decodepsbt", with_signatures)["inputs"]
    require(len(signed_input.get("musig2_partial_sigs", [])) == 2, "Expected two partial signature contributions")
    result = rpc.call("finalizepsbt", with_signatures)
    require(result["complete"], "Bitcoin Core did not aggregate the MuSig2 signatures")
    return result["hex"]


def sign_refund(rpc, outpoint, address, amount_sats):
    psbt = rpc.call("createpsbt", [{**outpoint, "sequence": REFUND_DELAY}],
                   [{address: bitcoin_amount(amount_sats)}], 0, True, 3, 0)
    result = rpc.call("walletprocesspsbt", psbt, True, "DEFAULT", True, True, wallet="depositor-refund")
    require(result["complete"], "The depositor could not sign its CSV refund")
    refund = rpc.call("decoderawtransaction", result["hex"])
    refund_input, = refund["vin"]
    require(refund_input["sequence"] == REFUND_DELAY and len(refund_input.get("txinwitness", [])) == 3,
            "Expected a relative timelock and a Taproot script-path witness")
    return result["hex"]


def sign_sponsor(rpc, parent_txid, sponsor, change, fee_sats, *, wallet="relayer", padding_bytes=0,
                 sponsor_sats=SPONSOR_SATS):
    anchor = {"txid": parent_txid, "vout": 1}
    inputs = [anchor, sponsor]
    outputs = [{change: bitcoin_amount(sponsor_sats - fee_sats)}]
    if padding_bytes:
        outputs.append({"data": "00" * padding_bytes})
    raw = rpc.call("createrawtransaction", inputs, outputs, 0, True, 3)
    signed = rpc.call("signrawtransactionwithwallet", raw, [
        {**anchor, "scriptPubKey": P2A_SCRIPT, "amount": 0},
    ], "DEFAULT", wallet=wallet)
    require(signed["complete"], "The relayer could not sign the anchor package child")
    return signed["hex"]


def current_funding_tip(rpc, withdrawal, funding_block, genesis=REGTEST_GENESIS):
    require(rpc.call("getblockhash", 0) == genesis, "The vault is on another Bitcoin network")
    output = rpc.call("gettxout", withdrawal.txid, withdrawal.vout, True)
    require(output is not None and output["confirmations"] > 0, "Expected an unspent confirmed vault")
    require(output["value"] * COIN == withdrawal.amount_sats and
            output["scriptPubKey"]["hex"] == funding_block.vault_script, "The selected vault output changed")
    tip = rpc.call("getblockheader", output["bestblock"])
    require(tip["height"] - output["confirmations"] + 1 == funding_block.height and
            rpc.call("getblockhash", funding_block.height) == funding_block.block_hash and
            rpc.call("getbestblockhash") == output["bestblock"], "The confirmed vault block changed")
    return tip["height"]


def register_taproot_release(rpc, withdrawal, raw, funding_block, sponsor_child):
    candidate = RegisteredRelease(withdrawal, raw)
    decoded = rpc.call("decoderawtransaction", candidate.signed_transaction)
    require(decoded["version"] == 3 and decoded["locktime"] == 0 and
            len(decoded["vin"]) == 1 and len(decoded["vout"]) == 2, "Expected the TRUC release profile")
    tx_input, = decoded["vin"]
    witness = tx_input.get("txinwitness", [])
    require((tx_input["txid"], tx_input["vout"], tx_input["sequence"]) ==
            (withdrawal.txid, withdrawal.vout, RELEASE_SEQUENCE) and
            not tx_input["scriptSig"]["hex"] and len(witness) == 1 and len(witness[0]) == 128,
            "The release must spend the vault using a default-sighash Taproot key-path witness")
    payout, anchor = decoded["vout"]
    require(payout["value"] * COIN == withdrawal.amount_sats and
            payout["scriptPubKey"]["hex"] == withdrawal.recipient_script_pubkey,
            "The payout differs from the authorized withdrawal")
    require(anchor["value"] == 0 and anchor["scriptPubKey"]["hex"] == P2A_SCRIPT,
            "The release must have a zero-value P2A anchor")
    current_funding_tip(rpc, withdrawal, funding_block)
    block = rpc.call("generateblock", "raw(51)", [candidate.signed_transaction, sponsor_child], False)
    require(bool(block.get("hex")), "Bitcoin Core did not validate an unsubmitted package block")
    return candidate


def require_open_window(rpc, withdrawal, funding_block, genesis=REGTEST_GENESIS):
    tip_height = current_funding_tip(rpc, withdrawal, funding_block, genesis)
    require(tip_height + 1 < funding_block.height + REFUND_DELAY, "The release window has closed")
    return tip_height


def open_in_release_window(
    rpc,
    withdrawal: Withdrawal,
    funding_block: FundingBlock,
    open_payload: Callable[[], ReleasePayload],
) -> ReleasePayload:
    """Run the registered opener and recheck funding before returning its payload."""
    require_open_window(rpc, withdrawal, funding_block)
    payload = open_payload()
    require_open_window(rpc, withdrawal, funding_block)
    return payload


def open_before_refund(rpc, authorized, message, proof, funding_block):
    return open_in_release_window(
        rpc, authorized.registration.withdrawal, funding_block,
        lambda: authorized.release_signed_transaction(message, proof, observed_bitcoin_genesis=REGTEST_GENESIS),
    )


def require_release_refused(rpc, gate, message, proof, funding, reason):
    try:
        open_before_refund(rpc, gate, message, proof, funding)
    except (RegtestError, ReleaseRefused) as exc:
        require(str(exc) == reason, f"Expected release refusal with reason '{reason}'")
    else:
        raise RegtestError(f"Release opened when it should have been refused for '{reason}'")


def require_confirmed_payout(rpc, parent, script, amount_sats):
    payout = rpc.call("gettxout", parent, 0, False)
    require(payout is not None and payout["confirmations"] > 0 and payout["scriptPubKey"]["hex"] == script and
            payout["value"] * COIN == amount_sats, "The exact fixed recipient payout was not confirmed")
    require(rpc.call("gettxout", parent, 1, False) is None, "The mined package left its anchor unspent")


def run_controls(rpc, vault_sats):
    require(50_000 <= vault_sats <= COIN, "Vault amount must be between 50000 and 100000000 satoshis")
    create_vault_wallets(rpc)
    rpc.call("createwallet", "backup-relayer")
    miner = rpc.call("getnewaddress", "", "bech32", wallet="miner")
    depositor = rpc.call("getnewaddress", "", "bech32", wallet="depositor")
    recipient = rpc.call("getnewaddress", "", "bech32m", wallet="recipient")
    relayer = rpc.call("getnewaddress", "", "bech32m", wallet="relayer")
    backup_relayer = rpc.call("getnewaddress", "", "bech32m", wallet="backup-relayer")
    recipient_script = rpc.call("validateaddress", recipient)["scriptPubKey"]
    anchor_address = rpc.call("decodescript", P2A_SCRIPT)["address"]
    vault = install_vault_descriptor(rpc)

    # Two vaults for the refund race, one for a pre-cutoff payout, and one for funding revalidation.
    child_fees = (2_000, 10_000, 2_000, 2_000)
    vault_count = len(child_fees)
    # Give each funding payment a confirmed input available without using change.
    funding_payments = 2 * vault_count + 1
    rpc.call("generatetoaddress", 101 + funding_payments, miner)
    require(len(rpc.call("listunspent", 1, wallet="miner")) >= funding_payments,
            "Miner coinbase inputs are unavailable")
    for _ in range(vault_count):
        deposit_coin = rpc.call("getnewaddress", "", "bech32", wallet="depositor")
        fund_vault(rpc, deposit_coin, amount_sats=vault_sats + 25_000, wallet="miner")
    sponsors = [fund_vault(rpc, relayer, amount_sats=SPONSOR_SATS, wallet="miner") for _ in range(vault_count)]
    backup_sponsor = fund_vault(rpc, backup_relayer, amount_sats=SPONSOR_SATS, wallet="miner")
    rpc.call("generatetoaddress", 1, miner)
    funded = rpc.call("listunspent", 1, wallet="depositor")
    require(len(funded) == vault_count and all(item["amount"] * COIN == vault_sats + 25_000 for item in funded),
            "The depositor must have independently confirmed funding coins")
    outpoints = [fund_depositor_vault(rpc, coin, vault, vault_sats) for coin in funded]
    funding_hash, = rpc.call("generatetoaddress", 1, miner)
    funding = FundingBlock(rpc.call("getblockcount"), funding_hash, rpc.call("validateaddress", vault)["scriptPubKey"])

    source = WithdrawalSource(0, 1, 0, "11" * 32)
    releases = []
    parents = []
    children = []
    for index, (outpoint, sponsor, child_fee) in enumerate(zip(outpoints, sponsors, child_fees), start=1):
        claim = Withdrawal("zenon:0", "1", f"{index:064x}", amount_sats=vault_sats,
                           recipient_script_pubkey=recipient_script, **outpoint)
        raw = sign_key_path(rpc, outpoint, [{recipient: bitcoin_amount(vault_sats)}, {anchor_address: 0}])
        parent = rpc.call("decoderawtransaction", raw)["txid"]
        child = sign_sponsor(rpc, parent, sponsor, relayer, child_fee)
        parents.append(parent)
        children.append(child)
        releases.append(register_taproot_release(rpc, claim, raw, funding, child))
    refunds = [sign_refund(rpc, outpoint, depositor, vault_sats - fee)
               for outpoint, fee in zip(outpoints, (20_000, 1_500))]
    require(not rpc.call("getrawmempool") and rpc.call("getbestblockhash") == funding_hash,
            "Vault registration changed the mempool or tip")
    print("PASS: two MuSig2 wallets registered exact zero-fee Taproot parents with P2A anchors", flush=True)

    messages = [encode_authorization(item.withdrawal, source, REGTEST_GENESIS) for item in releases]
    leaves = [outbox_root(message, bytes(4)) for message in messages]
    proofs = [bytes.fromhex("0000000101") + leaves[1], bytes.fromhex("0000000100") + leaves[0],
              bytes(4), bytes(4)]
    root = outbox_root(messages[0], proofs[0])
    gates = [AuthorizedRelease(item, source, REGTEST_GENESIS, trusted_root)
             for item, trusted_root in zip(releases, [root, root, *leaves[2:]])]
    rpc.call("generatetoaddress", REFUND_DELAY - 2, miner)
    early = mempool_result(rpc, refunds[0])
    require(not early["allowed"] and early.get("reject-reason") == "non-BIP68-final",
            "The CSV refund was not refused before maturity")
    require_release_refused(rpc, gates[0], messages[1], proofs[1], funding,
                            "Authenticated outbox message does not authorize the registered Bitcoin withdrawal")
    require_release_refused(rpc, gates[0], messages[0], bytes(4), funding,
                            "Outbox proof does not match the trusted root")
    opened = [open_before_refund(rpc, gate, message, proof, funding)
              for gate, message, proof in zip(gates, messages, proofs)]
    require(not mempool_result(rpc, opened[0])["allowed"], "The zero-fee parent was admitted alone")
    print("PASS: Bitcoin advanced during the wait and an unrelated claim and wrong outbox proof were refused", flush=True)

    oversized = sign_sponsor(rpc, parents[0], sponsors[0], relayer, 2_000, padding_bytes=1_100)
    require(rpc.call("decoderawtransaction", oversized)["vsize"] > 1_000, "Expected an oversized TRUC child")
    result = rpc.call("submitpackage", [opened[0], oversized])
    errors = [result["package_msg"], *(tx.get("error", "") for tx in result.get("tx-results", {}).values())]
    require(any("TRUC-violation" in error for error in errors) and not rpc.call("getrawmempool"),
            "Bitcoin Core did not enforce the TRUC child size limit")
    first_package = submit_release_package(rpc, opened[0], children[0], child_fees[0])
    require(set(rpc.call("getrawmempool")) == first_package, "Expected the sponsored release package")
    print("PASS: the relayer pays the full fee and oversized TRUC children are refused", flush=True)

    rpc.call("unloadwallet", "recipient")
    require("recipient" not in rpc.call("listwallets"), "The recipient wallet must be unloaded for sponsorship")
    offline_parent = parents[2]
    initial_fee = 3_000
    offline_child = sign_sponsor(rpc, offline_parent, sponsors[2], relayer, initial_fee)
    offline_package = submit_release_package(rpc, opened[2], offline_child, initial_fee)
    require(set(rpc.call("getrawmempool")) == (first_package | offline_package),
            "The offline recipient's package was not accepted")
    require_release_refused(rpc, gates[2], messages[2], proofs[2], funding, "Expected an unspent confirmed vault")

    backup_fee = 12_000
    bumped_child = sign_sponsor(rpc, offline_parent, backup_sponsor, backup_relayer, backup_fee,
                                wallet="backup-relayer")
    bumped_txid = rpc.call("sendrawtransaction", bumped_child)
    require(set(rpc.call("getrawmempool")) == (first_package | {offline_parent, bumped_txid}),
            "The higher-fee child did not replace the original sponsor")
    require(rpc.call("getmempoolentry", bumped_txid)["fees"]["base"] * COIN == backup_fee,
            "The backup relayer did not pay the expected fee")

    # Mine the offline recipient's payout while carrying the first package over the cutoff.
    block = rpc.call("generateblock", miner, [offline_parent, bumped_txid])["hash"]
    require(set(rpc.call("getblock", block)["tx"][1:]) == {offline_parent, bumped_txid},
            "The expected offline recipient package was not mined")
    require_confirmed_payout(rpc, offline_parent, recipient_script, vault_sats)
    require(set(rpc.call("getrawmempool")) == first_package, "The first package must remain pending at the cutoff")
    require(rpc.call("getblockcount") == funding.height + REFUND_DELAY - 1, "Unexpected CSV maturity height")
    print(f"PASS: the offline recipient received {vault_sats} sats before CSV maturity after a fee bump "
          f"from {initial_fee} to {backup_fee} sats")

    require_release_refused(rpc, gates[1], messages[1], proofs[1], funding, "The release window has closed")
    first_refund = rpc.call("sendrawtransaction", refunds[0])
    require(set(rpc.call("getrawmempool")) == {first_refund}, "The mature refund did not replace the first package")
    require_mined(rpc, miner, {first_refund}, first_package)

    # A release opened before the cutoff can still arrive after a refund.
    second_refund = rpc.call("sendrawtransaction", refunds[1])
    second_package = submit_release_package(rpc, opened[1], children[1], child_fees[1])
    require(set(rpc.call("getrawmempool")) == second_package, "The second package did not replace the refund")
    require_mined(rpc, miner, second_package, {second_refund})
    require_confirmed_payout(rpc, parents[1], recipient_script, vault_sats)
    parent_vsize = rpc.call("decoderawtransaction", opened[1])["vsize"]
    child_vsize = rpc.call("decoderawtransaction", children[1])["vsize"]
    print("PASS: the cutoff blocks new releases and both mature refund competition orders are exercised")
    print(f"PASS: fixed payout {vault_sats} sats, parent {parent_vsize} vB, child {child_vsize} vB, "
          f"relayer fee {child_fees[1]} sats")

    # Reconfirm the exact same unspent output at the same height in another block.
    reorg_outpoint = outpoints[3]
    funding_raw = rpc.call("getrawtransaction", reorg_outpoint["txid"], False, funding.block_hash)
    rpc.call("invalidateblock", funding.block_hash)
    require(rpc.call("getblockcount") == funding.height - 1, "The funding block was not disconnected")
    require_release_refused(rpc, gates[3], messages[3], proofs[3], funding, "Expected an unspent confirmed vault")
    new_block = rpc.call("generateblock", miner, [funding_raw])["hash"]
    require(new_block != funding.block_hash and rpc.call("getblockcount") == funding.height,
            "The funding transaction must be reconfirmed in a different block at the original height")
    require_release_refused(rpc, gates[3], messages[3], proofs[3], funding, "The confirmed vault block changed")
    print("PASS: release refused after funding was disconnected and reconfirmed in another block")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bitcoind", type=Path, required=True)
    parser.add_argument("--datadir", type=Path, required=True)
    parser.add_argument("--vault-sats", type=int, default=VAULT_SATS)
    args = parser.parse_args()
    try:
        with start_regtest(args.bitcoind.resolve(), args.datadir.resolve()) as rpc:
            run_controls(rpc, args.vault_sats)
    except (RegtestError, KeyError, TypeError, OSError, ValueError) as exc:
        parser.exit(1, f"Taproot regtest failed: {exc if isinstance(exc, RegtestError) else type(exc).__name__}\n")


if __name__ == "__main__":
    main()
