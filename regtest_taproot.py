"""Exercise a fixed-recipient Taproot vault and its CSV refund on Bitcoin regtest."""

import argparse
from dataclasses import dataclass
from pathlib import Path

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


@dataclass(frozen=True)
class FundingBlock:
    height: int
    block_hash: str
    vault_script: str


def install_vault_descriptor(rpc):
    depositor, recipient, refund = (synthetic_wif() for _ in range(3))
    depositor_pub, recipient_pub, refund_pub = (public_key(rpc, key) for key in (depositor, recipient, refund))

    def descriptor(first, second, recovery):
        return f"tr(musig({first},{second}),and_v(v:pk({recovery}),older({REFUND_DELAY})))"

    address = vault_address(rpc, descriptor(depositor_pub, recipient_pub, refund_pub))
    for wallet, desc in (
        ("depositor", descriptor(depositor, recipient_pub, refund_pub)),
        ("recipient", descriptor(depositor_pub, recipient, refund_pub)),
        ("depositor-refund", descriptor(depositor_pub, recipient_pub, refund)),
    ):
        require(vault_address(rpc, desc) == address, "Signer descriptor changed the vault address")
        checksum = rpc.call("getdescriptorinfo", desc)["checksum"]
        result, = rpc.call("importdescriptors", [{"desc": f"{desc}#{checksum}", "timestamp": "now"}], wallet=wallet)
        require(result["success"], "Bitcoin Core refused a vault descriptor")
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
            require(not result["complete"], "A single signing wallet completed a MuSig2 round")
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


def sign_sponsor(rpc, parent_txid, sponsor, change, fee_sats, *, padding_bytes=0):
    anchor = {"txid": parent_txid, "vout": 1}
    inputs = [anchor, sponsor]
    outputs = [{change: bitcoin_amount(SPONSOR_SATS - fee_sats)}]
    if padding_bytes:
        outputs.append({"data": "00" * padding_bytes})
    raw = rpc.call("createrawtransaction", inputs, outputs, 0, True, 3)
    signed = rpc.call("signrawtransactionwithwallet", raw, [
        {**anchor, "scriptPubKey": P2A_SCRIPT, "amount": 0},
    ], "DEFAULT", wallet="relayer")
    require(signed["complete"], "The relayer could not sign the anchor package child")
    return signed["hex"]


def current_funding_tip(rpc, withdrawal, funding_block):
    require(rpc.call("getblockhash", 0) == REGTEST_GENESIS, "The vault requires Bitcoin regtest")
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


def open_before_refund(rpc, authorized, message, proof, funding_block):
    tip_height = current_funding_tip(rpc, authorized.registration.withdrawal, funding_block)
    require(tip_height + 1 < funding_block.height + REFUND_DELAY, "The release window has closed")
    return authorized.release_signed_transaction(message, proof, observed_bitcoin_genesis=REGTEST_GENESIS)


def run_controls(rpc, vault_sats):
    require(50_000 <= vault_sats <= COIN, "Vault amount must be between 50000 and 100000000 satoshis")
    for wallet in ("miner", "depositor", "recipient", "relayer"):
        rpc.call("createwallet", wallet)
    rpc.call("createwallet", "depositor-refund", False, True)
    miner = rpc.call("getnewaddress", "", "bech32", wallet="miner")
    depositor = rpc.call("getnewaddress", "", "bech32", wallet="depositor")
    recipient = rpc.call("getnewaddress", "", "bech32m", wallet="recipient")
    relayer = rpc.call("getnewaddress", "", "bech32m", wallet="relayer")
    recipient_script = rpc.call("validateaddress", recipient)["scriptPubKey"]
    anchor_address = rpc.call("decodescript", P2A_SCRIPT)["address"]
    vault = install_vault_descriptor(rpc)
    # Give each funding payment a confirmed input available without using change.
    rpc.call("generatetoaddress", 106, miner)
    require(len(rpc.call("listunspent", 1, wallet="miner")) >= 4, "Miner coinbase inputs are unavailable")
    for _ in range(2):
        deposit_coin = rpc.call("getnewaddress", "", "bech32", wallet="depositor")
        fund_vault(rpc, deposit_coin, amount_sats=vault_sats + 25_000, wallet="miner")
    sponsors = [fund_vault(rpc, relayer, amount_sats=SPONSOR_SATS, wallet="miner") for _ in range(2)]
    rpc.call("generatetoaddress", 1, miner)
    funded = rpc.call("listunspent", 1, wallet="depositor")
    require(len(funded) == 2 and all(item["amount"] * COIN == vault_sats + 25_000 for item in funded),
            "The depositor must have two independently confirmed funding coins")
    outpoints = [fund_depositor_vault(rpc, coin, vault, vault_sats) for coin in funded]
    funding_hash, = rpc.call("generatetoaddress", 1, miner)
    funding = FundingBlock(rpc.call("getblockcount"), funding_hash, rpc.call("validateaddress", vault)["scriptPubKey"])

    source = WithdrawalSource(0, 1, 0, "11" * 32)
    refunds = []
    releases = []
    parents = []
    children = []
    for index, (outpoint, sponsor, refund_fee, child_fee) in enumerate(
        zip(outpoints, sponsors, (20_000, 1_500), (2_000, 10_000)), start=1
    ):
        claim = Withdrawal("zenon:0", "1", f"{index:064x}", amount_sats=vault_sats,
                           recipient_script_pubkey=recipient_script, **outpoint)
        raw = sign_key_path(rpc, outpoint, [{recipient: bitcoin_amount(vault_sats)}, {anchor_address: 0}])
        parent = rpc.call("decoderawtransaction", raw)["txid"]
        child = sign_sponsor(rpc, parent, sponsor, relayer, child_fee)
        parents.append(parent)
        children.append(child)
        releases.append(register_taproot_release(rpc, claim, raw, funding, child))
        refunds.append(sign_refund(rpc, outpoint, depositor, vault_sats - refund_fee))
    require(not rpc.call("getrawmempool") and rpc.call("getbestblockhash") == funding_hash,
            "Vault registration changed the mempool or tip")
    print("PASS: two MuSig2 wallets registered exact zero-fee Taproot parents with P2A anchors", flush=True)

    messages = [encode_authorization(item.withdrawal, source, REGTEST_GENESIS) for item in releases]
    leaves = [outbox_root(message, bytes(4)) for message in messages]
    proofs = [bytes.fromhex("0000000101") + leaves[1], bytes.fromhex("0000000100") + leaves[0]]
    root = outbox_root(messages[0], proofs[0])
    gates = [AuthorizedRelease(item, source, REGTEST_GENESIS, root) for item in releases]
    rpc.call("generatetoaddress", REFUND_DELAY - 2, miner)
    early = mempool_result(rpc, refunds[0])
    require(not early["allowed"] and early.get("reject-reason") == "non-BIP68-final",
            "The CSV refund was not refused before maturity")
    try:
        open_before_refund(rpc, gates[0], messages[1], proofs[1], funding)
    except ReleaseRefused as exc:
        require("does not authorize" in str(exc), "The wrong-vault control failed for an unexpected reason")
    else:
        raise RegtestError("Another authenticated vault message opened the release")
    opened = [open_before_refund(rpc, gate, message, proof, funding)
              for gate, message, proof in zip(gates, messages, proofs)]
    require(not mempool_result(rpc, opened[0])["allowed"], "The zero-fee parent was admitted alone")
    print("PASS: Bitcoin advanced during the authorization wait and an unrelated claim was refused", flush=True)

    oversized = sign_sponsor(rpc, parents[0], sponsors[0], relayer, 2_000, padding_bytes=1_100)
    require(rpc.call("decoderawtransaction", oversized)["vsize"] > 1_000, "Expected an oversized TRUC child")
    result = rpc.call("submitpackage", [opened[0], oversized])
    errors = [result["package_msg"], *(tx.get("error", "") for tx in result.get("tx-results", {}).values())]
    require(any("TRUC-violation" in error for error in errors) and not rpc.call("getrawmempool"),
            "Bitcoin Core did not enforce the TRUC child size limit")
    first_package = submit_release_package(rpc, opened[0], children[0], 2_000)
    require(set(rpc.call("getrawmempool")) == first_package, "Expected the sponsored release package")
    print("PASS: the relayer pays the full fee and oversized TRUC children are refused", flush=True)

    # Carry the already submitted package over the cutoff without mining it.
    rpc.call("generateblock", miner, [])
    require(rpc.call("getblockcount") == funding.height + REFUND_DELAY - 1, "Unexpected CSV maturity height")
    try:
        open_before_refund(rpc, gates[1], messages[1], proofs[1], funding)
    except RegtestError as exc:
        require(str(exc) == "The release window has closed", "The cutoff check failed for an unexpected reason")
    else:
        raise RegtestError("The release opened when the refund was mature")
    first_refund = rpc.call("sendrawtransaction", refunds[0])
    require(set(rpc.call("getrawmempool")) == {first_refund}, "The mature refund did not replace the first package")
    require_mined(rpc, miner, {first_refund}, first_package)

    # A release opened before the cutoff can still arrive after a refund.
    second_refund = rpc.call("sendrawtransaction", refunds[1])
    second_package = submit_release_package(rpc, opened[1], children[1], 10_000)
    require(set(rpc.call("getrawmempool")) == second_package, "The second package did not replace the refund")
    require_mined(rpc, miner, second_package, {second_refund})
    payout = rpc.call("gettxout", parents[1], 0, False)
    require(payout is not None and payout["scriptPubKey"]["hex"] == recipient_script and
            payout["value"] * COIN == vault_sats, "The exact fixed recipient payout was not confirmed")
    require(rpc.call("gettxout", parents[1], 1, False) is None, "The mined package left its anchor unspent")
    parent_vsize = rpc.call("decoderawtransaction", opened[1])["vsize"]
    child_vsize = rpc.call("decoderawtransaction", children[1])["vsize"]
    print("PASS: the cutoff blocks new releases and both mature refund competition orders are exercised")
    print(f"PASS: fixed payout {vault_sats} sats, parent {parent_vsize} vB, child {child_vsize} vB, relayer fee 10000 sats")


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
