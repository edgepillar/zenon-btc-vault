"""Check Lane A timing and payout reconciliation on private Bitcoin chains."""

import argparse
from pathlib import Path

from lane_a.swap import FEE_CHILD_VSIZE, PAYOUT_VSIZE, REFUND_VSIZE
from lane_a.timing import (
    TAPROOT_DUST_SATS, DisclosureBudget, ZenonLockObservation, require_disclosure_window,
)
from mock_release import Withdrawal
from regtest import (
    COIN, VAULT_SATS, RegtestError, bitcoin_amount, fund_vault, mempool_result, require, start_regtest,
)
from regtest_fee_paths import sign_fee_child, submit_release_package
from regtest_taproot import (
    REFUND_DELAY,
    SPONSOR_SATS,
    FundingBlock,
    create_vault_wallets,
    fund_depositor_vault,
    install_vault_descriptor,
    require_confirmed_payout,
    require_open_window,
    sign_key_path,
    sign_refund,
    sign_sponsor,
)
from vault_evidence.proofs import read_json
from vault_evidence.regtest_release import prepare_taproot_registration

# Bitcoin Core's limit on the size of a TRUC child, in vB, and its least step in feerate for a replacement, in sats
# per vB. Older nodes ask for 1.
TRUC_CHILD_VSIZE, INCREMENT = 1_000, 1


def require_refusal(action, reason):
    try:
        action()
    except RegtestError as exc:
        require(str(exc) == reason, f"Expected timing refusal: {reason}")
    else:
        raise RegtestError(f"Expected timing refusal: {reason}")


def run_freshness_controls(rpc, withdrawal, funding, observations):
    original, replacement, reclaimed = observations
    require(original.chain_id == replacement.chain_id == reclaimed.chain_id == 1777 and
            original.ptlc_id == replacement.ptlc_id == reclaimed.ptlc_id == withdrawal.outbox_id and
            original.height == replacement.height < reclaimed.height and
            original.momentum_hash != replacement.momentum_hash and original.timestamp < replacement.timestamp and
            original.expiry is not None and original.expiry == replacement.expiry and
            original.lock_sha256 == replacement.lock_sha256 and reclaimed.expiry is None,
            "Expected the same lock on competing frontiers followed by its confirmed refund")
    budget = DisclosureBudget(funding_confirmations=3, bitcoin_inclusion_blocks=2, payout_confirmations=2,
                              bitcoin_wait_seconds=20, zenon_claim_seconds=10, bitcoin_block_seconds=5)

    def check(approved, observe):
        return require_disclosure_window(rpc, withdrawal, funding, approved_lock=approved,
                                         observe_lock=observe, budget=budget)

    require(check(original, lambda _: original) == funding.height + 2 and
            check(replacement, lambda _: replacement) == funding.height + 2,
            "Both frontiers should have usable timing margins when freshly selected")
    require_refusal(lambda: check(original, lambda _: replacement), "The approved Zenon PTLC observation changed")
    changing = iter((original, replacement))
    require_refusal(lambda: check(original, lambda _: next(changing)), "The approved Zenon PTLC observation changed")
    require_refusal(lambda: check(replacement, lambda _: reclaimed), "The Zenon PTLC is absent from the current frontier")
    print("PASS: same-height Zenon branch replacement and a reclaimed PTLC invalidated the approved observation", flush=True)


def run_controls(rpc, zenon_observations, reorg_observations):
    early, cutoff = zenon_observations
    require(early.chain_id == cutoff.chain_id == 1777 and early.ptlc_id == cutoff.ptlc_id and
            early.lock_sha256 == cutoff.lock_sha256 and early.expiry == cutoff.expiry and cutoff.expiry is not None and
            early.height < cutoff.height and early.momentum_hash != cutoff.momentum_hash and
            early.timestamp < cutoff.timestamp < cutoff.expiry,
            "Expected two confirmed observations of the same open PTLC")
    budget = DisclosureBudget(funding_confirmations=3, bitcoin_inclusion_blocks=2, payout_confirmations=2,
                              bitcoin_wait_seconds=40, zenon_claim_seconds=20, bitcoin_block_seconds=5)
    require(cutoff.expiry - cutoff.timestamp == budget.bitcoin_wait_seconds + budget.zenon_claim_seconds,
            "The Zenon cutoff fixture must land on the exact budget boundary")

    create_vault_wallets(rpc)
    miner = rpc.call("getnewaddress", "", "bech32", wallet="miner")
    depositor = rpc.call("getnewaddress", "", "bech32", wallet="depositor")
    recipient = rpc.call("getnewaddress", "", "bech32m", wallet="recipient")
    vault = install_vault_descriptor(rpc)
    rpc.call("generatetoaddress", 103, miner)
    coin = fund_vault(rpc, depositor, amount_sats=VAULT_SATS + 25_000, wallet="miner")
    rpc.call("generatetoaddress", 1, miner)
    outpoint = fund_depositor_vault(rpc, coin, vault, VAULT_SATS)
    funding_hash, = rpc.call("generatetoaddress", 1, miner)
    funding = FundingBlock(rpc.call("getblockcount"), funding_hash, rpc.call("validateaddress", vault)["scriptPubKey"])
    withdrawal = Withdrawal("zenon:1777", "lane-a", early.ptlc_id, **outpoint, amount_sats=VAULT_SATS,
                            recipient_script_pubkey=rpc.call("validateaddress", recipient)["scriptPubKey"])
    refund = sign_refund(rpc, outpoint, depositor, VAULT_SATS - 1_500)

    def check_window(observation):
        return require_disclosure_window(rpc, withdrawal, funding, approved_lock=observation,
                                         observe_lock=lambda _: observation, budget=budget)

    # The funding needs three confirmations before the secret may become public.
    for _ in range(2):
        require_refusal(lambda: check_window(early),
                        "The vault's funding is not buried deeply enough to reveal the secret")
        rpc.call("generatetoaddress", 1, miner)
    require(check_window(early) == funding.height + 2, "Expected an open window on both chains")
    require_refusal(lambda: check_window(cutoff), "Zenon claim budget reaches PTLC expiration")
    print(f"PASS: Zenon refused at {cutoff.expiry - cutoff.timestamp} seconds remaining", flush=True)
    run_freshness_controls(rpc, withdrawal, funding, reorg_observations)

    rpc.call("generatetoaddress", 1, miner)
    require_refusal(lambda: check_window(early), "Bitcoin payout confirmation budget reaches CSV maturity")
    early_refund = mempool_result(rpc, refund)
    require(not early_refund["allowed"] and early_refund.get("reject-reason") == "non-BIP68-final",
            "Bitcoin Core must still refuse the refund when the pilot window closes")
    refund_height = funding.height + REFUND_DELAY
    rpc.call("generatetoaddress", refund_height - rpc.call("getblockcount") - 1, miner)
    require(mempool_result(rpc, refund)["allowed"], "Bitcoin Core must admit the refund at CSV maturity")
    require(rpc.call("gettxout", withdrawal.txid, withdrawal.vout, True) is not None and not rpc.call("getrawmempool"),
            "Timing controls must leave the funding output unspent")
    print(f"PASS: Bitcoin window closed at tip {funding.height + 3}, before first refund block {refund_height}", flush=True)

    funding_raw = rpc.call("getrawtransaction", withdrawal.txid, False, funding_hash)
    rpc.call("invalidateblock", funding_hash)
    require_refusal(lambda: check_window(early), "Expected an unspent confirmed vault")
    replacement = rpc.call("generateblock", miner, [funding_raw])["hash"]
    require(replacement != funding_hash and rpc.call("getblockcount") == funding.height,
            "Expected the same output confirmed in a different block at the original height")
    require_refusal(lambda: check_window(early), "The confirmed vault block changed")
    print("PASS: Bitcoin refused the old funding reference after same-height reconfirmation", flush=True)


def run_payout_reorganization(rpc):
    registered, bitcoin = prepare_taproot_registration(rpc)
    withdrawal = registered.withdrawal
    funding = FundingBlock(bitcoin["height"], bitcoin["tip"], bitcoin["vaultScript"])
    miner, relayer = bitcoin["miner"], bitcoin["relayer"]
    depositor = rpc.call("getnewaddress", "", "bech32", wallet="depositor")
    refund_script = rpc.call("validateaddress", depositor)["scriptPubKey"]
    refund_sats = withdrawal.amount_sats - 30_000
    outpoint = {"txid": withdrawal.txid, "vout": withdrawal.vout}
    refund = sign_refund(rpc, outpoint, depositor, refund_sats)
    replacement_coin = fund_vault(rpc, relayer, amount_sats=SPONSOR_SATS, wallet="miner")
    rpc.call("generatetoaddress", 1, miner)

    require_open_window(rpc, withdrawal, funding)
    raw = registered.release_signed_transaction(withdrawal)
    parent = rpc.call("decoderawtransaction", raw)["txid"]
    original_child = sign_sponsor(rpc, parent, bitcoin["sponsor"], relayer, 2_000)
    original_package = submit_release_package(rpc, raw, original_child, 2_000)
    require(parent in original_package and rpc.call("getrawtransaction", parent) == raw,
            "The exact registered signature must be observable before mining")

    def confirm_payout(expected_package):
        block, = rpc.call("generatetoaddress", 1, miner)
        require(set(rpc.call("getblock", block)["tx"][1:]) == expected_package,
                "The selected sponsor and registered payout must confirm together")
        require(rpc.call("getrawtransaction", parent, False, block) == raw,
                "Bitcoin confirmed different signed payout bytes")
        require_confirmed_payout(rpc, parent, withdrawal.recipient_script_pubkey, withdrawal.amount_sats)
        rpc.call("generatetoaddress", 1, miner)
        require(rpc.call("gettxout", parent, 0, False)["confirmations"] == 2,
                "The payout must reach two confirmations")
        return block

    def lose_confirmation(block):
        rpc.call("invalidateblock", block)
        require(rpc.call("getblockheader", block)["confirmations"] == -1 and
                rpc.call("gettxout", parent, 0, False) is None,
                "A disconnected payout must lose its active-chain confirmation")
        require(rpc.call("getrawtransaction", parent, False, block) == raw,
                "The original signed payout must remain observable in the disconnected block")

    original_block = confirm_payout(original_package)
    lose_confirmation(original_block)
    replacement_child = sign_sponsor(rpc, parent, replacement_coin, relayer, 8_000)
    replacement_txid = rpc.call("decoderawtransaction", replacement_child)["txid"]
    replacement_package = {parent, replacement_txid}
    if parent in rpc.call("getrawmempool"):
        rpc.call("sendrawtransaction", replacement_child)
    else:
        require(submit_release_package(rpc, raw, replacement_child, 8_000) == replacement_package,
                "Expected the original payout and the fresh sponsor")
    require(replacement_txid not in original_package and set(rpc.call("getrawmempool")) == replacement_package,
            "The fresh sponsor must accompany the original payout after reorganization")
    require(rpc.call("getmempoolentry", replacement_txid)["fees"]["base"] * COIN == 8_000,
            "The replacement sponsor must pay the expected package fee")
    replacement_block = confirm_payout(replacement_package)
    require(replacement_block != original_block and rpc.call("getblockcount") < bitcoin["refundHeight"],
            "The identical payout must regain two confirmations before the first refund block")
    print("PASS: the exact disclosed payout regained two confirmations with a fresh sponsor", flush=True)

    lose_confirmation(replacement_block)
    if parent not in rpc.call("getrawmempool"):
        submit_release_package(rpc, raw, replacement_child, 8_000)
    require(set(rpc.call("getrawmempool")) == replacement_package,
            "Expected the disclosed payout package to be pending before the refund")
    blocks = bitcoin["refundHeight"] - rpc.call("getblockcount") - 1
    require(0 < blocks < REFUND_DELAY, "Unexpected pre-refund interval after the reorganization")
    for _ in range(blocks):
        rpc.call("generateblock", miner, [])
    refund_txid = rpc.call("sendrawtransaction", refund)
    require(set(rpc.call("getrawmempool")) == {refund_txid},
            "The mature refund must replace the pending payout package")
    refund_block, = rpc.call("generatetoaddress", 1, miner)
    refund_output = rpc.call("gettxout", refund_txid, 0, False)
    require(rpc.call("getblockcount") == bitcoin["refundHeight"] and
            rpc.call("getrawtransaction", refund_txid, False, refund_block) == refund and
            refund_output is not None and refund_output["confirmations"] == 1 and
            refund_output["value"] * COIN == refund_sats and refund_output["scriptPubKey"]["hex"] == refund_script,
            "The exact depositor refund must confirm at the first valid CSV height")
    require(rpc.call("gettxout", parent, 0, False) is None and
            rpc.call("getrawtransaction", parent, False, original_block) == raw,
            "The previously disclosed payout must remain historical after the refund wins")
    require_refusal(lambda: require_open_window(rpc, withdrawal, funding), "Expected an unspent confirmed vault")
    print(f"PASS: the depositor refund won at block {bitcoin['refundHeight']} after payout reorganization", flush=True)


def run_hostile_anchor(rpc):
    """What a stranger can do to a payout whose anchor anyone may spend. Its child raises the fee that a relayer needs,
    up to a known limit, and it can take the place of the relayer's child and then leave as well."""
    registered, bitcoin = prepare_taproot_registration(rpc)
    withdrawal, miner = registered.withdrawal, bitcoin["miner"]
    rpc.call("createwallet", "stranger")
    change = rpc.call("getnewaddress", "", "bech32m", wallet="stranger")
    coin = fund_vault(rpc, change, amount_sats=SPONSOR_SATS, wallet="miner")
    rpc.call("generatetoaddress", 1, miner)
    raw = registered.release_signed_transaction(withdrawal)
    decoded = rpc.call("decoderawtransaction", raw)
    parent, parent_vsize = decoded["txid"], decoded["vsize"]

    def vsize(child):
        return rpc.call("decoderawtransaction", child)["vsize"]

    def own(fee):
        return sign_sponsor(rpc, parent, bitcoin["sponsor"], bitcoin["relayer"], fee)

    def hostile(fee, padding):
        return sign_sponsor(rpc, parent, coin, change, fee, wallet="stranger", padding_bytes=padding)

    padding = 700
    padding += TRUC_CHILD_VSIZE - vsize(hostile(2_000, padding))
    require(vsize(hostile(2_000, padding)) == TRUC_CHILD_VSIZE, "Expected the largest TRUC child")
    own_vsize = vsize(own(2_000))
    # Suppose ten sats per vB confirm in time. The stranger's package reaches the node first and pays just less.
    feerate = 10
    most = (parent_vsize + TRUC_CHILD_VSIZE) * feerate
    submit_release_package(rpc, raw, hostile(most - 1, padding), most - 1)
    ordinary = 3 * feerate * (parent_vsize + own_vsize)
    refused = mempool_result(rpc, own(ordinary))
    require(not refused["allowed"] and refused["reject-reason"].startswith("insufficient fee"),
            "The node replaced a hostile child for a fee below its own")
    fee = most + INCREMENT * own_vsize
    ours = rpc.call("sendrawtransaction", own(fee))
    require(set(rpc.call("getrawmempool")) == {parent, ours}, "Expected our child in the hostile child's place")
    # Now ours came first. Another child can replace it only by paying the payout's package a better rate.
    slower = mempool_result(rpc, hostile(2 * fee, padding))
    require(not slower["allowed"] and slower["reject-reason"].startswith("replacement-failed"),
            "A child that slows the payout replaced ours")
    print(f"PASS: a hostile {TRUC_CHILD_VSIZE} vB child refused an ordinary fee of {ordinary} sats, and "
          f"{fee} sats outbid it", flush=True)

    # A small child does pay a better rate, and then its coin goes elsewhere. The payout stays behind without a fee.
    theirs = rpc.call("sendrawtransaction", hostile(2 * fee, 0))
    require(set(rpc.call("getrawmempool")) == {parent, theirs}, "Expected the hostile child in our child's place")
    spend = rpc.call("createrawtransaction", [coin], [{change: bitcoin_amount(SPONSOR_SATS - 3 * fee)}])
    spend = rpc.call("signrawtransactionwithwallet", spend, [], "DEFAULT", wallet="stranger")["hex"]
    elsewhere = rpc.call("sendrawtransaction", spend)
    require(set(rpc.call("getrawmempool")) == {parent, elsewhere} and
            rpc.call("getmempoolentry", parent)["fees"]["descendant"] == 0,
            "Expected the payout to be left without a fee")
    for _ in range(2):
        block, = rpc.call("generatetoaddress", 1, miner)
        require(parent not in rpc.call("getblock", block)["tx"], "A block took the payout without a fee")
    require(rpc.call("getrawmempool") == [parent], "Expected the payout still to be pending")
    # Nothing but the same child again helps, so a relayer cannot send it once and wait.
    require(rpc.call("sendrawtransaction", own(fee)) == ours, "Expected our first child again")
    block, = rpc.call("generatetoaddress", 1, miner)
    require(set(rpc.call("getblock", block)["tx"][1:]) == {parent, ours}, "Expected the payout with our child")
    require_confirmed_payout(rpc, parent, withdrawal.recipient_script_pubkey, withdrawal.amount_sats)
    print("PASS: a stranger replaced our child and withdrew its own, and two blocks passed without the payout until "
          "ours was sent again", flush=True)


def run_competing_refund(rpc):
    """Lane A's payout, whose fee child spends its only output, against the depositor's mature refund."""
    create_vault_wallets(rpc)
    miner = rpc.call("getnewaddress", "", "bech32", wallet="miner")
    depositor = rpc.call("getnewaddress", "", "bech32m", wallet="depositor")
    recipient = rpc.call("getnewaddress", "", "bech32m", wallet="recipient")
    vault = install_vault_descriptor(rpc)
    rpc.call("generatetoaddress", 103, miner)
    # In a vault of this size the parties can offer more than a node takes by default.
    vault_sats, first_fee = 5_000_000, 2_220
    coin = fund_vault(rpc, depositor, amount_sats=vault_sats + 25_000, wallet="miner")
    rpc.call("generatetoaddress", 1, miner)
    outpoint = fund_depositor_vault(rpc, coin, vault, vault_sats)
    rpc.call("generatetoaddress", 1, miner)
    payout = sign_key_path(rpc, outpoint, [{recipient: bitcoin_amount(vault_sats)}])

    def child(fee):
        return sign_fee_child(rpc, payout, recipient, fee, wallet="recipient", version=3)

    def offer(fee):
        package = submit_release_package(rpc, payout, child(fee), fee)
        require(set(rpc.call("getrawmempool")) == package, "Expected the payout and its fee child alone")
        return package

    def refund(fee):
        return sign_refund(rpc, outpoint, depositor, vault_sats - fee)

    def refusal(transaction):
        result, = rpc.call("testmempoolaccept", [transaction], 0)
        require(not result["allowed"], "Expected the node to refuse the refund")
        return result["reject-reason"]

    require([rpc.call("decoderawtransaction", raw)["vsize"] for raw in (payout, child(first_fee), refund(first_fee))] ==
            [PAYOUT_VSIZE, FEE_CHILD_VSIZE, REFUND_VSIZE], "The transactions have other sizes than the programs assume")
    offer(first_fee)
    require(refusal(refund(10 * first_fee)) == "non-BIP68-final", "The refund competed before its time")
    for _ in range(REFUND_DELAY - 1):
        rpc.call("generateblock", miner, [])
    # A few more sats are enough for the refund. The payout needs its rate for the size of both transactions.
    fee = first_fee + REFUND_VSIZE
    rival = rpc.call("sendrawtransaction", refund(fee), 0)
    require(rpc.call("getrawmempool") == [rival], "Expected the mature refund in the payout's place")
    needed = fee * (PAYOUT_VSIZE + FEE_CHILD_VSIZE) / REFUND_VSIZE
    for offered, accepted in ((int(needed), False), (2 * fee, True)):
        try:
            offer(offered)
        except RegtestError as error:
            require(not accepted and str(error) == "Bitcoin Core rejected the release package",
                    "The payout could not outbid the refund")
        else:
            require(accepted, "The payout outbid the refund for a lower rate")
    most = vault_sats - TAPROOT_DUST_SATS
    require(rpc.call("submitpackage", [payout, child(most)])["package_msg"] != "success",
            "Expected the node's default limit to be lower")
    package = offer(most)
    require(refusal(refund(most)).startswith("insufficient fee") and refusal(refund(most + 1)) == "dust",
            "A refund outbid all but the least output")
    block, = rpc.call("generatetoaddress", 1, miner)
    require(set(rpc.call("getblock", block)["tx"][1:]) == package, "Expected the payout and its fee child in the block")
    print(f"PASS: a mature refund took the vault for {fee} sats, the payout needed more than {needed:.0f} to take it "
          "back, and no refund alone could outbid all but the least output", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bitcoind", type=Path)
    parser.add_argument("datadir", type=Path)
    parser.add_argument("zenon_observations", type=Path)
    parser.add_argument("zenon_reorg_observations", type=Path)
    args = parser.parse_args()
    require(args.datadir.is_dir() and not any(args.datadir.iterdir()), "Use an existing empty data directory")
    timing = args.datadir / "timing"
    reconciliation = args.datadir / "reconciliation"
    anchor = args.datadir / "anchor"
    competition = args.datadir / "competition"
    for directory in (timing, reconciliation, anchor, competition):
        directory.mkdir(mode=0o700)
    observations = [ZenonLockObservation(**value) for value in read_json(args.zenon_observations, 4_096)]
    reorg_observations = [ZenonLockObservation(**value) for value in read_json(args.zenon_reorg_observations, 4_096)]
    with start_regtest(args.bitcoind, timing) as rpc:
        run_controls(rpc, observations, reorg_observations)
    with start_regtest(args.bitcoind, reconciliation) as rpc:
        run_payout_reorganization(rpc)
    with start_regtest(args.bitcoind, anchor) as rpc:
        run_hostile_anchor(rpc)
    with start_regtest(args.bitcoind, competition) as rpc:
        run_competing_refund(rpc)


if __name__ == "__main__":
    main()
