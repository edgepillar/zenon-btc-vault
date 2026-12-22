"""Drive the Bitcoin leg of the Lane A pilot on the public Signet.

The Go pilot test runs the isolated Zenon node and starts this module, which
talks to it over line-delimited JSON on stdin and stdout and logs to stderr.

One funding transaction from the pilot's Signet coin pays two vaults and the
relayer's sponsor coin. Once it confirms, the module sends both adaptor
points with the funding; the Zenon side locks ZNN to each point and returns
its observations of the confirmed locks.

The first vault pays out. The parties presign, the counterparty completes
the signature, and a relayer submits the zero-fee TRUC parent with a cheap
P2A fee child to the node, which relays them to its Signet peers. A minute
later the relayer replaces the child with one that pays more, while the
signed parent stays as it is. Once a Signet block holds the parent and either
child, the recipient's observer extracts the scalar from the confirmed
witness and sends it for the Zenon unlock. The recipient's payout
and the relayer's change then go back to the pilot's coin.

In the second vault the counterparty presigns but withholds its completion.
Once the CSV refund matures the release window is closed, the counterparty
aborts and the depositor's refund, which pays the pilot's coin, confirms; the
module sends that for the Zenon reclaim.

With `--rehearsal` the same flow runs on a private regtest node, which mines
the pilot's coin and then one block whenever the flow waits for one, so that
CI can check the pilot without Signet coins.
"""

import argparse
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import sys
import time

from mock_release import Withdrawal
from regtest import (
    COIN, RegtestError, bitcoin_amount, mempool_result, public_key, require, start_regtest, synthetic_wif,
    vault_address,
)
from regtest_fee_paths import submit_release_package
from regtest_taproot import (
    REFUND_DELAY, FundingBlock, import_vault_descriptor, require_confirmed_payout,
    require_open_window, sign_refund, sign_sponsor, vault_descriptor,
)
from signet_node import SIGNET_GENESIS, start_signet, wait_synced
from tests.lane_a_counterparty import counterparty_party
from tests.regtest_lane_a_adaptor import (
    DEPOSITOR_ADDRESS, ZNN, adaptor_cli, allow_depositor_payout, check_lock_before_signing, close_round,
    kept_presignature, open_round, unsigned_spend,
)
from tests.regtest_lane_a_timing import require_refusal
from vault_evidence.lane_a_timing import (
    ZENON_REORG_MOMENTUMS, AgreedLock, DisclosureBudget, RefundBudget, ZenonLockObservation,
    require_disclosure_window, require_fee_reserve,
)
from withdrawal_authorization import REGTEST_GENESIS


# The isolated Zenon node's chain ID, as for the regtest qualification.
ZENON_CHAIN_ID = 1777
# The ZNN, in its smallest unit, that the locker owes for each vault.
AGREED_AMOUNTS = {"payout": "12345", "refund": "23456"}
# A Signet faucet hands out about 10,000 sats, and Signet's fees stay near
# 1 sat/vB, so the pilot pays 2 sat/vB or a little more and keeps every
# output above the 330-sat dust limit of a Taproot output, also once its
# return has paid its own fee. One run funds two vaults and the sponsor coin,
# about 5,000 sats with the fee. All but the fees, which come to about 2,800
# sats, returns to the pilot's address.
VAULT_SATS = 1_200
SPONSOR_SATS = 1_900
FUNDING_FEE_RATE = 2
# The first child pays little more than the 1 sat/vB that older nodes ask for.
# Its replacement pays the least fee that no other child on the payout's
# anchor can outlast at Signet's 1 sat/vB, about four times as much.
PARENT_VSIZE, CHILD_VSIZE = 124, 153
CHILD_FEE_SATS = 300
PAYOUT_FEE_RATE = 1
BUMPED_FEE_SATS = require_fee_reserve(SPONSOR_SATS, PARENT_VSIZE, CHILD_VSIZE, PAYOUT_FEE_RATE)
# The first package's time to reach the network before the fee bump.
RELAY_SECONDS = 60
# The CSV refund's script-path spend is about 130 vB.
REFUND_FEE_SATS = 300
FEE_MARGIN_SATS = 900
NEEDED_SATS = 2 * VAULT_SATS + SPONSOR_SATS + FEE_MARGIN_SATS
# What the third pilot left at its address, and one faucet's coin.
REHEARSAL_COINS = (476, 900, 976, 10_000)
# What the counterparty plans for before it reveals the secret: the funding has
# two confirmations, and the package then confirms within three Signet blocks.
# The wait counts from the lock, at the funding's first confirmation, so it
# covers four blocks at twice the ten-minute target. The recipient then has a
# quarter of an hour for the Zenon unlock.
BUDGET = DisclosureBudget(funding_confirmations=2, bitcoin_inclusion_blocks=3, payout_confirmations=1,
                          bitcoin_wait_seconds=4_800, zenon_claim_seconds=900, bitcoin_block_seconds=1_200)
# What the depositor plans for before it signs. The lock is buried, about five
# minutes after its creation. The refund confirms in one of its first three
# valid blocks, blocks come every twenty minutes on average, and in one case of
# a million they take still longer. That comes to about ten hours, and the
# Zenon side locks for twelve.
REFUND_BUDGET = RefundBudget(lock_confirmations=ZENON_REORG_MOMENTUMS + 1, refund_inclusion_blocks=3,
                             refund_confirmations=1, zenon_claim_seconds=900, bitcoin_block_seconds=1_200,
                             tolerance=1e-6)
FUNDING_TIMEOUT_SECONDS = 2 * 60 * 60
REFUND_TIMEOUT_SECONDS = 3 * 60 * 60
POLL_SECONDS = 15
SYNC_SECONDS = 30 * 60


def log(event, **fields):
    print(f"SIGNET_PILOT_{event}", json.dumps(fields, sort_keys=True), file=sys.stderr, flush=True)


def send(message):
    print(json.dumps(message, separators=(",", ":")), flush=True)


def receive():
    line = sys.stdin.readline(16_385)
    require(0 < len(line) <= 16_384 and line.endswith("\n"), "Missing a message from the Zenon side")
    return json.loads(line)


class Blocks:
    """Follows the node's tip and logs each block it sees. A rehearsal's
    `advance` mines a block each time the flow waits."""

    def __init__(self, rpc, advance=None):
        self.rpc = rpc
        self.advance = advance
        self.height = rpc.call("getblockcount")

    def poll(self):
        tip = self.rpc.call("getblockcount")
        for height in range(self.height + 1, tip + 1):
            block = self.rpc.call("getblockheader", self.rpc.call("getblockhash", height))
            log("BLOCK", height=height, hash=block["hash"], time=block["time"], seen=int(time.time()))
        self.height = max(self.height, tip)
        return tip

    def wait(self, ready, timeout, label):
        deadline = time.monotonic() + timeout
        while True:
            tip = self.poll()
            result = ready(tip)
            if result:
                return result
            require(time.monotonic() < deadline, f"Timed out waiting for {label}")
            if self.advance:
                self.advance()
            else:
                time.sleep(POLL_SECONDS)


def import_funding(rpc, descriptor):
    """The depositor's wallet holds the pilot's coin, whose key the workflow
    passes in from a repository secret, and returns its address. Bitcoin
    Core's errors leave the descriptor out."""
    info = rpc.call("getdescriptorinfo", descriptor)
    require(info["hasprivatekeys"] and info["descriptor"].startswith("tr("), "Expected a Taproot key")
    address, = rpc.call("deriveaddresses", info["descriptor"])
    rpc.call("createwallet", "depositor", False, True)
    result, = rpc.call("importdescriptors", [{"desc": f"{descriptor}#{info['checksum']}", "timestamp": "now"}],
                       wallet="depositor")
    require(result["success"], "Bitcoin Core refused the funding key")
    return address


def pilot_coins(rpc, address, needed):
    scan = rpc.call("scantxoutset", "start", [f"addr({address})"], timeout=1_800)
    require(scan["success"], "Bitcoin Core could not scan the UTXO set")
    coins = [{"txid": coin["txid"], "vout": coin["vout"]} for coin in scan["unspents"]]
    total = sum(round(coin["amount"] * COIN) for coin in scan["unspents"])
    log("COINS", address=address, coins=len(coins), sats=total, height=scan["height"])
    require(coins and total >= needed, f"The pilot's address holds {total} sats; it needs at least {needed}")
    return coins


def fund(rpc, coins, outputs, change):
    """Pays each (address, sats) output from the pilot's coins, with the
    change back to the pilot's address."""
    funded = rpc.call("walletcreatefundedpsbt", coins,
                      [{address: bitcoin_amount(sats)} for address, sats in outputs], 0,
                      {"add_inputs": False, "changeAddress": change, "fee_rate": FUNDING_FEE_RATE}, True,
                      wallet="depositor")
    # The wallet knows only coins from the two hours before its key was imported.
    # The node adds the others' amounts and scripts from its UTXO set.
    psbt = rpc.call("utxoupdatepsbt", funded["psbt"])
    signed = rpc.call("walletprocesspsbt", psbt, True, "DEFAULT", True, True, wallet="depositor")
    require(signed["complete"], "The depositor could not sign the funding transaction")
    decoded = rpc.call("decoderawtransaction", signed["hex"])
    require(sorted((vin["txid"], vin["vout"]) for vin in decoded["vin"]) ==
            sorted((coin["txid"], coin["vout"]) for coin in coins), "The funding spends other coins")
    paid = {}
    for output in decoded["vout"]:
        address = output["scriptPubKey"].get("address")
        require(address not in paid, "The funding pays one address twice")
        paid[address] = (output["n"], round(output["value"] * COIN))
    for address, sats in outputs:
        require(paid.get(address, (None, None))[1] == sats, "The funding changed an amount")
    require(set(paid) <= {address for address, _ in outputs} | {change}, "The funding pays an unexpected address")
    txid = rpc.call("sendrawtransaction", signed["hex"])
    log("FUNDING_SENT", txid=txid, vsize=decoded["vsize"], fee_rate=FUNDING_FEE_RATE,
        outputs={address: vout for address, (vout, _) in paid.items()})
    return txid, {address: vout for address, (vout, _) in paid.items()}


def confirmed_output(rpc, txid, vout):
    output = rpc.call("gettxout", txid, vout, False)
    if output is None or output["confirmations"] < 1:
        return None
    height = rpc.call("getblockheader", output["bestblock"])["height"] - output["confirmations"] + 1
    return FundingBlock(height, rpc.call("getblockhash", height), output["scriptPubKey"]["hex"])


def presign(depositor, counterparty, depositor_request, counterparty_request):
    """One signing round: both parties derive the same adaptor signature, and
    only the counterparty can complete it. Returns both nonces and the round."""
    local, peer, partial = open_round(depositor, counterparty, depositor_request, counterparty_request)
    return local, peer, close_round(depositor, counterparty, local, peer, partial)


def in_block(rpc, height, *txids):
    block = rpc.call("getblockhash", height)
    return block if set(txids) <= set(rpc.call("getblock", block, 1)["tx"]) else None


def confirmed(rpc, txid):
    return rpc.call("gettxout", txid, 0, False) is not None


def in_mempool(rpc, txid):
    try:
        rpc.call("getmempoolentry", txid)
    except RegtestError as error:
        require(str(error).endswith("RPC error -5"), str(error))
        return False
    return True


def bump_fee(rpc, blocks, parent, child, replacement):
    """Replaces the package's fee child in the mempool while its parent stays.

    Returns the replacement's txid, or None if a block took the first package
    before the bump."""
    if not blocks.advance:
        time.sleep(RELAY_SECONDS)
    try:
        txid = rpc.call("sendrawtransaction", replacement)
    except RegtestError:
        if confirmed(rpc, parent):
            return None
        raise
    # A block may take the new package before these reads.
    require(not in_mempool(rpc, child), "The node kept the replaced fee child")
    require((in_mempool(rpc, parent) and in_mempool(rpc, txid)) or confirmed(rpc, parent),
            "The fee bump dropped the payout package")
    return txid


def wait_included(rpc, blocks, txids, start, last, label):
    """The block from `start` to `last` that holds every txid. It fails once
    the tip reaches `last` without them."""
    checked = start - 1

    def ready(tip):
        nonlocal checked
        for height in range(checked + 1, min(tip, last) + 1):
            block = in_block(rpc, height, *txids)
            if block:
                return block, height
            checked = height
        require(tip < last, f"{label} did not confirm by height {last}")
        return None
    return blocks.wait(ready, REFUND_TIMEOUT_SECONDS, label)


class Vault:
    """One vault's two parties, its keys and its funding."""

    def __init__(self, stack, name, cli, root):
        self.name = name
        self.depositor_state = root / f"{name}-depositor"
        self.depositor_state.mkdir(mode=0o700)
        self.cli = cli
        self.counterparty = stack.enter_context(counterparty_party(cli, self.depositor_state))
        self.point = self.counterparty("new_secret")["point"]
        with adaptor_cli(cli, "depositor", self.depositor_state) as initializer:
            self.depositor_key = initializer("public_key")["pubkey"]
        self.counterparty_key = self.counterparty("public_key")["pubkey"]

    def install(self, rpc):
        refund_key = synthetic_wif()
        refund_pubkey = public_key(rpc, refund_key)
        self.refund_key = refund_pubkey[2:]
        self.address = vault_address(rpc, vault_descriptor(self.depositor_key, self.counterparty_key, refund_pubkey))
        import_vault_descriptor(rpc, "depositor-refund",
                                vault_descriptor(self.depositor_key, self.counterparty_key, refund_key), self.address)

    def terms(self, rpc, recipient, lock):
        script = rpc.call("validateaddress", recipient)["scriptPubKey"]
        allow_depositor_payout(self.depositor_state, self.outpoint, VAULT_SATS, script)
        self.counterparty.allow_payout(self.outpoint, VAULT_SATS, script)
        self.withdrawal = Withdrawal(f"zenon:{lock.chain_id}", "lane-a", lock.ptlc_id, **self.outpoint,
                                     amount_sats=VAULT_SATS, recipient_script_pubkey=script)
        self.spend = unsigned_spend(rpc, self.outpoint, recipient, self.funding, sats=VAULT_SATS)
        terms = {"refund_key": self.refund_key, "point": self.point, "spend": self.spend}
        return {**terms, "peer_pubkey": self.counterparty_key}, {**terms, "peer_pubkey": self.depositor_key}, script


def observed(lock, vault):
    lock = ZenonLockObservation(**lock)
    require(lock.chain_id == ZENON_CHAIN_ID and lock.expiry is not None, f"Expected an open {vault.name} lock")
    return lock


def pay_out(rpc, blocks, vault, lock, sponsor):
    recipient = rpc.call("getnewaddress", "", "bech32m", wallet="recipient")
    depositor_request, counterparty_request, script = vault.terms(rpc, recipient, lock)
    agreed = AgreedLock(AGREED_AMOUNTS[vault.name], ZNN, DEPOSITOR_ADDRESS, vault.point)
    check_lock_before_signing(rpc, vault.withdrawal, vault.funding, lock, agreed, REFUND_BUDGET, blocks.genesis)
    counterparty = vault.counterparty
    with adaptor_cli(vault.cli, "depositor", vault.depositor_state) as depositor:
        # Each signer's payout policy refuses a spend of another value before any nonce.
        other = unsigned_spend(rpc, vault.outpoint, recipient, vault.funding, sats=VAULT_SATS - 1)
        depositor("begin", **{**depositor_request, "spend": other}, error="amount_not_allowed")
        counterparty("begin", **{**counterparty_request, "spend": other}, error="amount_not_allowed")
        for op in ("new_secret", "adapt", "abort"):
            counterparty.peer(op, error="not_offered_to_peer")
        kept, nonce, signed = presign(depositor, counterparty, depositor_request, counterparty_request)
    parent = rpc.call("decoderawtransaction", vault.spend["unsigned_tx"])["txid"]
    change = rpc.call("getnewaddress", "", "bech32m", wallet="relayer")
    child, bumped = (sign_sponsor(rpc, parent, sponsor, change, fee, sponsor_sats=SPONSOR_SATS)
                     for fee in (CHILD_FEE_SATS, BUMPED_FEE_SATS))
    child_id = rpc.call("decoderawtransaction", child)["txid"]
    require(rpc.call("testmempoolaccept", [signed["invalid_tx"], child])[0].get("allowed") is False,
            "The node accepted the unfinished adaptor witness")
    with adaptor_cli(vault.cli) as observer:
        # The depositor's process has ended. What it kept on disk is all that the extraction needs.
        check = kept_presignature(vault.depositor_state, kept)
        require(check == {"point": vault.point, "presig": signed["presig"], "spend": vault.spend},
                "The kept adaptor signature belongs to another round")
        require(observer("verify", **check) == {"verified": True}, "The adaptor signature did not verify")
        sizes = [rpc.call("decoderawtransaction", tx)["vsize"] for tx in (signed["invalid_tx"], bumped)]
        require(sizes == [PARENT_VSIZE, CHILD_VSIZE], "The payout package has another size than the fees assume")
        blocks.wait(lambda tip: tip - vault.funding.height + 1 >= BUDGET.funding_confirmations,
                    FUNDING_TIMEOUT_SECONDS, "the funding's confirmations")
        require_disclosure_window(rpc, vault.withdrawal, vault.funding, approved_lock=lock,
                                  observe_lock=lambda _: lock, budget=BUDGET, genesis=blocks.genesis)
        raw = counterparty("adapt", pubnonce=nonce)["tx"]
        tip = require_open_window(rpc, vault.withdrawal, vault.funding, blocks.genesis)
        package = submit_release_package(rpc, raw, child, CHILD_FEE_SATS)
        require(package == {parent, child_id}, "The node accepted a different payout package")
        submitted = time.time()
        log("PAYOUT_SUBMITTED", parent=parent, child=child_id, tip=tip, fee=CHILD_FEE_SATS)
        bumped_id = bump_fee(rpc, blocks, parent, child_id, bumped)
        log("FEE_BUMPED" if bumped_id else "FEE_BUMP_TOO_LATE", parent=parent, replaced=child_id, child=bumped_id,
            fee=BUMPED_FEE_SATS, seconds=round(time.time() - submitted))
        block, height = wait_included(rpc, blocks, (parent,), tip + 1,
                                      vault.funding.height + REFUND_DELAY - 1, "The payout package")
        # Miners choose between the two children by what reached them.
        mined, = {child_id, bumped_id} & set(rpc.call("getblock", block, 1)["tx"])
        require(not blocks.advance or mined == bumped_id, "The rehearsal mined the replaced fee child")
        witness_tx = rpc.call("getrawtransaction", parent, False, block)
        require_confirmed_payout(rpc, parent, script, VAULT_SATS)
        wrong = vault.depositor_key[2:] if vault.depositor_key[2:] != vault.point else vault.counterparty_key[2:]
        observer("extract", **{**check, "point": wrong}, confirmed_tx=witness_tx, error="invalid_presignature")
        secret = observer("extract", **check, confirmed_tx=witness_tx)["secret"]
    require(len(bytes.fromhex(secret)) == 32, "Expected a 32-byte scalar from the confirmed witness")
    wtxid = rpc.call("decoderawtransaction", witness_tx)["hash"]
    log("PAYOUT_CONFIRMED", txid=parent, wtxid=wtxid, child=mined, bumped=mined == bumped_id, block=block, height=height,
        submitted_tip=tip, seconds=round(time.time() - submitted), odd_nonce=signed["odd_nonce"])
    return {"status": "confirmed", "height": height, "block": block, "txid": parent, "wtxid": wtxid,
            "secret": secret, "odd_nonce": signed["odd_nonce"]}


def hold(rpc, blocks, vault, lock, address):
    """Presigns the second vault's payout, which the counterparty withholds,
    and signs the depositor's CSV refund, which the node refuses until it
    matures."""
    recipient = rpc.call("getnewaddress", "", "bech32m", wallet="recipient")
    depositor_request, counterparty_request, _ = vault.terms(rpc, recipient, lock)
    agreed = AgreedLock(AGREED_AMOUNTS[vault.name], ZNN, DEPOSITOR_ADDRESS, vault.point)
    check_lock_before_signing(rpc, vault.withdrawal, vault.funding, lock, agreed, REFUND_BUDGET, blocks.genesis)
    with adaptor_cli(vault.cli, "depositor", vault.depositor_state) as depositor:
        _, vault.nonce, _ = presign(depositor, vault.counterparty, depositor_request, counterparty_request)
    vault.refund = sign_refund(rpc, vault.outpoint, address, VAULT_SATS - REFUND_FEE_SATS)
    vault.maturity = vault.funding.height + REFUND_DELAY
    require(blocks.poll() + 1 < vault.maturity and not mempool_result(rpc, vault.refund)["allowed"],
            "Expected the CSV refund to be refused before maturity")
    log("REFUND_HELD", maturity=vault.maturity, tip=blocks.height)


def refund(rpc, blocks, vault, address):
    blocks.wait(lambda tip: tip + 1 >= vault.maturity, REFUND_TIMEOUT_SECONDS, "the CSV refund's maturity")
    require_refusal(lambda: require_open_window(rpc, vault.withdrawal, vault.funding, blocks.genesis),
                    "The release window has closed")
    vault.counterparty("abort")
    vault.counterparty("adapt", pubnonce=vault.nonce, error="unavailable_presignature")
    require(mempool_result(rpc, vault.refund)["allowed"], "Expected the depositor's CSV refund at maturity")
    txid = rpc.call("sendrawtransaction", vault.refund)
    sent, tip = time.time(), blocks.height
    log("REFUND_SENT", txid=txid, tip=tip)
    block, height = wait_included(rpc, blocks, (txid,), tip + 1, tip + 6, "The CSV refund")
    returned = rpc.call("gettxout", txid, 0, False)
    require(returned is not None and round(returned["value"] * COIN) == VAULT_SATS - REFUND_FEE_SATS and
            returned["scriptPubKey"].get("address") == address, "The confirmed refund differs from the depositor's")
    log("REFUND_CONFIRMED", txid=txid, block=block, height=height, maturity=vault.maturity,
        seconds=round(time.time() - sent))
    return {"status": "refunded", "height": height, "block": block, "txid": txid}


def sweep(rpc, address):
    """Returns the payout and the relayer's change to the pilot's coin."""
    for wallet in ("recipient", "relayer"):
        if rpc.call("getbalances", wallet=wallet)["mine"]["trusted"] > 0:
            result = rpc.call("sendall", [address], None, "unset", FUNDING_FEE_RATE, wallet=wallet)
            require(result["complete"], f"The {wallet} could not return its coins")
            log("SWEPT", wallet=wallet, txid=result["txid"])


@contextmanager
def signet(bitcoind, datadir, work, descriptor):
    """The synced Signet node, the pilot's coin and no miner."""
    walletdir = work / "wallets"
    walletdir.mkdir(mode=0o700)
    with start_signet(bitcoind, datadir, walletdir=walletdir) as rpc:
        info, peers, seconds, done = wait_synced(rpc, SYNC_SECONDS)
        require(done, "The Signet node did not reach the tip")
        log("SYNCED", height=info["blocks"], tip=info["bestblockhash"], peers=peers, seconds=round(seconds),
            version=rpc.call("getnetworkinfo")["subversion"])
        address = import_funding(rpc, descriptor)
        blocks = Blocks(rpc)
        blocks.genesis = SIGNET_GENESIS
        yield rpc, blocks, address


@contextmanager
def rehearsal(bitcoind, datadir):
    """A private regtest node that pays a fresh pilot key the coins that one
    run leaves behind, and then mines a block whenever the flow waits.

    The coins confirm a day before the key is imported. The import scans only
    the last two hours of blocks, so the wallet does not know them, as on
    Signet."""
    with start_regtest(bitcoind, datadir) as rpc:
        descriptor = f"tr({synthetic_wif()})"
        address, = rpc.call("deriveaddresses", rpc.call("getdescriptorinfo", descriptor)["descriptor"])
        rpc.call("setmocktime", int(time.time()) - 24 * 60 * 60)
        rpc.call("createwallet", "faucet")
        rpc.call("generatetoaddress", 1, rpc.call("getnewaddress", wallet="faucet"))
        rpc.call("generatetodescriptor", 100, "raw(51)")
        for sats in REHEARSAL_COINS:
            rpc.call("sendtoaddress", address, bitcoin_amount(sats), wallet="faucet")
        rpc.call("generatetodescriptor", 1, "raw(51)")
        rpc.call("setmocktime", 0)
        # Eleven more blocks bring the chain's median time, which dates the import, to the present.
        rpc.call("generatetodescriptor", 11, "raw(51)")
        require(import_funding(rpc, descriptor) == address, "The imported key has another address")
        blocks = Blocks(rpc, lambda: rpc.call("generatetodescriptor", 1, "raw(51)"))
        blocks.genesis = REGTEST_GENESIS
        yield rpc, blocks, address


def run(cli, work, node):
    with node as (rpc, blocks, address), ExitStack() as stack:
        for wallet in ("recipient", "relayer"):
            rpc.call("createwallet", wallet)
        rpc.call("createwallet", "depositor-refund", False, True)
        coins = pilot_coins(rpc, address, NEEDED_SATS)
        signers = work / "signers"
        signers.mkdir(mode=0o700)
        payout, held = Vault(stack, "payout", cli, signers), Vault(stack, "refund", cli, signers)
        for vault in (payout, held):
            vault.install(rpc)
        sponsor_address = rpc.call("getnewaddress", "", "bech32m", wallet="relayer")
        outputs = [(payout.address, VAULT_SATS), (held.address, VAULT_SATS), (sponsor_address, SPONSOR_SATS)]
        txid, vouts = fund(rpc, coins, outputs, address)
        sent = time.time()
        for vault in (payout, held):
            vault.outpoint = {"txid": txid, "vout": vouts[vault.address]}
        sponsor = {"txid": txid, "vout": vouts[sponsor_address]}
        log("PARTIES", counterparty=os.environ.get("LANE_A_PEER_HOST", "127.0.0.1"),
            user=os.environ.get("LANE_A_PEER_USER"), transport="mutual TLS 1.3")
        funding = blocks.wait(lambda _: confirmed_output(rpc, txid, payout.outpoint["vout"]),
                              FUNDING_TIMEOUT_SECONDS, "the funding transaction")
        for vault in (payout, held):
            vault.funding = confirmed_output(rpc, txid, vault.outpoint["vout"])
            require(vault.funding.height == funding.height, "The vaults confirmed apart")
        log("FUNDING_CONFIRMED", txid=txid, block=funding.block_hash, height=funding.height,
            seconds=round(time.time() - sent))
        send({"funding": {"txid": txid, "height": funding.height, "block": funding.block_hash},
              "payout": {"point": payout.point, "vout": payout.outpoint["vout"]},
              "refund": {"point": held.point, "vout": held.outpoint["vout"]}})
        locks = receive()
        require(set(locks) == {"payout", "refund"}, "Expected the payout and refund locks")
        payout_lock, refund_lock = observed(locks["payout"], payout), observed(locks["refund"], held)
        hold(rpc, blocks, held, refund_lock, address)
        send(pay_out(rpc, blocks, payout, payout_lock, sponsor))
        unlocked = receive()
        log("ZENON_UNLOCKED", **unlocked)
        sweep(rpc, address)
        send(refund(rpc, blocks, held, address))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("bitcoind", type=Path)
    parser.add_argument("datadir", type=Path,
                        help="the synced Signet node's data directory, or an empty one for a rehearsal")
    parser.add_argument("work", type=Path, help="an empty directory for the wallets and signer states")
    parser.add_argument("--rehearsal", action="store_true", help="run on a private regtest node")
    args = parser.parse_args()
    # The signers and the counterparty's process do not inherit the key.
    descriptor = os.environ.pop("LANE_A_SIGNET_FUNDING", "")
    try:
        require(args.work.is_dir() and not any(args.work.iterdir()), "Use an empty work directory")
        if args.rehearsal:
            node = rehearsal(args.bitcoind, args.datadir)
        else:
            require(descriptor, "Set LANE_A_SIGNET_FUNDING to the pilot coin's descriptor")
            node = signet(args.bitcoind, args.datadir, args.work, descriptor)
        run(args.cli, args.work, node)
    except (RegtestError, OSError, ValueError, TypeError, KeyError) as error:
        detail = str(error) if isinstance(error, RegtestError) else type(error).__name__
        parser.exit(1, f"Lane A Signet leg failed: {detail}\n")


if __name__ == "__main__":
    main()
