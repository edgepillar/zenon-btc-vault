"""Run the depositor of a Lane A swap: BTC into a vault, and ZNN or the BTC back out.

    python3 -m lane_a.depositor --config depositor.json [--resume | --address]

The program funds the vault from its own wallet and tells the counterparty
where. It gives its partial signature only while the Zenon lock carries the
agreed terms, is buried and outlasts its refund. Then it watches its own node.
When the payout appears, in the mempool already, it extracts the secret and
claims the ZNN. If the vault is still unspent at maturity, it takes the BTC
back.

The configuration names the command that starts this party's Zenon wallet.
The log goes to standard error, and the only line of output is the outcome.
After a crash `--resume` carries on from the private directory. `--address`
prints an address of the wallet that pays for the vault.
"""

import argparse
from dataclasses import replace
from hashlib import sha256
import json
from math import ceil
from pathlib import Path
import time

from lane_a.peer import PinnedTls, SignerStopped, request_peer
from lane_a.signer import SignerProcess
from lane_a.swap import (
    BITCOIN_PEERS, LARGEST_CHILD_VSIZE, NO_BLOCK, PAYOUT_VSIZE, REFUND_VSIZE, ZENON_LAG_SECONDS, ChainWatch, KeyMissing,
    Lookout, Patience, SwapRecord, Terms, Vault, WalletClosed, ZenonRefusal, ZenonWallet, close_lock, compressed_key,
    confirmed_output, connect, current_funding, failure, fee_delta, first_fee, hexadecimal, log, open_wallet,
    payout_policy, payout_transaction, replace_private, require_in_step, require_key, require_right_time,
    taproot_script, transaction_id, version_to_send,
)
from lane_a.timing import AgreedLock, NotYet, require_by_now, require_lock_before_signing
from mock_release import Withdrawal
from regtest import COIN, RegtestError, bitcoin_amount, public_key, require, synthetic_wif
from regtest_taproot import REFUND_DELAY, import_vault_descriptor, sign_refund, vault_descriptor

WALLET, REFUND_WALLET = "depositor", "depositor-refund"
# How long the counterparty may take to answer the first request, in seconds.
MEET_SECONDS = 300
# How many times the plasma that a claim costs now the account needs before this party signs.
PLASMA_MARGIN = 2


class PeerRefusal(RegtestError):
    """The counterparty's reason for refusing a request."""


class Depositor:
    def __init__(self, config, terms, zenon, record):
        record.belongs_to(terms, zenon.address)
        self.terms, self.zenon, self.record = terms, zenon, record
        self.state, self.signer_path = Path(config["state"]), config["signer"]
        self.zenon_lag = config.get("zenon_lag_seconds", ZENON_LAG_SECONDS)
        self.plasma_margin = config.get("plasma_margin", PLASMA_MARGIN)
        self.address = tuple(config["peer"])
        identity = config["tls"]
        self.tls = PinnedTls(identity["certificate"], identity["key"], identity["peer"], server_side=False)
        self.patience = Patience("depositor", config.get("poll_seconds", 5))
        self.logged_refund = None
        # The block that held the payout when it was too late to open the lock.
        self.missed = None
        self.bitcoin_peers = config.get("bitcoin_peers", BITCOIN_PEERS)
        self.rpc = connect(config, terms)
        self.patience.through(self.open_wallets)

    def open_wallets(self):
        open_wallet(self.rpc, WALLET)
        open_wallet(self.rpc, REFUND_WALLET, blank=True, make="vault_address" not in self.record)

    def signer(self):
        return SignerProcess(self.signer_path, "depositor", self.state)

    def ask(self, op, **fields):
        """The counterparty's answer to one request, on a connection of its own."""
        line = json.dumps({"op": op, **fields}, separators=(",", ":")).encode("ascii") + b"\n"
        response = request_peer(self.address, line, self.tls)
        if not response.endswith(b"\n"):
            raise OSError("The counterparty gave no answer")
        response = json.loads(response)
        require(isinstance(response, dict) and len(response) == 1, "The counterparty gave an invalid answer")
        if "error" in response:
            raise PeerRefusal(f"The counterparty refused {op}: {response['error']}")
        return response["result"]

    # Before the signature. Each step leaves its result in the record before the next one starts.

    def require_plasma(self):
        """The claim has to be on the Zenon chain before the lock expires. An account that lacks the plasma for it has
        to work instead, and on a network with Dynamic Plasma others can raise the price of that for hours."""
        available, needed = self.zenon.plasma()
        require_by_now(available >= self.plasma_margin * needed,
                       "The Zenon account has too little plasma for the claim")

    def meet(self):
        """Exchanges keys, and keeps the refund key in the node's wallet before any coin depends on it."""
        if "point" in self.record:
            return
        def could_sign():
            self.require_way_for_the_refund()
            self.require_plasma()
            require_right_time(self.zenon.timestamp(), self.zenon_lag)
            return True
        # Otherwise the BTC would only go into the vault to come back with the refund.
        self.patience.until(could_sign, (NotYet, OSError))
        refund_wif = synthetic_wif()
        refund_key = self.patience.through(public_key, self.rpc, refund_wif)
        with self.signer() as signer:
            own_key = signer("public_key")["pubkey"]
        deadline = time.monotonic() + MEET_SECONDS

        def hello():
            try:
                return self.ask("hello", terms=self.terms.digest(), depositor_key=own_key, refund_key=refund_key,
                                zenon_address=self.zenon.address)
            except OSError as error:
                require(time.monotonic() < deadline, "The counterparty did not answer")
                raise NotYet(str(error)) from None
        answer = self.patience.until(hello, NotYet)
        counterparty_key = compressed_key(answer["counterparty_key"], "counterparty key")
        base_point = compressed_key(answer["base_point"], "base point")
        payout_script = taproot_script(answer["payout_script"], "payout script")
        with self.signer() as signer:
            # It depends on this swap's own key, so that a lock for another swap does not fit.
            point = signer("swap_point", base_point=base_point)["point"]
        vault = self.patience.through(Vault.derive, self.rpc, own_key, counterparty_key, refund_key)
        self.patience.through(import_vault_descriptor, self.rpc, REFUND_WALLET,
                              vault_descriptor(own_key, counterparty_key, refund_wif), vault.address)
        self.record.update(counterparty_key=counterparty_key, base_point=base_point, point=point,
                           payout_script=payout_script, refund_key=refund_key, vault_address=vault.address,
                           vault_script=vault.script)

    def fund(self):
        """Pays the vault, and waits until a block holds the output."""
        if "outpoint" not in self.record:
            self.patience.through(self.sign_funding)
        self.outpoint = self.record["outpoint"]
        self.payout_tx = payout_transaction(self.outpoint, self.terms.vault_sats, self.record["payout_script"])
        self.payout_txid = transaction_id(self.payout_tx)
        if "funded_at" not in self.record:
            self.patience.through(self.send_funding)
            log("depositor", "FUNDING_SENT", **self.outpoint)
            block = self.patience.until(self.funding_block, (OSError, RegtestError))
            self.record.update(funded_at=block.height)
            log("depositor", "FUNDED", height=block.height, block=block.block_hash)
        self.watch = ChainWatch(self.rpc, self.record["funded_at"])

    def sign_funding(self):
        address = self.record["vault_address"]
        # A higher fee later would make another vault of it, so this one follows the node's estimate from the start.
        fee = first_fee(self.rpc, ceil(2_000 * self.terms.feerate), 1_000,
                        self.terms.refund.refund_inclusion_blocks)
        funded = self.rpc.call("walletcreatefundedpsbt", [], [{address: bitcoin_amount(self.terms.vault_sats)}], 0,
                               {"fee_rate": fee / 1_000}, True, wallet=WALLET)
        signed = self.rpc.call("walletprocesspsbt", funded["psbt"], True, "DEFAULT", True, True, wallet=WALLET)
        require(signed["complete"], "The wallet could not sign the funding")
        decoded = self.rpc.call("decoderawtransaction", signed["hex"])
        vault, = [output for output in decoded["vout"] if output["scriptPubKey"].get("address") == address]
        require(vault["value"] * COIN == self.terms.vault_sats, "The wallet changed the vault's amount")
        # Recorded before it is sent, so that a crash cannot leave an unknown vault behind.
        self.record.update(outpoint={"txid": decoded["txid"], "vout": vault["n"]}, funding_tx=signed["hex"])

    def send_funding(self):
        if self.rpc.call("gettxout", self.outpoint["txid"], self.outpoint["vout"], True) is None:
            self.rpc.call("sendrawtransaction", self.record["funding_tx"])

    def funding_block(self):
        """The block that holds the funding. Until then each look gives the funding to the node again: one that crashed
        has it back from its wallet, but does not tell its peers."""
        block = confirmed_output(self.rpc, self.outpoint)
        if block is None:
            self.rpc.call("sendrawtransaction", self.record["funding_tx"])
            raise NotYet(NO_BLOCK)
        return block

    def require_funding(self):
        """For a vault that the node does not show. If the block with the funding has left the chain, the node gets the
        funding again. It can have lost it, and does not tell its peers about it a second time."""
        if self.watch.find(self.outpoint["txid"]) is None:
            lost = "The funding is in no block any more"
            try:
                self.rpc.call("sendrawtransaction", self.record["funding_tx"])
            except RegtestError as error:
                raise NotYet(f"{lost}, and the node refuses it: {error}") from None
            raise NotYet(lost)

    def before_refund(self, step):
        """The result of `step`, which waiting may cure until a block could hold the refund. The payout ends the wait
        too: if the counterparty's last answer got lost, it is how this party learns that its signature arrived."""
        def attempt():
            require(self.payout_block() is None and not self.watch.pending(self.payout_txid), "The payout is out")
            if confirmed_output(self.rpc, self.outpoint) is None:
                self.require_funding()
            funding = current_funding(self.rpc, self.outpoint)
            require(self.rpc.call("getblockcount") + 1 < funding.height + REFUND_DELAY, "The refund can be sent")
            return step()
        return self.patience.until(attempt, (NotYet, OSError))

    def named_lock(self):
        ptlc_id = self.ask("lock")["ptlc_id"]
        require_by_now(ptlc_id is not None, "The counterparty has not locked the ZNN")
        return hexadecimal(ptlc_id, 32, "PTLC ID")

    def check_lock(self):
        """What the depositor signs for: a lock on the agreed terms that is buried and outlasts the refund, which
        nobody can shut out, and a vault that is buried as well. If its funding left the chain and did not come back
        before the lock expires, the counterparty could have its ZNN back and still get the vault later."""
        require_in_step(self.rpc, self.bitcoin_peers)
        lock = self.zenon.observe(self.record["ptlc_id"])
        require(lock.chain_id == self.terms.zenon_chain_id, "The Zenon wallet follows another chain")
        require_right_time(lock.timestamp, self.zenon_lag)
        require_by_now(lock.expiry is not None, "The Zenon node does not hold the lock")
        funding = replace(current_funding(self.rpc, self.outpoint), vault_script=self.record["vault_script"])
        confirmations = self.rpc.call("getblockcount") - funding.height + 1
        require_by_now(confirmations >= self.terms.disclosure.funding_confirmations,
                       "The vault's funding is not buried deeply enough to sign")
        withdrawal = Withdrawal(f"zenon:{lock.chain_id}", "lane-a", lock.ptlc_id, **self.outpoint,
                                amount_sats=self.terms.vault_sats,
                                recipient_script_pubkey=self.record["payout_script"])
        require_lock_before_signing(
            self.rpc, withdrawal, funding, approved_lock=lock, observe_lock=self.zenon.observe,
            agreed=AgreedLock(self.terms.znn_amount, self.terms.znn_token, self.zenon.address, self.record["point"]),
            budget=self.terms.refund, genesis=self.terms.bitcoin_genesis)
        self.require_way_for_the_refund()
        self.require_plasma()
        return lock

    def require_way_for_the_refund(self):
        """The counterparty can hold the payout back until the refund opens, and then give miners one with the largest
        child that nodes relay. If that pays more than the refund may, they refuse the refund, and after the lock's
        expiry the counterparty can have both sides. That works only while such a payout does not pay enough for a
        place in a block, where it reveals the secret. So a place has to be cheap for this vault, with a margin."""
        fee = first_fee(self.rpc, 0, PAYOUT_VSIZE + LARGEST_CHILD_VSIZE, self.terms.refund.refund_inclusion_blocks)
        require_by_now(fee <= self.terms.signing_limit, "A place in the next blocks costs too much for this vault")

    def sign(self):
        self.before_refund(lambda: self.ask("funded", **self.outpoint))
        self.record.update(ptlc_id=self.before_refund(self.named_lock))
        lock = self.before_refund(self.check_lock)
        log("depositor", "LOCK_ACCEPTED", ptlc_id=lock.ptlc_id, expiry=lock.expiry, now=lock.timestamp)
        replace_private(self.state / "payout-policy",
                        payout_policy(self.outpoint, self.terms.vault_sats, self.record["payout_script"]))
        with self.signer() as signer:
            nonce = signer("begin", peer_pubkey=self.record["counterparty_key"],
                           refund_key=self.record["refund_key"][2:], base_point=self.record["base_point"],
                           spend={"unsigned_tx": self.payout_tx, "vault_script": self.record["vault_script"],
                                  "vault_sats": self.terms.vault_sats})["pubnonce"]
            answer = self.before_refund(lambda: self.ask("round", pubnonce=nonce))
            peer_nonce = hexadecimal(answer["pubnonce"], 66, "public nonce")
            signer("sign", pubnonce=nonce, peer_pubnonce=peer_nonce)
            # From the next request on, a crash must not lose the round. The signer keeps the adaptor signature on
            # disk before it gives this party's partial signature.
            self.record.update(round=nonce, expiry=lock.expiry)
            partial = signer("combine", pubnonce=nonce, peer_partial_adaptor_sig=hexadecimal(
                answer["partial_adaptor_sig"], 32, "partial signature"))["partial_adaptor_sig"]

        def give():
            # The counterparty could have stalled since the first check, so each attempt makes it again.
            self.check_lock()
            return self.ask("complete", pubnonce=peer_nonce, partial_adaptor_sig=partial)
        self.before_refund(give)
        log("depositor", "SIGNED", payout=self.payout_txid)

    # After it, there are two ways out.

    def payout_block(self):
        return self.watch.find(self.payout_txid)

    def settle(self):
        """Claims the ZNN when the payout appears, or takes the BTC back at maturity."""
        lookout = Lookout("depositor", self.rpc, self.zenon, self.bitcoin_peers, self.zenon_lag)
        return self.patience.until(lookout.before(self.look), (OSError, RegtestError))

    def buried(self, block):
        """Whether what this block holds has the confirmations that the terms ask for."""
        return self.watch.tip - block[0] + 1 >= self.terms.refund.refund_confirmations

    def refunded(self):
        """The refund that a block holds, and that block, or None."""
        for refund in self.record.get("refunds") or ():
            block = self.watch.find(refund["txid"])
            if block is not None:
                return refund, block
        return None

    def look(self):
        block, unclaimed = self.payout_block(), None
        refunded = self.refunded()
        if refunded is not None and not self.record.get("claimed"):
            # The BTC is back, so the ZNN are the other party's, whatever this one knows by now.
            refund, block = refunded
            if not self.buried(block):
                return None
            if self.record.get("revealed"):
                # The answer to an earlier claim can have got lost. Then it has brought the ZNN as well, or still can.
                lock = self.zenon.observe(self.record["ptlc_id"])
                require_by_now(lock.expiry is None or lock.timestamp >= lock.expiry,
                               "An earlier claim can still bring the ZNN as well")
                outcome = self.claim(None) if lock.expiry is None else None
                if outcome is not None:
                    return outcome
            outcome = {"status": "refunded", "txid": refund["txid"], "height": block[0], "block": block[1]}
            log("depositor", "REFUNDED", **outcome)
            return outcome
        if block is not None and block == self.missed:
            # A longer chain could still drop it, and then the refund can win.
            require_by_now(self.buried(block), "The payout that has taken the vault is not buried yet")
        shown = block is not None or self.watch.pending(self.payout_txid) or self.record.get("revealed")
        if shown:
            try:
                outcome = self.claim(block)
            except OSError as error:
                if self.record.get("claimed"):
                    # This party has the ZNN, so the BTC is the other one's.
                    raise
                # While the Zenon node is down, the BTC is all that this party can reach.
                outcome, unclaimed = None, error
            if outcome is not None:
                return outcome
            # The ZNN is out of reach. Until a block holds the payout, the refund can still win the BTC.
        funding = confirmed_output(self.rpc, self.outpoint)
        if funding is None:
            self.watch.require_every_block()
            self.require_funding()
        elif self.watch.tip + 1 >= funding.height + REFUND_DELAY:
            # A full disk can have kept the notes of the claim in memory only, and after a restart the node can have
            # lost the payout. If the lock has paid this party, the vault is the counterparty's all the same.
            require_by_now(self.record.get("refunds") or self.paid() is None,
                           "The lock has paid this party, so the vault is the counterparty's")
            self.send_refund(shown)
        if unclaimed is not None:
            raise unclaimed
        return None

    def paid(self):
        """The block with which the lock has paid this party, or None. That needs the secret, which only a payout with
        this party's signature reveals. A wallet that cannot tell, because its node is down or it does not know the
        question, must not keep the refund back."""
        if "round" not in self.record:
            return None
        try:
            return self.zenon.payment(self.record["ptlc_id"])
        except (OSError, ZenonRefusal):
            return None

    def claim(self, block):
        """Opens the Zenon lock with the secret that the payout's signature reveals. Returns None if the lock has
        expired and no block holds the payout, or none that is buried."""
        payout = self.record.get("revealed")
        if payout is None:
            payout = self.rpc.call("getrawtransaction", self.payout_txid, False, *(() if block is None else block[1:]))
            # The node can lose the payout again, also to this party's own refund.
            self.record.note(revealed=payout)
        kept = self.state / f"presignature-{sha256(bytes.fromhex(self.record['round'])).hexdigest()}"
        with SignerProcess(self.signer_path) as observer:
            secret = observer("extract", **json.loads(kept.read_text(encoding="ascii")), confirmed_tx=payout)["secret"]
        ptlc_id, seen = self.record["ptlc_id"], "mempool" if block is None else f"block {block[0]}"
        outcome = {"status": "claimed", "txid": self.payout_txid, "seen": seen}

        def unlock():
            closed_by = self.zenon.unlock(ptlc_id, secret)
            # This party has its side of the swap, which rules the refund out.
            self.record.note(claimed=True)
            return closed_by
        try:
            outcome["zenon_unlock"] = close_lock(self.zenon, ptlc_id, unlock, self.terms.refund.lock_confirmations,
                                                 self.patience)
        except ZenonRefusal as error:
            lock = self.zenon.observe(ptlc_id)
            if lock.expiry is not None and lock.timestamp < lock.expiry:
                # A node that takes no call is no better than one that is down.
                raise OSError(str(error)) from None
            self.record.update(claimed=None, revealed=None)
            self.missed = block
            if block is None or not self.buried(block):
                return None
            outcome.update(status="lost")
        block = self.payout_block()
        if self.record.get("refunds") and (block is None or not self.buried(block)):
            # One that was on its way before the claim has won as well, or still can. The operators have to settle that.
            refund, _ = self.refunded() or (self.record["refunds"][-1], None)
            outcome.update(refund=refund["txid"])
        log("depositor", outcome["status"].upper(), **outcome)
        return outcome

    def first_fee(self):
        return first_fee(self.rpc, self.terms.first_refund_fee, REFUND_VSIZE, self.terms.refund.refund_inclusion_blocks)

    def require_refund_key(self):
        require_key(self.rpc, REFUND_WALLET, self.record["vault_address"], "this vault's refund")

    def sign_refund(self, fee):
        self.require_refund_key()
        address = self.rpc.call("getnewaddress", "", "bech32m", wallet=WALLET)
        return sign_refund(self.rpc, self.outpoint, address, self.terms.vault_sats - fee)

    def next_fee(self, last):
        """What the refund offers at first, or once a block has left it out at the fee `last`: twice as much, or what
        the node now expects, up to half the vault.

        If half the vault was not enough although a place costs less, a payout with a large child has shut the refund
        out. In the last hour before the lock expires it then offers all but the least output, so that the counterparty
        gains nothing from that. A party that comes back late has not seen such a payout, and the counterparty may be as
        honest as it is. It has time, since its refund stays valid after the lock."""
        budget, limit, expected = self.terms.refund, self.terms.fee_limit, self.first_fee()
        if last >= limit >= expected and self.record.get("expiry") is not None:
            if 0 < self.record["expiry"] - self.now() <= budget.refund_inclusion_blocks * budget.bitcoin_block_seconds:
                return self.terms.last_fee
        return min(max(2 * last, expected), limit)

    def now(self):
        """The time by this machine's clock or by the Zenon chain, which the lock goes by, whichever is later. A clock
        can fall behind after the signature, and then the last hour would pass unnoticed. A Zenon node can be down."""
        try:
            return max(time.time(), self.zenon.timestamp())
        except (OSError, RegtestError, WalletClosed):
            return time.time()

    def send_refund(self, shown):
        """Gives the refund to the node, unless this look has missed the payout. With `shown` it has seen that, and the
        ZNN are out of reach."""
        # Recorded before it is sent, so that a restart still recognizes it in a block.
        refund = version_to_send(self, "refunds", self.sign_refund, self.next_fee, record=self.record.update)
        txid, counted, before = refund["txid"], -refund["fee"], fee_delta(self.rpc, refund["txid"])
        steps = []
        if not self.watch.pending(txid):
            # The node may have a payout that pays more, while the ZNN are out of reach. It has to take the refund all
            # the same, or no peer would hear of it. What the refund is worth to them is for them to judge.
            steps.append(("prioritisetransaction", txid, 0, COIN - before))
            before = COIN
        # As with the funding, the node may have it without telling its peers. The terms limit the fee, not the node.
        steps.append(("sendrawtransaction", refund["raw"], 0))
        if before != counted:
            # A node keeps the refund, and refuses a payout that pays less per vB, however much that pays. This party
            # would not see that the secret is public. So its own node counts the refund as one that pays nothing.
            steps.append(("prioritisetransaction", txid, 0, counted - before))
        if not shown:
            # A payout can have come since this look began. The refund would drive it out of the node, which never hears
            # of it again.
            require_by_now(not self.watch.pending(self.payout_txid), "The payout has just come")
        # In one request, since a payout that comes in between would be lost in the same way.
        revealed, *answers = self.rpc.batch(("getrawtransaction", self.payout_txid, False), *steps)
        if not shown and not isinstance(revealed, RegtestError):
            self.record.note(revealed=revealed)
        for answer in answers:
            if isinstance(answer, RegtestError):
                raise answer
        if txid != self.logged_refund:
            # A node whose mempool is full drops it again and again.
            self.logged_refund = txid
            log("depositor", "REFUND_SENT", txid=txid, fee=refund["fee"])

    def run(self):
        self.meet()
        try:
            self.patience.through(self.require_refund_key)
        except KeyMissing as error:
            if "round" not in self.record:
                # Without it the counterparty would get the BTC once the lock has expired.
                raise
            # The payout can still come, and the claim of the ZNN does not need it.
            log("depositor", "KEY_MISSING", reason=str(error))
        self.fund()
        # A refund that has been sent rules the signature out. It can be in a block by now.
        if "round" not in self.record and not self.record.get("refunds"):
            try:
                self.sign()
            except WalletClosed:
                raise
            except Exception as error:
                # Whatever went wrong, also a malformed answer, the BTC still has to come back.
                log("depositor", "SIGNING_STOPPED", reason=str(error) or type(error).__name__)
        return self.settle()


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--config", type=Path, required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--resume", action="store_true", help="carry on with the swap in the private directory")
    mode.add_argument("--address", action="store_true", help="print an address of the funding wallet and stop")
    args = parser.parse_args()
    config = json.loads(args.config.read_text(encoding="ascii"))
    terms = Terms.load(config["terms"])
    try:
        if args.address:
            rpc = connect(config, terms)
            open_wallet(rpc, WALLET)
            print(rpc.call("getnewaddress", "", "bech32m", wallet=WALLET))
            return
        record = SwapRecord(Path(config["state"]), resume=args.resume)
        with ZenonWallet(config["zenon_wallet"], terms.zenon_chain_id) as zenon:
            outcome = Depositor(config, terms, zenon, record).run()
    except (RegtestError, SignerStopped, WalletClosed, OSError, ValueError, KeyError) as error:
        parser.exit(1, f"Lane A depositor failed: {failure(error)}\n")
    print(json.dumps(outcome), flush=True)


if __name__ == "__main__":
    main()
