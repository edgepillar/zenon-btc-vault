"""Run the counterparty of a Lane A swap: ZNN into a point lock, and BTC or the ZNN back out.

    python3 -m lane_a.counterparty --config counterparty.json [--resume | --address]

The program listens for the depositor over mutual TLS. It locks the ZNN once
its own node has confirmed the vault and its signer has accepted the vault's
script. When both have signed, it completes the payout and keeps it. It sends
it, which makes the secret public, only when the funding is buried and the
payout still fits before the refund, and only with a coin set aside whose fee
can outbid any other child. Otherwise it takes the ZNN back once the lock
expires.

The configuration names the command that starts this party's Zenon wallet.
The log goes to standard error, and the only line of output is the outcome.
After a crash `--resume` carries on from the private directory: with the
payout if both had signed, and with the reclaim if not, since the secret is
then lost. `--address` prints an address of the wallet that pays the fees.
"""

import argparse
from contextlib import suppress
from dataclasses import replace
import json
from pathlib import Path
import socket
import threading

from lane_a.peer import PinnedTls, Refused, SignerStopped, canonical_request, listen_for_peers, refusal
from lane_a.signer import SignerProcess, SignerRefusal
from lane_a.swap import (
    BITCOIN_PEERS, FEE_CHILD_VSIZE, PAYOUT_VSIZE, ChainWatch, Patience, SwapRecord, Terms, Vault, WalletClosed,
    ZenonRefusal, ZenonWallet, close_lock, compressed_key, confirmed_output, connect, current_funding, hexadecimal, log,
    open_wallet, payout_policy, payout_transaction, replace_private, require_in_step, transaction_id,
)
from lane_a.timing import NotYet, require_by_now, require_disclosure_window, require_fee_reserve
from mock_release import Withdrawal
from regtest import COIN, RegtestError, require
from regtest_fee_paths import submit_release_package
from regtest_taproot import sign_sponsor

WALLET = "counterparty"


class Counterparty:
    def __init__(self, config, terms, zenon, record):
        self.terms, self.zenon, self.record = terms, zenon, record
        self.state = Path(config["state"])
        self.listen = tuple(config["listen"])
        identity = config["tls"]
        self.tls = PinnedTls(identity["certificate"], identity["key"], identity["peer"], server_side=True)
        self.patience = Patience("counterparty", config.get("poll_seconds", 5))
        self.bitcoin_peers = config.get("bitcoin_peers", BITCOIN_PEERS)
        self.rpc = connect(config, terms)
        open_wallet(self.rpc, WALLET)
        self.signer = SignerProcess(config["signer"], "counterparty", self.state)
        # The depositor's requests run in the server's threads, the operator's work in the main one.
        self.lock = threading.RLock()
        self.round = None
        self.closed = False
        self.spent_at = None
        self.requests = {"hello": self.hello, "funded": self.funded, "lock": self.locked,
                         "round": self.open_round, "complete": self.close_round}

    # What the depositor may ask. An answer can get lost, so asking again gives the same one.

    def respond(self, line):
        """The response to one request line, and whether the connection can go on."""
        try:
            op, canonical = canonical_request(line)
            fields = json.loads(canonical)
            del fields["op"]
            if op not in self.requests:
                raise Refused("unknown_request")
            with self.lock:
                if self.closed:
                    raise Refused("swap_closed")
                result = self.requests[op](**fields)
        except Refused as error:
            return refusal(str(error)), line.endswith(b"\n")
        except SignerRefusal as error:
            return refusal(error.reason), True
        except (RegtestError, TypeError):
            return refusal("invalid_request"), True
        return (json.dumps({"result": result}, separators=(",", ":")) + "\n").encode("ascii"), True

    def hello(self, terms, depositor_key, refund_key, zenon_address):
        if terms != self.terms.digest():
            raise Refused("other_terms")
        depositor = {"depositor_key": compressed_key(depositor_key, "depositor key"),
                     "refund_key": compressed_key(refund_key, "refund key"), "zenon_address": zenon_address}
        require(type(zenon_address) is str and len(zenon_address) == 40 and zenon_address.startswith("z1"),
                "Invalid Zenon address")
        if "depositor" not in self.record:
            payout_address = self.rpc.call("getnewaddress", "", "bech32m", wallet=WALLET)
            self.record.update(
                depositor=depositor, own_key=self.signer("public_key")["pubkey"],
                point=self.signer("new_secret")["point"],
                payout_script=self.rpc.call("validateaddress", payout_address)["scriptPubKey"])
        elif self.record["depositor"] != depositor:
            raise Refused("another_depositor")
        return {"counterparty_key": self.record["own_key"], "point": self.record["point"],
                "payout_script": self.record["payout_script"]}

    def funded(self, txid, vout):
        outpoint = {"txid": hexadecimal(txid, 32, "txid"), "vout": vout}
        require(type(vout) is int and 0 <= vout < 2**32, "Invalid output index")
        if "depositor" not in self.record:
            raise Refused("no_depositor")
        if self.record.get("outpoint") not in (None, outpoint):
            raise Refused("another_vault")
        self.record.update(outpoint=outpoint)
        return {"noted": True}

    def locked(self):
        return {"ptlc_id": self.record.get("ptlc_id")}

    def open_round(self, pubnonce):
        """Signs first. Nobody else can complete the payout, so this party's partial signature gives nothing away."""
        hexadecimal(pubnonce, 66, "public nonce")
        if "ptlc_id" not in self.record:
            raise Refused("nothing_locked")
        if self.round is not None and self.round["depositor_nonce"] == pubnonce:
            return self.round["answer"]
        if self.record.get("payout") is not None:
            raise Refused("already_signed")
        self.drop_round()
        own = self.begin()
        self.round = {"depositor_nonce": None, "answer": {"pubnonce": own}}
        partial = self.signer("sign", pubnonce=own, peer_pubnonce=pubnonce)["partial_adaptor_sig"]
        self.round = {"depositor_nonce": pubnonce, "answer": {"pubnonce": own, "partial_adaptor_sig": partial}}
        return self.round["answer"]

    def close_round(self, pubnonce, partial_adaptor_sig):
        """Completes the payout and keeps it, so that from this answer on a crash no longer ends the swap."""
        if self.round is None or pubnonce != self.round["answer"]["pubnonce"]:
            raise Refused("stale_nonce_session")
        if self.record.get("payout") is None:
            self.signer("combine", pubnonce=pubnonce,
                        peer_partial_adaptor_sig=hexadecimal(partial_adaptor_sig, 32, "partial signature"))
            self.record.update(payout=self.signer("adapt", pubnonce=pubnonce)["tx"])
        return {"signed": True}

    # The operator's work.

    def begin(self):
        """Opens a signing round for the payout that this party built for itself."""
        depositor = self.record["depositor"]
        return self.signer("begin", peer_pubkey=depositor["depositor_key"], refund_key=depositor["refund_key"][2:],
                           point=self.record["point"], spend={
                               "unsigned_tx": self.payout_tx, "vault_script": self.vault.script,
                               "vault_sats": self.terms.vault_sats})["pubnonce"]

    def drop_round(self):
        """Ends a round that the depositor left unfinished. The signer may have ended it already."""
        if self.round is not None:
            with suppress(SignerRefusal):
                self.signer("discard", pubnonce=self.round["answer"]["pubnonce"])
            self.round = None

    def pick_sponsor(self):
        """Sets aside a confirmed coin that can pay for the fee child, whatever else spends the payout's anchor."""
        coins = self.rpc.call("listunspent", 1, 9_999_999, [], True, wallet=WALLET)
        for coin in sorted(coins, key=lambda coin: coin["amount"]):
            sats = int(coin["amount"] * COIN)
            try:
                full_fee = require_fee_reserve(sats, PAYOUT_VSIZE, FEE_CHILD_VSIZE, self.terms.feerate)
            except RegtestError:
                continue
            if coin["scriptPubKey"].startswith("5120"):
                sponsor = {"txid": coin["txid"], "vout": coin["vout"]}
                self.rpc.call("lockunspent", False, [sponsor], True, wallet=WALLET)
                self.record.update(sponsor=sponsor, sponsor_sats=sats, full_fee=full_fee)
                return
        raise RegtestError("The wallet has no coin that could outbid a hostile fee child")

    def check_znn(self):
        """The depositor pays for the vault first, so this party does not listen before it holds its own side."""
        balance = self.patience.until(lambda: self.zenon.balance(self.terms.znn_token), OSError)
        require(balance >= int(self.terms.znn_amount), "The Zenon wallet does not hold the agreed ZNN")

    def prepare(self):
        """The vault and the payout, from this party's own node and the terms."""
        depositor = self.record["depositor"]
        self.outpoint = self.record["outpoint"]
        self.vault = Vault.derive(self.rpc, depositor["depositor_key"], self.record["own_key"], depositor["refund_key"])
        self.payout_tx = payout_transaction(self.outpoint, self.terms.vault_sats, self.record["payout_script"])
        self.payout_txid = transaction_id(self.payout_tx)

    def check_vault(self):
        """Waits for the funding on this party's node. Only the agreed vault, with the agreed amount and a script
        that the signer accepts, is worth a lock."""
        funding = self.patience.until(lambda: confirmed_output(self.rpc, self.outpoint), OSError)
        output = self.rpc.call("gettxout", self.outpoint["txid"], self.outpoint["vout"], False)
        require(output is not None and output["value"] * COIN == self.terms.vault_sats and
                funding.vault_script == self.vault.script, "The funded output is not the agreed vault")
        require(output["confirmations"] <= self.terms.payout_blocks, "The payout could not confirm before the refund")
        replace_private(self.state / "payout-policy",
                        payout_policy(self.outpoint, self.terms.vault_sats, self.record["payout_script"]))
        self.signer("discard", pubnonce=self.begin())
        self.record.update(funded_at=funding.height)
        log("counterparty", "VAULT_ACCEPTED", height=funding.height, **self.outpoint)

    def lock_znn(self):
        expiry = self.patience.until(self.zenon.timestamp, OSError) + self.terms.lock_seconds
        # Recorded first, so that after a crash the wallet is asked for a lock on this swap's point.
        self.record.update(expiry=expiry)
        ptlc_id = self.patience.until(lambda: self.zenon.lock(
            amount=self.terms.znn_amount, token=self.terms.znn_token,
            recipient=self.record["depositor"]["zenon_address"], point=self.record["point"], expiry=expiry), OSError)
        self.record.update(ptlc_id=ptlc_id)
        log("counterparty", "LOCKED", ptlc_id=ptlc_id, expiry=expiry)

    def signed_in_time(self):
        """Whether the depositor signs while the payout can still confirm before the refund."""
        def look():
            if self.record.get("payout") is not None:
                return True
            if self.zenon.timestamp() >= self.record["expiry"]:
                return False
            confirmations = self.rpc.call("getblockcount") - current_funding(self.rpc, self.outpoint).height + 1
            return False if confirmations > self.terms.payout_blocks else None
        return self.patience.until(look, (NotYet, OSError))

    def check_disclosure(self):
        """Once the payout is out, the depositor knows the secret, and gains if the refund comes first. So the funding
        has to be buried, the payout has to fit before the refund, and the node has to know the latest blocks."""
        require_in_step(self.rpc, self.bitcoin_peers)
        lock = self.zenon.observe(self.record["ptlc_id"])
        withdrawal = Withdrawal(f"zenon:{self.terms.zenon_chain_id}", "lane-a", self.record["ptlc_id"],
                                **self.outpoint, amount_sats=self.terms.vault_sats,
                                recipient_script_pubkey=self.record["payout_script"])
        funding = replace(current_funding(self.rpc, self.outpoint), vault_script=self.vault.script)
        require_disclosure_window(
            self.rpc, withdrawal, funding, approved_lock=lock, observe_lock=self.zenon.observe,
            budget=self.terms.disclosure, genesis=self.terms.bitcoin_genesis)

    def pay_out(self):
        """Sends the payout and sees it confirmed, or takes the ZNN back."""
        self.watch = ChainWatch(self.rpc, self.record["funded_at"])
        return self.patience.until(self.push, (OSError, RegtestError))

    def lock_state(self):
        """Whether the lock is open, expired or gone, or unknown while the Zenon node is down: once the payout is out,
        its way into a block must not depend on that node. The check before the disclosure still needs it."""
        try:
            lock = self.zenon.observe(self.record["ptlc_id"])
        except OSError:
            return "unknown"
        if lock.expiry is None:
            return "gone"
        return "expired" if lock.timestamp >= lock.expiry else "open"

    def push(self):
        tip = self.rpc.call("getbestblockhash")
        vault = confirmed_output(self.rpc, self.outpoint)
        block = self.watch.find(self.payout_txid)
        if block is not None:
            if self.watch.tip - block[0] + 1 < self.terms.disclosure.payout_confirmations:
                return None
            outcome = {"status": "paid", "txid": self.payout_txid, "height": block[0], "block": block[1],
                       "fee": self.record.get("fee")}
            log("counterparty", "PAID", **outcome)
            return outcome
        if vault is None and self.watch.find(self.outpoint["txid"]) is not None:
            # A block that came in between could hold the funding or the payout itself.
            require_by_now(self.rpc.call("getbestblockhash") == tip, "The Bitcoin tip moved during the check")
            # Giving up is final, so the refund first has to be as deep as the funding had to be.
            self.spent_at = self.spent_at or self.watch.tip
            require_by_now(self.watch.tip - self.spent_at + 1 >= self.terms.disclosure.funding_confirmations,
                           "The depositor's refund is not buried yet")
            return self.reclaim("The depositor's refund has taken the vault")
        self.spent_at = None
        lock = self.lock_state()
        if lock == "expired":
            return self.reclaim("The payout did not confirm before the lock expired")

        fee, pending = self.record.get("fee"), self.watch.pending(self.payout_txid)
        # A lock that is gone after a first attempt to send the payout is one that the depositor has opened. The BTC
        # is then due, however late it is.
        opened = self.record.get("sent") and lock == "gone"
        # A block has passed without the payout. Another child may hold it back where this node cannot see it, and
        # the full fee outbids any.
        stalled = fee is not None and self.watch.tip > self.record["sent_at"]
        if fee is None and not pending and not opened:
            try:
                self.check_disclosure()
            except NotYet:
                raise
            except RegtestError as error:
                if self.record.get("sent"):
                    # A crash hides whether the payout went out. It is too late to send it for the first time, but
                    # the depositor can still show that it did.
                    raise
                return self.reclaim(str(error))
        if not pending:
            self.send_payout(self.record["full_fee"] if opened or stalled else fee or self.terms.first_payout_fee)
        elif fee is None:
            # The node had taken the payout, but this program did not live to see the answer.
            self.record.update(fee=self.terms.first_payout_fee, sent_at=self.watch.tip)
        elif stalled and fee < self.record["full_fee"]:
            fee = self.record["full_fee"]
            child = self.rpc.call("sendrawtransaction", self.fee_child(fee))
            self.record.update(fee=fee)
            log("counterparty", "FEE_BUMPED", child=child, fee=fee)
        return None

    def send_payout(self, fee):
        """Gives the payout to the node. Recorded first: after a crash the secret counts as public."""
        child, sent = self.fee_child(fee), self.record.get("sent")
        self.record.update(sent=True)
        try:
            submit_release_package(self.rpc, self.record["payout"], child, fee)
        except RegtestError:
            if not self.watch.pending(self.payout_txid):
                # The node has refused it, so the secret is as private as before.
                self.record.update(sent=sent)
            raise
        self.record.update(fee=fee, sent_at=self.watch.tip)
        log("counterparty", "PAYOUT_SENT", txid=self.payout_txid, fee=fee)

    def fee_child(self, fee):
        change = self.record.get("change_address")
        if change is None:
            change = self.rpc.call("getnewaddress", "", "bech32m", wallet=WALLET)
            self.record.update(change_address=change)
        child = sign_sponsor(self.rpc, self.payout_txid, self.record["sponsor"], change, fee, wallet=WALLET,
                             sponsor_sats=self.record["sponsor_sats"])
        require(self.rpc.call("decoderawtransaction", child)["vsize"] == FEE_CHILD_VSIZE,
                "The fee child has another size than its fee assumes")
        return child

    def reclaim(self, reason):
        """Takes the ZNN back once the lock has expired. First the program gives up the secret and the payout, so that
        no later step can send it."""
        with self.lock:
            self.closed = True
            self.signer("abort")
            self.record.update(payout=None, gave_up=reason)
        ptlc_id, expiry = self.record["ptlc_id"], self.record["expiry"]
        log("counterparty", "WAITING_TO_RECLAIM", reason=reason, ptlc_id=ptlc_id, expiry=expiry)
        self.patience.until(lambda: True if self.zenon.timestamp() >= expiry else None, OSError)

        def close():
            try:
                return {"status": "reclaimed", "zenon_reclaim": close_lock(
                    self.zenon, ptlc_id, lambda: self.zenon.reclaim(ptlc_id), self.terms.refund.lock_confirmations,
                    self.patience)}
            except ZenonRefusal:
                if self.zenon.observe(ptlc_id).expiry is not None:
                    raise
                # Only the depositor could open the lock, with the secret of a payout that was sent. Without one,
                # the Zenon chain has dropped the lock, and the ZNN never left this wallet.
                return {"status": "lost" if self.record.get("sent") else "never_locked"}
        outcome = {**self.patience.until(close, (OSError, ZenonRefusal)), "ptlc_id": ptlc_id, "reason": reason}
        log("counterparty", outcome["status"].upper(), **outcome)
        return outcome

    def swap(self):
        self.patience.until(lambda: self.record.get("outpoint"))
        self.prepare()
        self.check_vault()
        self.lock_znn()
        if not self.signed_in_time():
            return self.reclaim("The depositor did not sign in time")
        log("counterparty", "SIGNED", payout=self.payout_txid)
        return self.pay_out()

    def recover(self):
        if "ptlc_id" not in self.record:
            ptlc_id = None
            if "expiry" in self.record:
                ptlc_id, = self.patience.until(lambda: (self.zenon.find_lock(self.record["point"]),), OSError)
            if ptlc_id is None:
                return {"status": "nothing_locked"}
            self.record.update(ptlc_id=ptlc_id)
        if self.record.get("payout") is None:
            return self.reclaim(self.record.get("gave_up") or "The secret was lost in a restart")
        self.prepare()
        return self.pay_out()

    def serve(self):
        self.check_znn()
        self.pick_sponsor()
        stopped = threading.Event()
        with socket.create_server(self.listen) as listener:
            threading.Thread(target=listen_for_peers, args=(self.respond, listener, stopped),
                             kwargs={"tls": self.tls}, daemon=True).start()
            log("counterparty", "LISTENING", port=listener.getsockname()[1])
            try:
                return self.swap()
            finally:
                stopped.set()

    def run(self, resume):
        outcome = self.recover() if resume else self.serve()
        # The coin for the fees is free for the next swap, unless the payout has spent it.
        sponsor = self.record["sponsor"]
        if outcome["status"] != "paid" and sponsor in self.rpc.call("listlockunspent", wallet=WALLET):
            self.rpc.call("lockunspent", True, [sponsor], wallet=WALLET)
        return outcome


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--config", type=Path, required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--resume", action="store_true", help="carry on with the swap in the private directory")
    mode.add_argument("--address", action="store_true", help="print an address of the fee wallet and stop")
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
            outcome = Counterparty(config, terms, zenon, record).run(args.resume)
    except (RegtestError, SignerStopped, WalletClosed, OSError, ValueError, KeyError) as error:
        detail = str(error) if isinstance(error, RegtestError) else type(error).__name__
        parser.exit(1, f"Lane A counterparty failed: {detail}\n")
    print(json.dumps(outcome), flush=True)


if __name__ == "__main__":
    main()
