"""Run the counterparty of a Lane A swap: ZNN into a point lock, and BTC or the ZNN back out.

    python3 -m lane_a.counterparty --config counterparty.json [--resume]

The program listens for the depositor over mutual TLS. It locks the ZNN once
its own node has confirmed the vault and its signer has accepted the vault's
script. When both have signed, it completes the payout and keeps it. It sends
it, which makes the secret public, only when the funding is buried and the
payout still fits before the refund. Otherwise it takes the ZNN back once the
lock expires. The payout's fee comes out of the vault, so this party needs no
bitcoin of its own.

The configuration names the command that starts this party's Zenon wallet.
The log goes to standard error, and the only line of output is the outcome.
After a crash `--resume` carries on from the private directory: with the
payout if both had signed, and with the reclaim if not, since the secret is
then lost.
"""

import argparse
from contextlib import suppress
from dataclasses import replace
import json
from pathlib import Path
import threading

from lane_a.peer import PinnedTls, Refused, SignerStopped, canonical_request, listen_for_peers, open_listener, refusal
from lane_a.signer import SignerProcess, SignerRefusal
from lane_a.swap import (
    BITCOIN_PEERS, FEE_CHILD_VSIZE, NO_BLOCK, PAYOUT_VSIZE, ZENON_LAG_SECONDS, ChainWatch, KeyMissing, Lookout,
    Patience, SwapRecord, Terms, Vault, WalletClosed, ZenonRefusal, ZenonWallet, close_lock, compressed_key,
    confirmed_output, connect, current_funding, failure, first_fee, hexadecimal, log, open_wallet, payout_policy,
    payout_transaction, replace_private, require_in_step, require_key, require_right_time, transaction_id,
    version_to_send,
)
from lane_a.timing import NotYet, require_by_now, require_disclosure_window
from mock_release import Withdrawal
from regtest import COIN, RegtestError, require
from regtest_fee_paths import sign_fee_child, submit_release_package
from regtest_taproot import REFUND_DELAY

WALLET = "counterparty"
REFUNDED = "The depositor's refund has taken the vault"


class Counterparty:
    def __init__(self, config, terms, zenon, record):
        record.belongs_to(terms, zenon.address)
        self.terms, self.zenon, self.record = terms, zenon, record
        self.state = Path(config["state"])
        self.listen = tuple(config["listen"])
        identity = config["tls"]
        self.tls = PinnedTls(identity["certificate"], identity["key"], identity["peer"], server_side=True)
        self.patience = Patience("counterparty", config.get("poll_seconds", 5))
        self.bitcoin_peers = config.get("bitcoin_peers", BITCOIN_PEERS)
        self.zenon_lag = config.get("zenon_lag_seconds", ZENON_LAG_SECONDS)
        self.rpc = connect(config, terms)
        self.patience.through(lambda: open_wallet(self.rpc, WALLET, make="depositor" not in record))
        self.signer = SignerProcess(config["signer"], "counterparty", self.state)
        # The depositor's requests run in the server's threads, the operator's work in the main one.
        self.lock = threading.RLock()
        self.round = None
        self.closed = False
        self.spent_at, self.dropped = None, False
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
        known = self.record.get("depositor")
        if known is None:
            payout_address = self.rpc.call("getnewaddress", "", "bech32m", wallet=WALLET)
            payout_script = self.rpc.call("validateaddress", payout_address)["scriptPubKey"]
            # An earlier attempt may have failed after this, and then nobody has heard of its secret.
            self.signer("abort")
            secret = self.signer("new_secret", peer_pubkey=depositor["depositor_key"])
            self.record.update(
                depositor=depositor, own_key=self.signer("public_key")["pubkey"],
                base_point=secret["base_point"], point=secret["point"], payout_script=payout_script)
        elif known != depositor:
            # If its program died before it had written the answer down, it asks again with a new refund key. Until it
            # names a vault, nothing depends on the old one.
            if {**known, "refund_key": depositor["refund_key"]} != depositor or "outpoint" in self.record:
                raise Refused("another_depositor")
            self.record.update(depositor=depositor)
        return {"counterparty_key": self.record["own_key"], "base_point": self.record["base_point"],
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
                           base_point=self.record["base_point"], spend={
                               "unsigned_tx": self.payout_tx, "vault_script": self.vault.script,
                               "vault_sats": self.terms.vault_sats})["pubnonce"]

    def drop_round(self):
        """Ends a round that the depositor left unfinished. The signer may have ended it already."""
        if self.round is not None:
            with suppress(SignerRefusal):
                self.signer("discard", pubnonce=self.round["answer"]["pubnonce"])
            self.round = None

    def check_znn(self):
        """The depositor pays for the vault first, so this party does not listen before it holds its own side."""
        def could_pay():
            require_right_time(self.zenon.timestamp(), self.zenon_lag)
            return self.zenon.balance(self.terms.znn_token)
        balance = self.patience.until(could_pay, (NotYet, OSError))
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
        def held():
            block = confirmed_output(self.rpc, self.outpoint)
            output = self.rpc.call("gettxout", self.outpoint["txid"], self.outpoint["vout"], False)
            require_by_now(block is not None and output is not None, NO_BLOCK)
            require(output["value"] * COIN == self.terms.vault_sats and block.vault_script == self.vault.script,
                    "The funded output is not the agreed vault")
            require(output["confirmations"] <= self.terms.payout_blocks,
                    "The payout could not confirm before the refund")
            return block
        funding = self.patience.until(held, (NotYet, OSError))
        replace_private(self.state / "payout-policy",
                        payout_policy(self.outpoint, self.terms.vault_sats, self.record["payout_script"]))
        self.signer("discard", pubnonce=self.begin())
        self.record.update(funded_at=funding.height)
        log("counterparty", "VAULT_ACCEPTED", height=funding.height, **self.outpoint)

    def lock_znn(self):
        def now():
            timestamp = self.zenon.timestamp()
            # The Zenon node can have been down for long. A lock for a vault that is too old only ties the ZNN up.
            age = self.rpc.call("getblockcount") - self.record["funded_at"] + 1
            require(age <= self.terms.payout_blocks, "The payout could not confirm before the refund")
            require_right_time(timestamp, self.zenon_lag)
            return timestamp
        expiry = self.patience.until(now, (NotYet, OSError)) + self.terms.lock_seconds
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
        has to be buried, the payout has to fit before the refund, the vault has to be able to pay for that, and the
        node has to know the latest blocks."""
        require_in_step(self.rpc, self.bitcoin_peers)
        lock = self.zenon.observe(self.record["ptlc_id"])
        require_right_time(lock.timestamp, self.zenon_lag)
        withdrawal = Withdrawal(f"zenon:{self.terms.zenon_chain_id}", "lane-a", self.record["ptlc_id"],
                                **self.outpoint, amount_sats=self.terms.vault_sats,
                                recipient_script_pubkey=self.record["payout_script"])
        funding = replace(current_funding(self.rpc, self.outpoint), vault_script=self.vault.script)
        require_disclosure_window(
            self.rpc, withdrawal, funding, approved_lock=lock, observe_lock=self.zenon.observe,
            budget=self.terms.disclosure, genesis=self.terms.bitcoin_genesis)
        require_by_now(self.first_fee() <= self.terms.fee_limit, "A payout in time would cost more than half the vault")

    def pay_out(self):
        """Sends the payout and sees it confirmed, or takes the ZNN back."""
        self.watch = ChainWatch(self.rpc, self.record["funded_at"])
        lookout = Lookout("counterparty", self.rpc, self.zenon, self.bitcoin_peers, self.zenon_lag)
        return self.patience.until(lookout.before(self.push), (OSError, RegtestError))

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
            if self.lock_state() == "expired":
                # The depositor was away. Nobody else can take the ZNN now, and the outcome names the payout too.
                return self.reclaim("The depositor did not open the lock in time")
            fee = next((child["fee"] for child in self.record.get("children") or () if self.watch.find(child["txid"])),
                       None)
            outcome = {"status": "paid", "txid": self.payout_txid, "height": block[0], "block": block[1], "fee": fee}
            log("counterparty", "PAID", **outcome)
            return outcome
        if vault is None and self.watch.find(self.outpoint["txid"]) is not None and not self.watch.pruned:
            # A block that came in between could hold the funding or the payout itself.
            require_by_now(self.rpc.call("getbestblockhash") == tip, "The Bitcoin tip moved during the check")
            # Giving up is final, so the refund first has to be as deep as the funding had to be.
            self.spent_at = self.spent_at or self.watch.tip
            require_by_now(self.watch.tip - self.spent_at + 1 >= self.terms.disclosure.funding_confirmations,
                           "The depositor's refund is not buried yet")
            return self.reclaim(REFUNDED)
        self.spent_at = None
        lock = self.lock_state()
        if lock == "expired":
            return self.reclaim("The payout did not confirm before the lock expired")
        if vault is None:
            self.watch.require_every_block()
            # Nodes take no payout beside an unconfirmed vault, and a higher fee for it would be for nothing.
            raise NotYet("The vault is in no block any more")

        # A lock that is gone after a first attempt to send the payout is one that the depositor has opened. The BTC
        # is then due, however late it is.
        opened = self.record.get("sent") and lock == "gone"
        if self.record.get("fee") is None and not opened and not self.watch.pending(self.payout_txid):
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
        self.send_payout(vault)
        return None

    def send_payout(self, vault):
        """Gives the payout with its fee child to the node, also again: the node may have lost them, or not have told
        its peers. If it has the payout no more, because its mempool is full or a refund has taken the payout's place,
        the fee rises at each look. It also rises at once when a place now costs a quarter more than the last offer, or
        when that is less than the vault's share for the blocks that are left. Each of these few blocks counts, and one
        whose time is wrong looks older than the offer that it has left out."""
        offers, left = self.record.get("children"), self.blocks_left(vault)
        outpaced = bool(offers) and (4 * self.next_fee(vault, 0) > 5 * offers[-1]["fee"] or
                                     self.terms.payout_floor(left) > offers[-1]["fee"])
        # After a restart the payout is known without its children, so a full disk does not stop a raise.
        child = version_to_send(self, "children", self.sign_child, lambda last: self.next_fee(vault, last),
                                record=self.record.note, at_once=self.dropped or outpaced)
        sent, self.dropped = self.record.get("sent"), False
        if not sent:
            # Recorded first: after a crash the secret counts as public.
            self.record.update(sent=True)
        try:
            submit_release_package(self.rpc, self.record["payout"], child["raw"], child["fee"])
        except RegtestError:
            if sent:
                # A node that still has the payout refuses a child that hardly pays more than the last one.
                self.dropped = not self.watch.pending(self.payout_txid)
            elif not self.watch.pending(self.payout_txid):
                # The node has refused it, so the secret is as private as before.
                self.record.update(sent=None)
            raise
        if child["fee"] != self.record.get("fee"):
            self.record.note(fee=child["fee"])
            log("counterparty", "PAYOUT_SENT", txid=self.payout_txid, fee=child["fee"])

    def first_fee(self, blocks=REFUND_DELAY):
        """What the node expects the payout and its child to need for a place in the planned blocks, or in fewer."""
        return first_fee(self.rpc, self.terms.first_payout_fee, PAYOUT_VSIZE + FEE_CHILD_VSIZE,
                         max(1, min(blocks, self.terms.disclosure.bitcoin_inclusion_blocks)))

    def blocks_left(self, vault):
        """How many blocks there are before one can hold the refund."""
        return vault.height + REFUND_DELAY - 1 - self.watch.tip

    def next_fee(self, vault, last):
        """What the payout offers at first, or after the fee `last`: twice as much, or what the node expects for a place
        in the blocks that are left before one can hold the refund, and never less than a share of the vault that grows
        towards the last of them. For that one it offers a third of the vault at least, and at most all but the least
        output, because it may not get another chance: the depositor signs the refund alone, and can give it a child so
        large that no payout outbids both."""
        left = self.blocks_left(vault)
        limit = self.terms.fee_limit if left > 1 else self.terms.last_fee
        # While the last block holds the vault, after a longer chain had dropped it, none can have left out the payout.
        least = last if self.watch.tip == vault.height else 2 * last
        return min(max(least, self.first_fee(left), self.terms.payout_floor(left)), limit)

    def sign_child(self, fee):
        """This party's spend of the payout, which pays for both."""
        self.require_payout_key()
        address = self.rpc.call("getnewaddress", "", "bech32m", wallet=WALLET)
        return sign_fee_child(self.rpc, self.record["payout"], address, fee, wallet=WALLET, version=3)

    def reclaim(self, reason):
        """Takes the ZNN back once the lock has expired. First the program gives up the secret and the payout, so that
        no later step can send it."""
        with self.lock:
            self.closed = True
            self.signer("abort")
            self.record.update(payout=None, gave_up=reason)
        expiry = self.record["expiry"]
        log("counterparty", "WAITING_TO_RECLAIM", reason=reason, ptlc_id=self.record["ptlc_id"], expiry=expiry)
        self.patience.until(lambda: True if self.zenon.timestamp() >= expiry else None, OSError)

        def close():
            ptlc_id = self.record["ptlc_id"]
            try:
                return {"status": "reclaimed", "ptlc_id": ptlc_id, "zenon_reclaim": close_lock(
                    self.zenon, ptlc_id, lambda: self.zenon.reclaim(ptlc_id), self.terms.refund.lock_confirmations,
                    self.patience)}
            except ZenonRefusal:
                if self.zenon.observe(ptlc_id).expiry is not None:
                    raise
                # The wallet can have signed the lock twice, and a reorganization can put one in the other's place.
                found = self.find_lock()
                if found not in (None, ptlc_id):
                    self.record.update(ptlc_id=found)
                    raise
                # Only the depositor could open the lock, with the secret of a payout that was sent. Without one,
                # the Zenon chain has dropped the lock, and the ZNN never left this wallet.
                return {"status": "lost" if self.record.get("sent") else "never_locked", "ptlc_id": ptlc_id}
        outcome = {**self.patience.until(close, (OSError, ZenonRefusal)), "reason": reason}
        if self.record.get("sent") and reason != REFUNDED:
            # No refund is buried, so a block can still take the payout. If this party has its ZNN back, it then gets
            # the BTC as well, and the operators have to settle that.
            outcome["payout"] = transaction_id(
                payout_transaction(self.record["outpoint"], self.terms.vault_sats, self.record["payout_script"]))
        log("counterparty", outcome["status"].upper(), **outcome)
        return outcome

    def find_lock(self):
        """The lock on this swap's point, or None once it is as sure that there is none as a lock has to be."""
        return self.zenon.find_lock(self.record["point"], self.terms.refund.lock_confirmations)

    def swap(self):
        self.patience.until(lambda: self.record.get("outpoint"))
        self.patience.through(self.prepare)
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
                ptlc_id, = self.patience.until(lambda: (self.find_lock(),), OSError)
            if ptlc_id is None:
                return {"status": "nothing_locked"}
            self.record.update(ptlc_id=ptlc_id)
        if self.record.get("payout") is None:
            return self.reclaim(self.record.get("gave_up") or "The secret was lost in a restart")
        self.patience.through(self.prepare)
        try:
            self.patience.through(self.require_payout_key)
        except KeyMissing as error:
            # A child that it has already signed can still go out, and once the lock has expired, the ZNN come back.
            log("counterparty", "KEY_MISSING", reason=str(error))
        return self.pay_out()

    def require_payout_key(self):
        """The fee child spends the payout's output, whose key only this node's wallet has."""
        address = self.rpc.call("decodescript", self.record["payout_script"])["address"]
        require_key(self.rpc, WALLET, address, "the payout's output")

    def serve(self):
        self.check_znn()
        stopped = threading.Event()
        with open_listener(self.listen) as listener:
            threading.Thread(target=listen_for_peers, args=(self.respond, listener, stopped),
                             kwargs={"tls": self.tls}, daemon=True).start()
            log("counterparty", "LISTENING", port=listener.getsockname()[1])
            try:
                return self.swap()
            finally:
                stopped.set()

    def run(self, resume):
        return self.recover() if resume else self.serve()


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--resume", action="store_true", help="carry on with the swap in the private directory")
    args = parser.parse_args()
    config = json.loads(args.config.read_text(encoding="ascii"))
    terms = Terms.load(config["terms"])
    try:
        record = SwapRecord(Path(config["state"]), resume=args.resume)
        with ZenonWallet(config["zenon_wallet"], terms.zenon_chain_id) as zenon:
            outcome = Counterparty(config, terms, zenon, record).run(args.resume)
    except (RegtestError, SignerStopped, WalletClosed, OSError, ValueError, KeyError) as error:
        parser.exit(1, f"Lane A counterparty failed: {failure(error)}\n")
    print(json.dumps(outcome), flush=True)


if __name__ == "__main__":
    main()
