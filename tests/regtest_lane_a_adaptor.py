"""Drive the isolated Bitcoin leg of the Lane A adaptor qualification."""

import argparse
from contextlib import contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile

from mock_release import Withdrawal
from regtest import (
    COIN, VAULT_SATS, RegtestError, bitcoin_amount, fund_vault, mempool_result, public_key, require,
    start_regtest, synthetic_wif,
)
from regtest_fee_paths import submit_release_package
from regtest_taproot import (
    P2A_SCRIPT,
    REFUND_DELAY,
    RELEASE_SEQUENCE,
    SPONSOR_SATS,
    FundingBlock,
    create_vault_wallets,
    fund_depositor_vault,
    import_vault_descriptor,
    require_confirmed_payout,
    require_open_window,
    sign_refund,
    sign_sponsor,
    vault_address,
    vault_descriptor,
)
from tests.regtest_lane_a_timing import require_refusal
from vault_evidence.lane_a_peer import PEER_REQUESTS, PinnedTls, request_peer
from vault_evidence.lane_a_timing import DisclosureBudget, ZenonLockObservation, require_disclosure_window

# After the reorganization, a higher-fee spend of the original sponsor coin evicts the first fee child,
# and a second relayer re-sponsors the same signed parent with a larger fee.
SPONSOR_CONFLICT_FEE_SATS = 20_000
BACKUP_SPONSOR_FEE_SATS = 12_000


def channel(stream):
    """A request function over one line-delimited JSON stream to a signer."""
    def invoke(op, *, error=None, **fields):
        request = json.dumps({"op": op, **fields}, separators=(",", ":"))
        require(len(request) < 8_192, "Oversize adaptor request")
        stream.write(request + "\n")
        stream.flush()
        response = stream.readline(8_193)
        require(0 < len(response) <= 8_192 and response.endswith("\n"), "Invalid adaptor response")
        response = json.loads(response)
        if error:
            require(response == {"error": error}, f"Expected adaptor refusal: {error}")
        else:
            require(set(response) == {"result"}, f"Adaptor operation failed: {response.get('error', op)}")
            return response["result"]
    return invoke


class ProcessStream:
    def __init__(self, process):
        self.process = process

    def write(self, line):
        self.process.stdin.write(line)

    def flush(self):
        self.process.stdin.flush()

    def readline(self, limit):
        return self.process.stdout.readline(limit)


def stop(process, name, expected=0):
    process.stdin.close()
    try:
        status = process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()
        raise RegtestError(f"{name} did not stop")
    require(status == expected, f"{name} exited unexpectedly")


@contextmanager
def adaptor_cli(executable, *arguments, crash_on_exit=False):
    with subprocess.Popen([str(executable), *map(str, arguments)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, text=True) as process:
        try:
            yield channel(ProcessStream(process))
        finally:
            if crash_on_exit:
                process.kill()
            stop(process, "Adaptor CLI", -signal.SIGKILL if crash_on_exit else 0)


class PeerStream:
    """Sends each request to the counterparty on an authenticated connection of its own.

    A party closes a connection whose next request takes too long, and a swap can wait hours for a block.
    """

    def __init__(self, address, tls):
        self.address, self.tls = address, tls

    def write(self, line):
        self.line = line.encode("ascii")

    def flush(self):
        self.response = request_peer(self.address, self.line, self.tls)

    def readline(self, limit):
        return self.response.decode("ascii")


def make_identity(directory, name):
    """A self-signed certificate and its private key, as each party's operator makes them."""
    certificate, key = directory / f"{name}.pem", directory / f"{name}.key"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                    "-days", "2", "-subj", f"/CN=lane-a-{name}", "-keyout", str(key), "-out", str(certificate)],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return certificate, key


def refuse_strangers(address, stranger):
    """The party answers neither another certificate nor a connection without TLS."""
    for tls in (stranger, None):
        try:
            response = request_peer(address, b'{"op":"public_key"}\n', tls, timeout=15)
        except OSError:
            continue
        require(b"result" not in response, "The counterparty answered a stranger")


@contextmanager
def counterparty_party(executable, state):
    """The counterparty in a process of its own, which the depositor reaches only over mutual TLS.

    The depositor's requests of the signing round go over the network. The counterparty's own requests, to
    create the secret, adapt and abort, go to the process as its operator's. With LANE_A_PEER_NETNS and
    LANE_A_PEER_HOST the process runs in that Linux network namespace and listens at that address, so the
    two parties share no loopback interface.
    """
    namespace, host = os.environ.get("LANE_A_PEER_NETNS"), os.environ.get("LANE_A_PEER_HOST", "127.0.0.1")
    enter = []
    if namespace:
        enter = ["sudo", "-n", "ip", "netns", "exec", namespace, "setpriv", f"--reuid={os.getuid()}",
                 f"--regid={os.getgid()}", "--init-groups", "--no-new-privs"]
    with tempfile.TemporaryDirectory() as directory:
        identities = Path(directory)
        certificate, key = make_identity(identities, "counterparty")
        depositor = make_identity(identities, "depositor")
        stranger = PinnedTls(*make_identity(identities, "stranger"), certificate, server_side=False)
        command = [*enter, sys.executable, "-B", "-m", "vault_evidence.lane_a_peer", str(executable),
                   "counterparty", str(state), "--listen", f"{host}:0", "--tls-certificate", str(certificate),
                   "--tls-key", str(key), "--tls-peer", str(depositor[0])]
        with subprocess.Popen(command, cwd=Path(__file__).resolve().parents[1], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True) as process:
            try:
                announcement = process.stdout.readline(8_193)
                require(announcement.endswith("\n"), "The counterparty did not announce its port")
                address = (host, json.loads(announcement)["port"])
                refuse_strangers(address, stranger)
                peer = channel(PeerStream(address, PinnedTls(*depositor, certificate, server_side=False)))
                operator = channel(ProcessStream(process))

                def invoke(op, **fields):
                    return (peer if op in PEER_REQUESTS else operator)(op, **fields)
                invoke.peer = peer
                yield invoke
            finally:
                stop(process, "Counterparty party")


def fund_fixture(rpc, depositor_key, counterparty_key, *, backup_relayer=False):
    create_vault_wallets(rpc)
    miner = rpc.call("getnewaddress", "", "bech32", wallet="miner")
    depositor = rpc.call("getnewaddress", "", "bech32", wallet="depositor")
    recipient = rpc.call("getnewaddress", "", "bech32m", wallet="recipient")
    relayer = rpc.call("getnewaddress", "", "bech32m", wallet="relayer")
    refund_key = synthetic_wif()
    refund_pubkey = public_key(rpc, refund_key)
    vault = vault_address(rpc, vault_descriptor(depositor_key, counterparty_key, refund_pubkey))
    refund_descriptor = vault_descriptor(depositor_key, counterparty_key, refund_key)
    import_vault_descriptor(rpc, "depositor-refund", refund_descriptor, vault)
    rpc.call("generatetoaddress", 103, miner)
    coin = fund_vault(rpc, depositor, amount_sats=VAULT_SATS + 25_000, wallet="miner")
    sponsor = fund_vault(rpc, relayer, amount_sats=SPONSOR_SATS, wallet="miner")
    backup = None
    if backup_relayer:
        # Confirmed before the vault funding, so a reorganization of the payout block keeps it.
        rpc.call("createwallet", "backup-relayer")
        change = rpc.call("getnewaddress", "", "bech32m", wallet="backup-relayer")
        backup = {"sponsor": fund_vault(rpc, change, amount_sats=SPONSOR_SATS, wallet="miner"), "change": change}
    rpc.call("generatetoaddress", 1, miner)
    outpoint = fund_depositor_vault(rpc, coin, vault, VAULT_SATS)
    block, = rpc.call("generatetoaddress", 1, miner)
    funding = FundingBlock(rpc.call("getblockcount"), block, rpc.call("validateaddress", vault)["scriptPubKey"])
    return outpoint, sponsor, funding, miner, depositor, recipient, relayer, backup


def unsigned_spend(rpc, outpoint, recipient, funding, *, sats=VAULT_SATS, anchor=None):
    if anchor is None:
        anchor = rpc.call("decodescript", P2A_SCRIPT)["address"]
    inputs = [{**outpoint, "sequence": RELEASE_SEQUENCE}]
    outputs = [{recipient: bitcoin_amount(sats)}, {anchor: 0}]
    raw = rpc.call("createrawtransaction", inputs, outputs, 0, True, 3)
    return {"unsigned_tx": raw, "vault_script": funding.vault_script, "vault_sats": sats}


def merkle_root_for(rpc, spend):
    psbt = rpc.call("converttopsbt", spend["unsigned_tx"], False, False)
    psbt = rpc.call("walletprocesspsbt", psbt, False, "DEFAULT", True, False, wallet="depositor-refund")["psbt"]
    signed_input, = rpc.call("decodepsbt", psbt)["inputs"]
    root = signed_input.get("taproot_merkle_root")
    require(isinstance(root, str) and len(bytes.fromhex(root)) == 32, "Expected the CSV tapscript Merkle root")
    return root


def exchange_partials(depositor, counterparty, depositor_request, counterparty_request):
    local = depositor("begin", **depositor_request)["pubnonce"]
    peer = counterparty("begin", **counterparty_request)["pubnonce"]
    require(local != peer, "The two parties must contribute different public nonces")
    deposit_partial = depositor("sign", pubnonce=local, peer_pubnonce=peer)["partial_adaptor_sig"]
    counter_partial = counterparty("sign", pubnonce=peer, peer_pubnonce=local)["partial_adaptor_sig"]
    return (depositor, local, counter_partial), (counterparty, peer, deposit_partial)


def refuse_crossed_partials(depositor, counterparty, depositor_request, counterparty_request, *, forged=False):
    for signer, nonce, partial in exchange_partials(depositor, counterparty, depositor_request, counterparty_request):
        if forged:
            partial = "00" * 32 if partial != "00" * 32 else "00" * 31 + "01"
        signer("combine", pubnonce=nonce, peer_partial_adaptor_sig=partial, error="invalid_partial_signature")
        signer("discard", pubnonce=nonce)


def begin_with_parity(depositor, counterparty, depositor_request, counterparty_request, odd):
    for _ in range(64):
        local, peer = exchange_partials(depositor, counterparty, depositor_request, counterparty_request)
        contributions = (local, peer)
        presigned, other = [
            signer("combine", pubnonce=nonce, peer_partial_adaptor_sig=partial)
            for signer, nonce, partial in contributions
        ]
        require(presigned == other, "The parties derived different adaptor signatures")
        if presigned["odd_nonce"] == odd:
            depositor("sign", pubnonce=local[1], peer_pubnonce=peer[1], error="stale_nonce_session")
            counterparty("sign", pubnonce=peer[1], peer_pubnonce=local[1], error="stale_nonce_session")
            depositor("adapt", pubnonce=local[1], error="wrong_party")
            return peer[1], presigned
        for signer, nonce, _ in contributions:
            signer("discard", pubnonce=nonce)
    raise RegtestError("No fresh nonce matched the requested parity")


def verify_restart(executable, state, key, request, counterparty, counterparty_request):
    peer_nonce = counterparty("begin", **counterparty_request)["pubnonce"]
    with adaptor_cli(executable, "depositor", state, crash_on_exit=True) as previous:
        old_nonce = previous("begin", **request)["pubnonce"]
        previous("sign", pubnonce=old_nonce, peer_pubnonce=peer_nonce)
    for prefix, nonce in (("nonce", old_nonce), ("peer-nonce", peer_nonce)):
        journal_entry = state / f"{prefix}-{sha256(bytes.fromhex(nonce)).hexdigest()}"
        require(journal_entry.read_bytes() == b"reserved\n", "The abandoned round has no durable reservation")
    counterparty("discard", pubnonce=peer_nonce)
    with adaptor_cli(executable, "depositor", state) as restarted:
        require(restarted("public_key")["pubkey"] == key, "Restart changed the depositor's signing key")
        restarted("sign", pubnonce=old_nonce, peer_pubnonce=peer_nonce, error="stale_nonce_session")
        fresh_nonce = restarted("begin", **request)["pubnonce"]
        restarted("sign", pubnonce=old_nonce, peer_pubnonce=peer_nonce, error="stale_nonce_session")
        require(fresh_nonce != old_nonce, "The restarted party reused a public nonce")
        restarted("sign", pubnonce=fresh_nonce, peer_pubnonce=peer_nonce, error="nonce_already_used")


def confirmed_witness(rpc, *, block, txid, funding, child):
    record = rpc.call("getblock", block, 1)
    require(record["confirmations"] == 1 and record["height"] < funding.height + REFUND_DELAY and
            rpc.call("getblockhash", record["height"]) == block and {txid, child} <= set(record["tx"]),
            "Expected the payout and sponsor on the current pre-CSV branch")
    return rpc.call("getrawtransaction", txid, False, block), record["height"]


def conflict_with_sponsor(rpc, sponsor, relayer):
    """Spend the relayer's original sponsor coin elsewhere at a higher fee."""
    unsigned = rpc.call("createrawtransaction", [sponsor],
                        [{relayer: bitcoin_amount(SPONSOR_SATS - SPONSOR_CONFLICT_FEE_SATS)}])
    signed = rpc.call("signrawtransactionwithwallet", unsigned, [], "DEFAULT", wallet="relayer")
    require(signed["complete"], "The relayer could not sign the conflicting sponsor spend")
    return rpc.call("sendrawtransaction", signed["hex"])


def reconfirm_after_disclosure(rpc, *, outcome, raw, child_id, funding, recipient, refund, sponsor, relayer, backup):
    print(json.dumps(outcome), flush=True)
    line = sys.stdin.readline(8_193)
    require(0 < len(line) <= 8_192 and line.endswith("\n"), "Missing confirmed Zenon unlock")
    acknowledgement = json.loads(line)
    require(set(acknowledgement) == {"block", "txid", "zenon_unlock"} and
            acknowledgement["block"] == outcome["block"] and acknowledgement["txid"] == outcome["txid"] and
            len(bytes.fromhex(acknowledgement["zenon_unlock"])) == 32,
            "Zenon unlock did not acknowledge the selected Bitcoin confirmation")

    txid = outcome["txid"]
    rpc.call("invalidateblock", outcome["block"])
    current = rpc.call("getblockcount")
    refund_height = funding.height + REFUND_DELAY
    require(rpc.call("getblock", outcome["block"])["confirmations"] == -1 and
            current == outcome["height"] - 1 and current + 1 < refund_height and
            rpc.call("getblockhash", funding.height) == funding.block_hash,
            "Expected a one-block reorg with the original funding block and an open CSV window")
    require(set(rpc.call("getrawmempool")) <= {txid, child_id},
            "Expected at most the disclosed package after the reorganization")

    # The disclosed parent must still confirm before CSV maturity after its first sponsor is lost.
    conflict_id = conflict_with_sponsor(rpc, sponsor, relayer)
    pool = set(rpc.call("getrawmempool"))
    require(conflict_id in pool and child_id not in pool and pool <= {txid, conflict_id},
            "The conflicting sponsor spend did not evict the original fee child")
    early = mempool_result(rpc, refund)
    require(not early["allowed"] and early.get("reject-reason") == "non-BIP68-final",
            "The depositor's CSV refund must stay non-final while the parent is re-sponsored")

    rescue = sign_sponsor(rpc, txid, backup["sponsor"], backup["change"], BACKUP_SPONSOR_FEE_SATS,
                          wallet="backup-relayer")
    rescue_id = rpc.call("decoderawtransaction", rescue)["txid"]
    if txid in pool:
        require(rpc.call("sendrawtransaction", rescue) == rescue_id, "The backup relayer's fee child was refused")
    else:
        require(submit_release_package(rpc, raw, rescue, BACKUP_SPONSOR_FEE_SATS) == {txid, rescue_id},
                "Rebroadcast returned a different release package")
    require(set(rpc.call("getrawmempool")) == {txid, rescue_id, conflict_id},
            "Expected the disclosed parent, its new fee child and the sponsor conflict")

    replacement_miner = rpc.call("getnewaddress", "", "bech32", wallet="miner")
    replacement, = rpc.call("generatetoaddress", 1, replacement_miner)
    confirmed, height = confirmed_witness(rpc, block=replacement, txid=txid, funding=funding, child=rescue_id)
    mined = set(rpc.call("getblock", replacement)["tx"])
    require(replacement != outcome["block"] and confirmed == raw and conflict_id in mined and
            child_id not in mined and rpc.call("getrawtransaction", rescue_id, False, replacement) == rescue,
            "The replacement branch confirmed different signed bytes or sponsors")
    require_confirmed_payout(rpc, txid, recipient, VAULT_SATS)
    require(not mempool_result(rpc, refund)["allowed"], "The CSV refund stayed valid after the payout reconfirmed")
    return {"status": "reconfirmed", "height": height, "refund_height": refund_height,
            "block": replacement, "txid": txid, "wtxid": outcome["wtxid"]}


def allow_payout(state, outpoint, sats, script):
    """Each signer accepts only a spend of the agreed vault output, of its whole value, to the agreed recipient."""
    path = state / "payout-policy"
    policy = {"outpoint": f"{outpoint['txid']}:{outpoint['vout']}", "sats": sats, "script": script}
    path.write_text(json.dumps(policy) + "\n", encoding="ascii")
    path.chmod(0o600)


def run_bitcoin(rpc, counterparty, executable, depositor_state, counterparty_state, point, lock, scenario):
    with adaptor_cli(executable, "depositor", depositor_state) as initializer:
        depositor_key = initializer("public_key")["pubkey"]
        initializer("new_secret", error="wrong_party")
    counterparty_key = counterparty("public_key")["pubkey"]
    outpoint, sponsor, funding, miner, depositor, recipient, relayer, backup = fund_fixture(
        rpc, depositor_key, counterparty_key, backup_relayer=scenario == "reorg_after_disclosure",
    )
    recipient_script = rpc.call("validateaddress", recipient)["scriptPubKey"]
    for state in (depositor_state, counterparty_state):
        allow_payout(state, outpoint, VAULT_SATS, recipient_script)
    withdrawal = Withdrawal("zenon:1777", "lane-a", lock.ptlc_id, **outpoint, amount_sats=VAULT_SATS,
                            recipient_script_pubkey=recipient_script)
    spend = unsigned_spend(rpc, outpoint, recipient, funding)
    terms = {"merkle_root": merkle_root_for(rpc, spend), "point": point, "spend": spend}
    depositor_request = {**terms, "peer_pubkey": counterparty_key}
    counterparty_request = {**terms, "peer_pubkey": depositor_key}
    if scenario == "even":
        verify_restart(executable, depositor_state, depositor_key, depositor_request,
                       counterparty, counterparty_request)
    with adaptor_cli(executable, "depositor", depositor_state) as depositor_proc:
        if scenario == "even":
            different_amount = unsigned_spend(rpc, outpoint, recipient, funding, sats=VAULT_SATS - 1)
            different_address = rpc.call("getnewaddress", "", "bech32m", wallet="recipient")
            different_output = unsigned_spend(rpc, outpoint, different_address, funding)
            different_anchor = unsigned_spend(rpc, outpoint, recipient, funding, anchor=different_address)
            # Each signer's payout policy refuses a spend of another value before any nonce.
            depositor_proc("begin", **{**depositor_request, "spend": different_amount},
                           error="amount_not_allowed")
            counterparty("begin", **{**counterparty_request, "spend": different_amount},
                         error="amount_not_allowed")
            # A counterparty whose operator allows the other value still cannot combine across the two spends.
            allow_payout(counterparty_state, outpoint, VAULT_SATS - 1, recipient_script)
            refuse_crossed_partials(depositor_proc, counterparty, depositor_request,
                                    {**counterparty_request, "spend": different_amount})
            allow_payout(counterparty_state, outpoint, VAULT_SATS, recipient_script)
            # Each signer's payout policy refuses a spend to another address before any nonce.
            depositor_proc("begin", **{**depositor_request, "spend": different_output},
                           error="payout_not_allowed")
            counterparty("begin", **{**counterparty_request, "spend": different_output},
                         error="payout_not_allowed")
            depositor_proc("begin", **{**depositor_request, "spend": different_anchor},
                           error="unexpected_release_profile")
            counterparty("begin", **{**counterparty_request, "spend": different_anchor},
                         error="unexpected_release_profile")
            refuse_crossed_partials(depositor_proc, counterparty, depositor_request, counterparty_request,
                                    forged=True)
        selected_nonce, signed = begin_with_parity(
            depositor_proc, counterparty, depositor_request, counterparty_request, scenario == "odd",
        )
    presig = signed["presig"]
    parent = rpc.call("decoderawtransaction", spend["unsigned_tx"])["txid"]
    child_fee = 5_000
    child = sign_sponsor(rpc, parent, sponsor, relayer, child_fee)
    child_id = rpc.call("decoderawtransaction", child)["txid"]
    refund = sign_refund(rpc, outpoint, depositor, VAULT_SATS - 1_500)
    require(not rpc.call("getrawmempool"), "Expected a private, initially empty mempool")
    require(rpc.call("testmempoolaccept", [signed["invalid_tx"], child])[0].get("allowed") is False,
            "Bitcoin Core accepted the unfinished adaptor witness")
    try:
        rpc.call("generateblock", miner, [signed["invalid_tx"], child], False)
    except RegtestError as error:
        require(str(error).startswith("generateblock: RPC error "), "Unexpected block-validation refusal")
    else:
        raise RegtestError("The unfinished adaptor witness passed Bitcoin block consensus checks")

    with adaptor_cli(executable) as observer:
        check = {"point": point, "presig": presig, "spend": spend}
        require(observer("verify", **check) == {"verified": True}, "The selected adaptor signature did not verify")
        changed_address = rpc.call("getnewaddress", "", "bech32m", wallet="recipient")
        changed = unsigned_spend(rpc, outpoint, changed_address, funding)
        observer("verify", **{**check, "spend": changed}, error="invalid_presignature")

        if scenario == "refund":
            rpc.call("generatetoaddress", REFUND_DELAY - 2, miner)
            require(not mempool_result(rpc, refund)["allowed"], "Expected CSV refund refusal before maturity")
            rpc.call("generatetoaddress", 1, miner)
            require_refusal(lambda: require_open_window(rpc, withdrawal, funding), "The release window has closed")
            counterparty("abort")
            counterparty("adapt", pubnonce=selected_nonce, error="unavailable_presignature")
            require(mempool_result(rpc, refund)["allowed"], "Expected the original depositor's CSV refund")
            refund_id = rpc.call("sendrawtransaction", refund)
            refund_hash, = rpc.call("generatetoaddress", 1, miner)
            mined = rpc.call("getblock", refund_hash)
            require(refund_id in mined["tx"] and parent not in mined["tx"] and
                    mined["height"] == funding.height + REFUND_DELAY,
                    "The original CSV refund did not confirm at maturity")
            returned = rpc.call("gettxout", refund_id, 0, False)
            require(returned["value"] * COIN == VAULT_SATS - 1_500 and
                    returned["scriptPubKey"]["address"] == depositor,
                    "The confirmed refund differs from the depositor's payout")
            return {"status": "refunded", "height": mined["height"]}

        # The private test harness closes the disclosure window before completion.
        # An observer with the final signature can extract from public mempool data.
        budget = DisclosureBudget(bitcoin_inclusion_blocks=1, payout_confirmations=1,
                                  bitcoin_wait_seconds=20, zenon_claim_seconds=10, bitcoin_block_seconds=5)
        require_disclosure_window(rpc, withdrawal, funding, approved_lock=lock,
                                  observe_lock=lambda _: lock, budget=budget)
        raw = counterparty("adapt", pubnonce=selected_nonce)["tx"]
        require_open_window(rpc, withdrawal, funding)
        package = submit_release_package(rpc, raw, child, child_fee)
        require(package == {parent, child_id}, "The private mempool package differs from the expected payout")
        previous_block = rpc.call("getbestblockhash")
        try:
            confirmed_witness(rpc, block=previous_block, txid=parent, funding=funding, child=child_id)
        except RegtestError:
            pass
        else:
            raise RegtestError("A mempool-only spend was accepted by the confirmation reader")
        block, = rpc.call("generatetoaddress", 1, miner)
        confirmed, height = confirmed_witness(rpc, block=block, txid=parent, funding=funding, child=child_id)
        require_confirmed_payout(rpc, parent, recipient_script, VAULT_SATS)
        wrong_point = depositor_key[2:] if depositor_key[2:] != point else counterparty_key[2:]
        observer("extract", **{**check, "point": wrong_point}, confirmed_tx=confirmed, error="invalid_presignature")
        extracted = observer("extract", **check, confirmed_tx=confirmed)["secret"]
        require(len(bytes.fromhex(extracted)) == 32, "Expected a 32-byte scalar from the confirmed witness")
        wtxid = rpc.call("decoderawtransaction", confirmed)["hash"]
        outcome = {"status": "confirmed", "height": height, "block": block, "txid": parent,
                   "wtxid": wtxid, "secret": extracted, "odd_nonce": signed["odd_nonce"]}
        if scenario == "reorg_after_disclosure":
            return reconfirm_after_disclosure(
                rpc, outcome=outcome, raw=confirmed, child_id=child_id, funding=funding,
                recipient=recipient_script, refund=refund, sponsor=sponsor, relayer=relayer, backup=backup,
            )
        return outcome


def serve(executable, bitcoind, datadir, scenario):
    depositor_state = datadir / "depositor-state"
    counterparty_state = datadir / "counterparty-state"
    bitcoin_data = datadir / "bitcoin"
    for directory in (depositor_state, counterparty_state, bitcoin_data):
        directory.mkdir(mode=0o700)
    with counterparty_party(executable, counterparty_state) as counterparty:
        point = counterparty("new_secret")["point"]
        # The depositor's connection cannot make the requests that only the counterparty may make.
        for op in ("new_secret", "adapt", "abort"):
            counterparty.peer(op, error="not_offered_to_peer")
        print(json.dumps({"point": point}), flush=True)
        line = sys.stdin.readline(8_193)
        require(0 < len(line) <= 8_192 and line.endswith("\n"), "Missing confirmed Zenon lock observation")
        request = json.loads(line)
        require(request.pop("point") == point, "The confirmed Zenon PTLC uses a different point")
        lock = ZenonLockObservation(**request)
        require(lock.chain_id == 1777 and lock.expiry is not None, "Expected an open isolated Zenon lock")
        with start_regtest(bitcoind, bitcoin_data) as rpc:
            outcome = run_bitcoin(rpc, counterparty, executable, depositor_state, counterparty_state,
                                  point, lock, scenario)
        print(json.dumps(outcome), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("bitcoind", type=Path)
    parser.add_argument("datadir", type=Path)
    parser.add_argument("scenario", choices=("even", "odd", "refund", "reorg_after_disclosure"))
    args = parser.parse_args()
    try:
        serve(args.cli, args.bitcoind, args.datadir, args.scenario)
    except (RegtestError, OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as error:
        detail = str(error) if isinstance(error, RegtestError) else type(error).__name__
        parser.exit(1, f"Lane A Bitcoin fixture failed: {detail}\n")


if __name__ == "__main__":
    main()
