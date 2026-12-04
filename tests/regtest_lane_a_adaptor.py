"""Drive the isolated Bitcoin leg of the Lane A adaptor qualification."""

import argparse
from contextlib import contextmanager
import json
from pathlib import Path
import subprocess
import sys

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
    install_vault_descriptor,
    require_confirmed_payout,
    require_open_window,
    sign_refund,
    sign_sponsor,
)
from tests.regtest_lane_a_timing import require_refusal
from vault_evidence.lane_a_timing import DisclosureBudget, ZenonLockObservation, require_disclosure_window


@contextmanager
def adaptor_cli(executable):
    with subprocess.Popen([str(executable)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, text=True) as process:
        def invoke(op, *, error=None, **fields):
            request = json.dumps({"op": op, **fields}, separators=(",", ":"))
            require(len(request) < 8_192, "Oversize adaptor request")
            process.stdin.write(request + "\n")
            process.stdin.flush()
            response = process.stdout.readline(8_193)
            require(0 < len(response) <= 8_192 and response.endswith("\n"), "Invalid adaptor response")
            response = json.loads(response)
            if error:
                require(response == {"error": error}, f"Expected adaptor refusal: {error}")
            else:
                require(set(response) == {"result"}, f"Adaptor operation failed: {response.get('error', op)}")
                return response["result"]

        try:
            yield invoke
        finally:
            process.stdin.close()
            try:
                status = process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                raise RegtestError("Adaptor CLI did not stop")
            require(status == 0, "Adaptor CLI exited unsuccessfully")


def fund_fixture(rpc, keys):
    create_vault_wallets(rpc)
    miner = rpc.call("getnewaddress", "", "bech32", wallet="miner")
    depositor = rpc.call("getnewaddress", "", "bech32", wallet="depositor")
    recipient = rpc.call("getnewaddress", "", "bech32m", wallet="recipient")
    relayer = rpc.call("getnewaddress", "", "bech32m", wallet="relayer")
    vault = install_vault_descriptor(rpc, keys)
    rpc.call("generatetoaddress", 103, miner)
    coin = fund_vault(rpc, depositor, amount_sats=VAULT_SATS + 25_000, wallet="miner")
    sponsor = fund_vault(rpc, relayer, amount_sats=SPONSOR_SATS, wallet="miner")
    rpc.call("generatetoaddress", 1, miner)
    outpoint = fund_depositor_vault(rpc, coin, vault, VAULT_SATS)
    block, = rpc.call("generatetoaddress", 1, miner)
    funding = FundingBlock(rpc.call("getblockcount"), block, rpc.call("validateaddress", vault)["scriptPubKey"])
    return outpoint, sponsor, funding, miner, depositor, recipient, relayer


def unsigned_spend(rpc, outpoint, recipient, funding):
    anchor = rpc.call("decodescript", P2A_SCRIPT)["address"]
    inputs = [{**outpoint, "sequence": RELEASE_SEQUENCE}]
    outputs = [{recipient: bitcoin_amount(VAULT_SATS)}, {anchor: 0}]
    raw = rpc.call("createrawtransaction", inputs, outputs, 0, True, 3)
    return {"unsigned_tx": raw, "vault_script": funding.vault_script, "vault_sats": VAULT_SATS}


def merkle_root_for(rpc, spend):
    psbt = rpc.call("converttopsbt", spend["unsigned_tx"], False, False)
    psbt = rpc.call("walletprocesspsbt", psbt, False, "DEFAULT", True, False, wallet="depositor-refund")["psbt"]
    signed_input, = rpc.call("decodepsbt", psbt)["inputs"]
    root = signed_input.get("taproot_merkle_root")
    require(isinstance(root, str) and len(bytes.fromhex(root)) == 32, "Expected the CSV tapscript Merkle root")
    return root


def begin_with_parity(owner, request, odd):
    for _ in range(64):
        ticket = owner("begin", **request)["ticket"]
        presigned = owner("presign", ticket=ticket)
        if presigned["odd_nonce"] == odd:
            owner("presign", ticket=ticket, error="stale_nonce_session")
            return ticket, presigned
        owner("discard", ticket=ticket)
    raise RegtestError("No fresh nonce matched the requested parity")


def verify_restart(executable, request):
    with adaptor_cli(executable) as previous:
        abandoned = previous("begin", **request)
    with adaptor_cli(executable) as restarted:
        restarted("presign", ticket=abandoned["ticket"], error="stale_nonce_session")
        fresh = restarted("begin", **request)
        restarted("presign", ticket=abandoned["ticket"], error="stale_nonce_session")
        require(set(abandoned["pubnonces"]).isdisjoint(fresh["pubnonces"]),
                "The restarted signer reused a public nonce")


def confirmed_witness(rpc, *, block, txid, funding, child):
    record = rpc.call("getblock", block, 1)
    require(record["confirmations"] == 1 and record["height"] < funding.height + REFUND_DELAY and
            rpc.call("getblockhash", record["height"]) == block and {txid, child} <= set(record["tx"]),
            "Expected the payout and sponsor on the current pre-CSV branch")
    return rpc.call("getrawtransaction", txid, False, block), record["height"]


def run_bitcoin(rpc, owner, executable, point, lock, scenario):
    keys = tuple(synthetic_wif() for _ in range(3))
    outpoint, sponsor, funding, miner, depositor, recipient, relayer = fund_fixture(rpc, keys)
    recipient_script = rpc.call("validateaddress", recipient)["scriptPubKey"]
    withdrawal = Withdrawal("zenon:1777", "lane-a", lock.ptlc_id, **outpoint, amount_sats=VAULT_SATS,
                            recipient_script_pubkey=recipient_script)
    spend = unsigned_spend(rpc, outpoint, recipient, funding)
    reversed_signers = sorted(keys[:2], key=lambda wif: public_key(rpc, wif), reverse=True)
    request = {"signers": reversed_signers, "merkle_root": merkle_root_for(rpc, spend), "point": point, "spend": spend}
    if scenario == "even":
        verify_restart(executable, request)
    ticket, signed = begin_with_parity(owner, request, scenario == "odd")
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
            owner("abort")
            owner("adapt", ticket=ticket, error="unavailable_presignature")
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
                                  bitcoin_wait_seconds=20, zenon_claim_seconds=10)
        require_disclosure_window(rpc, withdrawal, funding, approved_lock=lock,
                                  observe_lock=lambda _: lock, budget=budget)
        raw = owner("adapt", ticket=ticket)["tx"]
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
        with adaptor_cli(executable) as other:
            wrong_point = other("new_secret")["point"]
        observer("extract", **{**check, "point": wrong_point}, confirmed_tx=confirmed, error="invalid_presignature")
        extracted = observer("extract", **check, confirmed_tx=confirmed)["secret"]
        require(len(bytes.fromhex(extracted)) == 32, "Expected a 32-byte scalar from the confirmed witness")
        wtxid = rpc.call("decoderawtransaction", confirmed)["hash"]
        return {"status":"confirmed", "height":height, "block":block, "txid":parent,
                "wtxid":wtxid, "secret":extracted, "odd_nonce":signed["odd_nonce"]}


def serve(executable, bitcoind, datadir, scenario):
    with adaptor_cli(executable) as owner:
        point = owner("new_secret")["point"]
        print(json.dumps({"point": point}), flush=True)
        line = sys.stdin.readline(8_193)
        require(0 < len(line) <= 8_192 and line.endswith("\n"), "Missing confirmed Zenon lock observation")
        request = json.loads(line)
        require(request.pop("point") == point, "The confirmed Zenon PTLC uses a different point")
        lock = ZenonLockObservation(**request)
        require(lock.chain_id == 1777 and lock.expiry is not None, "Expected an open isolated Zenon lock")
        with start_regtest(bitcoind, datadir) as rpc:
            outcome = run_bitcoin(rpc, owner, executable, point, lock, scenario)
        print(json.dumps(outcome), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("bitcoind", type=Path)
    parser.add_argument("datadir", type=Path)
    parser.add_argument("scenario", choices=("even", "odd", "refund"))
    args = parser.parse_args()
    try:
        serve(args.cli, args.bitcoind, args.datadir, args.scenario)
    except (RegtestError, OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as error:
        detail = str(error) if isinstance(error, RegtestError) else type(error).__name__
        parser.exit(1, f"Lane A Bitcoin fixture failed: {detail}\n")


if __name__ == "__main__":
    main()
