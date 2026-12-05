"""Mine the proposed full-digest checkpoint on the private regtest chain."""

import argparse
from dataclasses import replace
from pathlib import Path

from regtest import RegtestError, bitcoin_amount, require, start_regtest
from tests.test_phase_a_anchor import ANCHOR, EXPECTED_PAYLOAD
from vault_evidence.proofs import write_private
from withdrawal_authorization import REGTEST_GENESIS


def require_checkpoint(rpc, anchor, txid, block_hash, proof):
    require(rpc.call("getblockhash", 0) == REGTEST_GENESIS, "Expected the regtest Bitcoin genesis")
    header = rpc.call("getblockheader", block_hash)
    require(header["confirmations"] >= 2 and rpc.call("getblockhash", header["height"]) == block_hash,
            "Expected two confirmations on the active Bitcoin chain")
    require(rpc.call("verifytxoutproof", proof) == [txid], "The Bitcoin proof must include the checkpoint transaction")
    transaction = rpc.call("getrawtransaction", txid, True, block_hash)
    require(transaction["txid"] == txid and transaction["blockhash"] == block_hash,
            "The checkpoint transaction must match the selected Bitcoin block")
    outputs = [output for output in transaction["vout"] if output["scriptPubKey"]["type"] == "nulldata"]
    require(len(outputs) == 1 and outputs[0]["value"] == 0 and
            outputs[0]["scriptPubKey"]["hex"] == anchor.op_return_script().hex(),
            "The committed script differs from the expected checkpoint")


def require_refusal(call, reason):
    try:
        call()
    except RegtestError as exc:
        require(str(exc) == reason, f"Expected checkpoint refusal for {reason!r}")
    else:
        raise RegtestError(f"Expected checkpoint refusal for {reason!r}")


def write_headers(rpc, path, first, last):
    require(0 <= first <= last < 256, "Unexpected regtest header range")
    headers = []
    for height in range(first, last + 1):
        block_hash = rpc.call("getblockhash", height)
        raw = bytes.fromhex(rpc.call("getblockheader", block_hash, False))
        require(len(raw) == 80, "Expected a serialized Bitcoin header")
        headers.append(raw)
    write_private(path, b"".join(headers))


def run_controls(rpc, evidence=None, stage2_script=None):
    rpc.call("createwallet", "miner")
    miner = rpc.call("getnewaddress", "", "bech32", wallet="miner")
    rpc.call("generatetoaddress", 101, miner)
    outputs = [{"data": EXPECTED_PAYLOAD.hex()}]
    burial = 1
    if stage2_script is not None:
        decoded = rpc.call("decodescript", stage2_script)
        require(decoded["type"] == "witness_v1_taproot", "Expected a Stage 2 Taproot script")
        outputs.append({decoded["address"]: bitcoin_amount(100_000)})
        burial = 6
    raw = rpc.call("createrawtransaction", [], outputs)
    funded = rpc.call("fundrawtransaction", raw, {"fee_rate": 2}, wallet="miner")
    signed = rpc.call("signrawtransactionwithwallet", funded["hex"], wallet="miner")
    require(signed["complete"], "Bitcoin Core must sign the checkpoint fixture")
    txid = rpc.call("sendrawtransaction", signed["hex"])
    block_hash, = rpc.call("generatetoaddress", 1, miner)
    height = rpc.call("getblockcount")
    proof = rpc.call("gettxoutproof", [txid], block_hash)

    require_refusal(lambda: require_checkpoint(rpc, ANCHOR, txid, block_hash, proof),
                    "Expected two confirmations on the active Bitcoin chain")
    rpc.call("generatetoaddress", 1, miner)
    require_checkpoint(rpc, ANCHOR, txid, block_hash, proof)
    print(f"PASS: 48-byte checkpoint and exact transaction proof at block {height} with two confirmations", flush=True)
    if burial > 1:
        rpc.call("generatetoaddress", burial - 1, miner)
    if evidence is not None:
        write_headers(rpc, evidence / "prefix.headers", 0, height - 1)
        write_headers(rpc, evidence / "original.headers", height, rpc.call("getblockcount"))
        write_private(evidence / "original.proof", bytes.fromhex(proof))
        write_private(evidence / "anchor.tx", bytes.fromhex(signed["hex"]))

    for anchor in (
        replace(ANCHOR, chain_id=ANCHOR.chain_id + 1),
        replace(ANCHOR, state_root=ANCHOR.state_root[:-1] + b"\xff"),
        replace(ANCHOR, qc_hash=ANCHOR.qc_hash[:-1] + b"\xff"),
    ):
        require_refusal(lambda: require_checkpoint(rpc, anchor, txid, block_hash, proof),
                        "The committed script differs from the expected checkpoint")
    print("PASS: the included checkpoint refused a different source chain and changed full state and QC hashes", flush=True)

    rpc.call("invalidateblock", block_hash)
    require_refusal(lambda: rpc.call("verifytxoutproof", proof), "verifytxoutproof: RPC error -5")
    replacement_miner = rpc.call("getnewaddress", "", "bech32", wallet="miner")
    replacement = rpc.call("generateblock", replacement_miner, [signed["hex"]])["hash"]
    require(replacement != block_hash and rpc.call("getblockcount") == height,
            "The checkpoint must be remined at the same height in a new block")
    rpc.call("generatetoaddress", burial + 1, miner)
    replacement_proof = rpc.call("gettxoutproof", [txid], replacement)
    require_checkpoint(rpc, ANCHOR, txid, replacement, replacement_proof)
    require_refusal(lambda: rpc.call("verifytxoutproof", proof), "verifytxoutproof: RPC error -5")
    if evidence is not None:
        write_headers(rpc, evidence / "replacement.headers", height, rpc.call("getblockcount"))
        write_private(evidence / "replacement.proof", bytes.fromhex(replacement_proof))
    print("PASS: reconfirmation required the new block's proof and the original proof remained invalid", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("datadir", type=Path)
    parser.add_argument("bitcoind", type=Path)
    parser.add_argument("--spv-evidence", type=Path)
    parser.add_argument("--stage-2-script")
    args = parser.parse_args()
    with start_regtest(args.bitcoind, args.datadir) as rpc:
        run_controls(rpc, args.spv_evidence, args.stage_2_script)


if __name__ == "__main__":
    main()
