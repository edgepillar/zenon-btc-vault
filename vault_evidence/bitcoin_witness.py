"""Record funding inclusion and payout witness commitments for Taproot regtest.

Adapted from the frozen witness reader at c735e313f08854c14b393a3e3be4f584f6209bd6.
"""

from hashlib import sha256
from struct import pack

from regtest import COIN, require
from regtest_taproot import REFUND_DELAY

from .proofs import digest32


WITNESS_COMMITMENT_PREFIX = bytes.fromhex("6a24aa21a9ed")
REGTEST_BITS = pack("<I", 0x207fffff)
REGTEST_TARGET = 0x7fffff << (8 * (0x20 - 3))


def _hash256(data):
    return sha256(sha256(data).digest()).digest()


def _three_leaf_root(first, second, third):
    return _hash256(_hash256(first + second) + _hash256(third + third))


def _regtest_coinbase(height, reward, script_hex, commitment):
    require(type(height) is int and 0 < height < 1 << 31 and
            type(reward) is int and 0 <= reward <= 21_000_000 * COIN,
            "The regtest coinbase height or reward differs")
    require(isinstance(script_hex, str) and len(script_hex) == 44,
            "Expected a P2WPKH regtest miner script")
    reward_script = bytes.fromhex(script_hex)
    require(reward_script.hex() == script_hex and reward_script[:2] == b"\x00\x14",
            "Expected a P2WPKH regtest miner script")
    # Bitcoin Core 32.1's regtest block assembler uses the BIP34 height,
    # maximum nonfinal sequence and a lock time of height minus one.
    if height <= 16:
        script = bytes((0x50 + height, 0))
    else:
        number = height.to_bytes((height.bit_length() + 8) // 8, "little")
        script = bytes((len(number),)) + number
    coinbase_input = bytes(32) + pack("<I", 0xffffffff) + bytes((len(script),)) + script + pack("<I", 0xfffffffe)
    reward_output = pack("<Q", reward) + bytes((len(reward_script),)) + reward_script
    commitment_output = pack("<Q", 0) + bytes((len(commitment),)) + commitment
    return pack("<I", 2) + b"\x01" + coinbase_input + b"\x02" + reward_output + commitment_output + pack("<I", height - 1)


def _witness_window(bitcoin, pre_proof_height):
    funding_height, height = bitcoin["fundingHeight"], bitcoin["height"]
    require(type(funding_height) is int and type(height) is int and type(pre_proof_height) is int and
            0 < funding_height < pre_proof_height < height < funding_height + REFUND_DELAY,
            "The Bitcoin header ancestry is outside the registered release window")
    return funding_height, height


def _verified_header(raw_header):
    require(isinstance(raw_header, str) and len(raw_header) == 160, "Expected an 80-byte regtest header")
    header = bytes.fromhex(raw_header)
    require(header.hex() == raw_header, "Expected a canonical regtest header")
    block_hash = _hash256(header)
    require(header[72:76] == REGTEST_BITS and int.from_bytes(block_hash, "little") <= REGTEST_TARGET,
            "The witness header has invalid regtest proof of work")
    return header, block_hash


def _verify_witness_headers(bitcoin, proof, pre_proof_height, pre_proof_block):
    funding_height, height = _witness_window(bitcoin, pre_proof_height)
    preceding = proof["precedingHeaders"]
    require(isinstance(preceding, list) and len(preceding) == height - funding_height - 1,
            "The witness header count differs from the registered release window")
    previous = digest32(bitcoin["fundingTip"])[::-1]
    hashes = []
    for raw_header in (*preceding, proof["header"]):
        header, block_hash = _verified_header(raw_header)
        require(header[4:36] == previous,
                "The witness headers do not extend the recorded funding block")
        previous = block_hash
        hashes.append(previous[::-1])
    require(hashes[pre_proof_height - funding_height - 1] == digest32(pre_proof_block),
            "The witness headers differ from the pre-proof checkpoint")
    require(hashes[-1] == digest32(bitcoin["block"]), "The witness header differs from the recorded block")
    return header


def _verify_funding_block(bitcoin, proof):
    header, block_hash = _verified_header(proof["header"])
    require(block_hash[::-1] == digest32(bitcoin["fundingTip"]),
            "The funding header differs from the registered funding block")
    # The isolated registration mines a coinbase followed by the vault deposit.
    coinbase = digest32(proof["coinbaseTxid"])[::-1]
    vault = digest32(bitcoin["vaultTxid"])[::-1]
    require(coinbase != vault and _hash256(coinbase + vault) == header[36:68],
            "The funding block does not commit to the registered vault transaction")


def verify_witness_block(bitcoin, *, pre_proof_height, pre_proof_block):
    wtxid = digest32(bitcoin["wtxid"])[::-1]
    require(wtxid == sha256(digest32(bitcoin["signedBytesSha256"])).digest(),
            "The confirmed witness ID differs from the signed payout commitment")
    proof = bitcoin["witnessBlock"]
    header = _verify_witness_headers(bitcoin, proof, pre_proof_height, pre_proof_block)
    _verify_funding_block(bitcoin, proof["fundingProof"])
    sponsor_wtxid = digest32(proof["sponsorWtxid"])[::-1]
    root = _three_leaf_root(bytes(32), wtxid, sponsor_wtxid)
    commitment = WITNESS_COMMITMENT_PREFIX + _hash256(root + bytes(32))
    coinbase = _regtest_coinbase(bitcoin["height"], proof["coinbaseRewardSats"], proof["coinbaseScript"], commitment)
    tx_root = _three_leaf_root(_hash256(coinbase), digest32(bitcoin["txid"])[::-1], digest32(bitcoin["sponsorTxid"])[::-1])
    require(tx_root == header[36:68], "The witness commitment differs from the block transaction root")


def capture_witness_block(rpc, bitcoin, *, pre_proof_height, pre_proof_block):
    funding_height, height = _witness_window(bitcoin, pre_proof_height)
    funding = rpc.call("getblock", bitcoin["fundingTip"], 1)
    require(funding["hash"] == bitcoin["fundingTip"] and funding["height"] == funding_height and
            funding["confirmations"] == height - funding_height + bitcoin["confirmations"] and
            len(funding["tx"]) == 2 and funding["tx"][1] == bitcoin["vaultTxid"],
            "Expected the confirmed two-transaction regtest funding block")
    block = rpc.call("getblock", bitcoin["block"], 2)
    require(block["hash"] == bitcoin["block"] and block["confirmations"] == bitcoin["confirmations"] and
            block["height"] == bitcoin["height"] and
            len(block["tx"]) == 3, "Expected the confirmed three-transaction regtest block")
    coinbase, payout, sponsor = block["tx"]
    require(payout["txid"] == bitcoin["txid"] and sponsor["txid"] == bitcoin["sponsorTxid"] and
            len(coinbase["vout"]) == 2,
            "The block differs from the selected package and regtest coinbase")
    satoshis = coinbase["vout"][0]["value"] * COIN
    require(satoshis == int(satoshis), "The regtest coinbase reward must be in whole satoshis")
    preceding = []
    for block_height in range(funding_height + 1, height):
        block_hash = rpc.call("getblockhash", block_height)
        preceding.append(rpc.call("getblockheader", block_hash, False))
    proof = {
        "wtxid": payout["hash"],
        "witnessBlock": {
            "fundingProof": {
                "header": rpc.call("getblockheader", bitcoin["fundingTip"], False),
                "coinbaseTxid": funding["tx"][0],
            },
            "precedingHeaders": preceding,
            "header": rpc.call("getblockheader", bitcoin["block"], False),
            "coinbaseRewardSats": int(satoshis),
            "coinbaseScript": coinbase["vout"][0]["scriptPubKey"]["hex"],
            "sponsorWtxid": sponsor["hash"],
        },
    }
    verify_witness_block({**bitcoin, **proof}, pre_proof_height=pre_proof_height, pre_proof_block=pre_proof_block)
    return proof
