"""Record the BIP141 commitment of the three-transaction Praxis regtest block."""

from hashlib import sha256
from struct import pack

from regtest import COIN, require

from .proofs import digest32


PRAXIS_REWARD_DESCRIPTOR = "raw(51)"
WITNESS_COMMITMENT_PREFIX = bytes.fromhex("6a24aa21a9ed")


def _hash256(data):
    return sha256(sha256(data).digest()).digest()


def _three_leaf_root(first, second, third):
    return _hash256(_hash256(first + second) + _hash256(third + third))


def _regtest_coinbase(height, reward, commitment):
    require(type(height) is int and 0 < height < 1 << 31 and
            type(reward) is int and 0 <= reward <= 21_000_000 * COIN,
            "The Praxis coinbase height or reward differs")
    # Bitcoin Core 32.1's regtest block assembler uses the BIP34 height,
    # maximum nonfinal sequence and a lock time of height minus one.
    if height <= 16:
        script = bytes((0x50 + height, 0))
    else:
        number = height.to_bytes((height.bit_length() + 8) // 8, "little")
        script = bytes((len(number),)) + number
    coinbase_input = bytes(32) + pack("<I", 0xffffffff) + bytes((len(script),)) + script + pack("<I", 0xfffffffe)
    reward_output = pack("<Q", reward) + b"\x01\x51"
    commitment_output = pack("<Q", 0) + bytes((len(commitment),)) + commitment
    return pack("<I", 2) + b"\x01" + coinbase_input + b"\x02" + reward_output + commitment_output + pack("<I", height - 1)


def verify_witness_block(bitcoin):
    wtxid = digest32(bitcoin["wtxid"])[::-1]
    require(wtxid == sha256(digest32(bitcoin["signedBytesSha256"])).digest(),
            "The confirmed witness ID differs from the signed payout commitment")
    proof = bitcoin["witnessBlock"]
    raw_header = proof["header"]
    require(len(raw_header) == 160, "Expected an 80-byte Praxis regtest header")
    header = bytes.fromhex(raw_header)
    require(header.hex() == raw_header and _hash256(header)[::-1] == digest32(bitcoin["block"]),
            "The Praxis witness header differs from the recorded block")
    sponsor_wtxid = digest32(proof["sponsorWtxid"])[::-1]
    root = _three_leaf_root(bytes(32), wtxid, sponsor_wtxid)
    commitment = WITNESS_COMMITMENT_PREFIX + _hash256(root + bytes(32))
    coinbase = _regtest_coinbase(bitcoin["height"], proof["coinbaseRewardSats"], commitment)
    tx_root = _three_leaf_root(_hash256(coinbase), digest32(bitcoin["txid"])[::-1], digest32(bitcoin["sponsorTxid"])[::-1])
    require(tx_root == header[36:68], "The Praxis witness commitment differs from the block transaction root")


def capture_witness_block(rpc, bitcoin):
    block = rpc.call("getblock", bitcoin["block"], 2)
    require(block["hash"] == bitcoin["block"] and block["confirmations"] == bitcoin["confirmations"] and
            block["height"] == bitcoin["height"] and
            len(block["tx"]) == 3, "Expected the confirmed three-transaction Praxis block")
    coinbase, payout, sponsor = block["tx"]
    require(payout["txid"] == bitcoin["txid"] and sponsor["txid"] == bitcoin["sponsorTxid"] and
            len(coinbase["vout"]) == 2 and coinbase["vout"][0]["scriptPubKey"]["hex"] == "51",
            "The Praxis block differs from the selected package and regtest coinbase")
    satoshis = coinbase["vout"][0]["value"] * COIN
    require(satoshis == int(satoshis), "The Praxis coinbase reward must be in whole satoshis")
    proof = {
        "wtxid": payout["hash"],
        "witnessBlock": {
            "header": rpc.call("getblockheader", bitcoin["block"], False),
            "coinbaseRewardSats": int(satoshis),
            "sponsorWtxid": sponsor["hash"],
        },
    }
    verify_witness_block({**bitcoin, **proof})
    return proof
