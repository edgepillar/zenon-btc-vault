"""Mine the SPV vault's test chain on Bitcoin Core regtest.

The chain carries a vault funding transaction, the depositor's CSV refund of
it, and a heavier branch that drops the refund's block and reconfirms the
same refund one block later. Keys, signatures and block times are fixed, so
Bitcoin Core mines the same blocks on every run, and CI compares them with
the committed copy that the Rust verifier and contract tests read.

The vault and refund match `vault-spv/tests/common/mod.rs`: the same keys,
the same CSV leaf, and BIP 340 signatures without auxiliary randomness, as
libsecp256k1 makes them. The Rust tests check that they are byte-identical.

The `main` and `fork` commands mine the same two branches, one at a time, on
a running node and for another chain ID and depositor. The devnet run of the
vault mines them between its contract calls, and `extend` mines further
blocks on the fork. With another depositor they also mine a second output of
the vault, one block after the first, and its refund, which only the fork
confirms. `private` stands in for a miner's private branch above a height,
and `public` makes the public chain active and heavier again. `fund` mines
another funding of the first vault on the fork, and `payout` the payment to its
recipient, which the cooperative key signs.
"""

import argparse
import hashlib
import json
from pathlib import Path

from regtest import CURVE_ORDER, BitcoinRPC, require, start_regtest
from vault_evidence.proofs import write_private
from withdrawal_authorization import REGTEST_GENESIS


FIELD = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
GENERATOR = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)

GENESIS_TIME = 1_296_688_602
SUBSIDY_SATS = 50 * 100_000_000
CSV_DELAY = 6
VAULT_SATS = 1_250_000
FUNDING_FEE_SATS = 10_000
REFUND_FEE_SATS = 1_000
# Block 1's coinbase matures at height 101, so the funding confirms at 102.
FUNDING_HEIGHT = 102
REFUND_HEIGHT = FUNDING_HEIGHT + CSV_DELAY
MAIN_TIP = REFUND_HEIGHT + 6
# Long enough for a checkpoint advance past the reconfirmed refund.
FORK_TIP = 120

REFUND_SECRET = int.from_bytes(b"\x11" * 32, "big")
# Stands in for the cooperative MuSig2 key of the release path.
COOPERATIVE_SECRET = int.from_bytes(b"\x22" * 32, "big")
# The miner pays itself to P2WSH(OP_TRUE), so funding needs no signature.
MINER_SCRIPT = b"\x00\x20" + hashlib.sha256(b"\x51").digest()

# The admission terms of the contract tests: the harness chain ID, account
# 0xA1 as the depositor, ZNN, and the recipient program.
CHAIN_ID = bytes.fromhex("2ec4956003e8ee66d5b7776357eedc548c1410231e64cf072db91a46aa667ab9")
DEPOSITOR = b"\x00" + b"\xa1" * 19
ZNN = bytes(22) + bytes.fromhex("14e66318c6318c6318c6")
RECIPIENT = b"\x42" * 32
# The contract tests deploy every contract from the depositor's account at
# input 20, and the executor hashes the deployer, that index and the chain
# ID into the contract ID.
CONTRACT_ID = hashlib.sha3_256(DEPOSITOR + (20).to_bytes(8, "big") + CHAIN_ID).digest()


def point_add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0] and (a[1] + b[1]) % FIELD == 0:
        return None
    if a == b:
        slope = 3 * a[0] * a[0] * pow(2 * a[1], FIELD - 2, FIELD)
    else:
        slope = (b[1] - a[1]) * pow(b[0] - a[0], FIELD - 2, FIELD)
    slope %= FIELD
    x = (slope * slope - a[0] - b[0]) % FIELD
    return x, (slope * (a[0] - x) - a[1]) % FIELD


def point_mul(scalar, point=GENERATOR):
    result = None
    while scalar:
        if scalar & 1:
            result = point_add(result, point)
        point = point_add(point, point)
        scalar >>= 1
    return result


def lift_x(x):
    square = (pow(x, 3, FIELD) + 7) % FIELD
    y = pow(square, (FIELD + 1) // 4, FIELD)
    require(y * y % FIELD == square, "Expected a point on secp256k1")
    return x, y if y % 2 == 0 else FIELD - y


def xonly(point):
    return point[0].to_bytes(32, "big")


def tagged(tag, data):
    prefix = hashlib.sha256(tag.encode("ascii")).digest()
    return hashlib.sha256(prefix + prefix + data).digest()


def taproot_output(internal, merkle_root=b""):
    tweak = int.from_bytes(tagged("TapTweak", xonly(internal) + merkle_root), "big")
    require(tweak < CURVE_ORDER, "Expected a Taproot tweak below the curve order")
    return point_add(lift_x(internal[0]), point_mul(tweak))


def sign_schnorr(secret, message):
    """BIP 340 with 32 zero bytes of auxiliary randomness, which is what
    libsecp256k1 uses when the signer passes none."""
    public = point_mul(secret)
    if public[1] % 2:
        secret = CURVE_ORDER - secret
    mask = tagged("BIP0340/aux", bytes(32))
    masked = bytes(a ^ b for a, b in zip(secret.to_bytes(32, "big"), mask))
    nonce = int.from_bytes(tagged("BIP0340/nonce", masked + xonly(public) + message), "big") % CURVE_ORDER
    require(nonce != 0, "Expected a nonzero BIP 340 nonce")
    commitment = point_mul(nonce)
    if commitment[1] % 2:
        nonce = CURVE_ORDER - nonce
    challenge = tagged("BIP0340/challenge", xonly(commitment) + xonly(public) + message)
    scalar = (nonce + int.from_bytes(challenge, "big") % CURVE_ORDER * secret) % CURVE_ORDER
    return xonly(commitment) + scalar.to_bytes(32, "big")


def var_bytes(data):
    require(len(data) < 0xFD, "Expected a one-byte length")
    return bytes([len(data)]) + data


def sha256d(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


class Transaction:
    """A version 2 transaction without a lock time. Each input is
    (previous txid, vout, sequence, witness items); each output is
    (value, script)."""

    def __init__(self, inputs, outputs):
        self.inputs = inputs
        self.outputs = outputs

    def outputs_bytes(self):
        return b"".join(value.to_bytes(8, "little") + var_bytes(script) for value, script in self.outputs)

    def serialize(self, witness=True):
        body = bytes([len(self.inputs)])
        for txid, vout, sequence, _ in self.inputs:
            body += txid + vout.to_bytes(4, "little") + var_bytes(b"") + sequence.to_bytes(4, "little")
        body += bytes([len(self.outputs)]) + self.outputs_bytes()
        version, lock_time = (2).to_bytes(4, "little"), bytes(4)
        if not witness:
            return version + body + lock_time
        witnesses = b"".join(
            bytes([len(items)]) + b"".join(var_bytes(item) for item in items)
            for *_, items in self.inputs
        )
        return version + b"\x00\x01" + body + witnesses + lock_time

    def txid(self):
        return sha256d(self.serialize(witness=False))


class Vault:
    """The Taproot vault: the cooperative key path and the depositor's CSV leaf.
    Its admission commitment binds `chain_id`, `contract_id` and `depositor`."""

    def __init__(self, chain_id=CHAIN_ID, depositor=DEPOSITOR, contract_id=CONTRACT_ID):
        require(len(chain_id) == 32 and len(contract_id) == 32 and len(depositor) == 20,
                "Expected a 32-byte chain ID and contract ID and a 20-byte depositor")
        self.chain_id = chain_id
        self.contract_id = contract_id
        self.depositor = depositor
        self.refund_key = xonly(point_mul(REFUND_SECRET))
        self.internal = point_mul(COOPERATIVE_SECRET)
        self.leaf = b"\x20" + self.refund_key + bytes([0xAD, 0x50 + CSV_DELAY, 0xB2])
        self.leaf_hash = tagged("TapLeaf", b"\xc0" + var_bytes(self.leaf))
        output = taproot_output(self.internal, self.leaf_hash)
        self.output_key = xonly(output)
        self.control = bytes([0xC0 | output[1] % 2]) + xonly(self.internal)
        self.script = b"\x51\x20" + self.output_key

    def commitment(self):
        """The contract's admission commitment for vout 0."""
        return hashlib.sha3_256(
            b"zenon-btc-vault/spv-admission/v2\0" + self.chain_id + self.contract_id + (0).to_bytes(4, "big")
            + self.depositor + ZNN
            + VAULT_SATS.to_bytes(8, "big") + RECIPIENT + self.refund_key + CSV_DELAY.to_bytes(2, "big")
        ).digest()

    def funding(self, coinbase_txid):
        return Transaction(
            [(coinbase_txid, 0, 0xFFFFFFFD, [b"\x51"])],
            [
                (VAULT_SATS, self.script),
                (0, b"\x6a\x20" + self.commitment()),
                (SUBSIDY_SATS - VAULT_SATS - FUNDING_FEE_SATS, MINER_SCRIPT),
            ],
        )

    def digest(self, spend, leaf=b""):
        """The BIP 341 signature hash of a transaction that spends the vault's
        output alone: epoch, SIGHASH_DEFAULT, version, lock time, the input and
        output digests, and input 0. For the script path the leaf hash, key
        version 0 and no OP_CODESEPARATOR follow."""
        sha = lambda data: hashlib.sha256(data).digest()  # noqa: E731
        (txid, vout, sequence, _), = spend.inputs
        return tagged("TapSighash", (
            b"\x00\x00" + (2).to_bytes(4, "little") + bytes(4)
            + sha(txid + vout.to_bytes(4, "little")) + sha(VAULT_SATS.to_bytes(8, "little"))
            + sha(var_bytes(self.script)) + sha(sequence.to_bytes(4, "little")) + sha(spend.outputs_bytes())
            + (b"\x02" if leaf else b"\x00") + bytes(4) + leaf
        ))

    def refund(self, funding):
        refund_output = taproot_output(lift_x(int.from_bytes(self.refund_key, "big")))
        refund = Transaction(
            [(funding.txid(), 0, CSV_DELAY, [])],
            [(VAULT_SATS - REFUND_FEE_SATS, b"\x51\x20" + xonly(refund_output))],
        )
        signature = sign_schnorr(REFUND_SECRET, self.digest(refund, self.leaf_hash + b"\x00" + b"\xff" * 4))
        refund.inputs[0] = (*refund.inputs[0][:3], [signature, self.leaf, self.control])
        return refund

    def payout(self, funding_txid):
        """Pays the recipient through the output's key path."""
        payout = Transaction([(funding_txid, 0, 0xFFFFFFFD, [])],
                             [(VAULT_SATS - REFUND_FEE_SATS, b"\x51\x20" + RECIPIENT)])
        secret = COOPERATIVE_SECRET if self.internal[1] % 2 == 0 else CURVE_ORDER - COOPERATIVE_SECRET
        tweak = int.from_bytes(tagged("TapTweak", xonly(self.internal) + self.leaf_hash), "big")
        payout.inputs[0] = (*payout.inputs[0][:3], [
            sign_schnorr((secret + tweak) % CURVE_ORDER, self.digest(payout))])
        return payout


def mine(rpc, address, height, transactions=(), branch=0):
    """Mines one block. The fork's blocks are one second later than the main
    chain's at the same height."""
    rpc.call("setmocktime", GENESIS_TIME + 600 * height + branch)
    block = rpc.call("generateblock", address, [tx.serialize().hex() for tx in transactions])["hash"]
    require(rpc.call("getblockheader", block)["height"] == height, "Expected the next block height")
    return block


def contains(rpc, block, transaction):
    return transaction.txid()[::-1].hex() in rpc.call("getblock", block, 1)["tx"]


def mine_main(rpc, vault, other=None):
    """Mines the main branch from genesis: the maturity blocks, the funding,
    the CSV refund and its six descendants. The funding of an `other` vault
    follows in the block after the first one's."""
    require(rpc.call("getblockhash", 0) == REGTEST_GENESIS, "Expected the regtest Bitcoin genesis")
    require(rpc.call("getblockcount") == 0, "Expected a chain without blocks above genesis")
    address = rpc.call("decodescript", MINER_SCRIPT.hex())["address"]
    main = [mine(rpc, address, height) for height in range(1, FUNDING_HEIGHT)]
    funding = vault.funding(coinbase_txid(rpc, main[0]))
    main.append(mine(rpc, address, FUNDING_HEIGHT, [funding]))
    main.append(mine(rpc, address, FUNDING_HEIGHT + 1, () if other is None else [other_funding(rpc, other)]))
    main += [mine(rpc, address, height) for height in range(FUNDING_HEIGHT + 2, REFUND_HEIGHT)]
    refund = vault.refund(funding)
    main.append(mine(rpc, address, REFUND_HEIGHT, [refund]))
    main += [mine(rpc, address, height) for height in range(REFUND_HEIGHT + 1, MAIN_TIP + 1)]
    require(contains(rpc, main[FUNDING_HEIGHT - 1], funding), "Expected the funding at its height")
    require(contains(rpc, main[REFUND_HEIGHT - 1], refund), "Expected the refund at its height")
    print(f"PASS: Bitcoin Core accepted the vault funding at {FUNDING_HEIGHT} "
          f"and its CSV refund at {REFUND_HEIGHT}", flush=True)
    return main, funding, refund


def other_funding(rpc, other):
    """The funding of another vault, from block 2's coinbase."""
    return other.funding(coinbase_txid(rpc, rpc.call("getblockhash", 2)))


def mine_fork(rpc, refund, other_refund=None):
    """Mines the heavier branch: it replaces the refund's block with an
    empty one and reconfirms the same signed refund in the next block. The
    block after that holds `other_refund`."""
    original = rpc.call("getblockhash", REFUND_HEIGHT)
    require(contains(rpc, original, refund), "Expected the refund in the main branch")
    address = rpc.call("decodescript", MINER_SCRIPT.hex())["address"]
    rpc.call("invalidateblock", original)
    fork = [mine(rpc, address, REFUND_HEIGHT, branch=1)]
    fork.append(mine(rpc, address, REFUND_HEIGHT + 1, [refund], branch=1))
    fork.append(mine(rpc, address, REFUND_HEIGHT + 2, () if other_refund is None else [other_refund], branch=1))
    fork += [mine(rpc, address, height, branch=1) for height in range(REFUND_HEIGHT + 3, FORK_TIP + 1)]
    require(rpc.call("getbestblockhash") == fork[-1], "Expected the fork as the active chain")
    require(contains(rpc, fork[1], refund), "Expected the reconfirmed refund")
    print(f"PASS: the fork reconfirmed the same refund at {REFUND_HEIGHT + 1} "
          f"and became the active chain at {FORK_TIP}", flush=True)
    return fork


def coinbase_txid(rpc, block):
    coinbase = rpc.call("getblock", block, 2)["tx"][0]
    require(coinbase["vout"][0]["scriptPubKey"]["hex"] == MINER_SCRIPT.hex(), "Expected the miner's coinbase")
    return bytes.fromhex(coinbase["txid"])[::-1]


def build(rpc):
    """Mines both branches with the contract tests' terms and returns the
    committed fixture's text."""
    vault = Vault()
    mine_live(rpc, vault, "main")
    main_blocks = [rpc.call("getblock", rpc.call("getblockhash", height), 0) for height in range(1, MAIN_TIP + 1)]
    mine_live(rpc, vault, "fork")
    fork_blocks = [rpc.call("getblock", rpc.call("getblockhash", height), 0)
                   for height in range(REFUND_HEIGHT, FORK_TIP + 1)]

    lines = [
        "# Bitcoin Core regtest blocks for the vault SPV tests, mined by",
        "# tests/regtest_vault_spv_core.py. \"main\" lines start at height 1;",
        f"# \"fork\" lines start at height {REFUND_HEIGHT} on the branch that",
        "# replaces the main chain's refund block.",
        f"core {rpc.call('getnetworkinfo')['subversion']}",
        *(f"main {block}" for block in main_blocks),
        *(f"fork {block}" for block in fork_blocks),
    ]
    return "".join(line + "\n" for line in lines)


def contract_hash(display):
    """A block hash or txid from Bitcoin Core's byte order to the contract's."""
    return bytes.fromhex(display)[::-1].hex()


def mine_live(rpc, vault, stage, other=None):
    """Mines one branch on a running node and returns what the contract
    calls need: the admission terms, the refund and the tip, and the same of
    an `other` vault with the same terms but its depositor."""
    if stage == "main":
        main, funding, refund = mine_main(rpc, vault, other)
        # Hashes go in the contract's byte order; the `Rpc` txids are in
        # Bitcoin Core's, for `vault_evidence.spv_evidence --txid`.
        result = {
            "fundingTxid": funding.txid().hex(),
            "fundingTxidRpc": funding.txid()[::-1].hex(),
            "fundingVout": 0,
            "payoutSats": VAULT_SATS,
            "recipient": RECIPIENT.hex(),
            "outputKey": vault.output_key.hex(),
            "refundKey": vault.refund_key.hex(),
            "cooperativeKey": xonly(vault.internal).hex(),
            "commitment": vault.commitment().hex(),
            "refundTxidRpc": refund.txid()[::-1].hex(),
            "fundingHeight": FUNDING_HEIGHT,
            "refundHeight": REFUND_HEIGHT,
            "refundBlock": contract_hash(main[REFUND_HEIGHT - 1]),
        }
        if other is not None:
            second = other_funding(rpc, other)
            require(contains(rpc, main[FUNDING_HEIGHT], second), "Expected the other funding one block later")
            result["other"] = {
                "fundingTxid": second.txid().hex(), "fundingTxidRpc": second.txid()[::-1].hex(), "fundingVout": 0,
                "refundTxidRpc": other.refund(second).txid()[::-1].hex(), "commitment": other.commitment().hex(),
            }
    else:
        require(rpc.call("getblockcount") == MAIN_TIP, "Expected the main branch's tip")
        funding = vault.funding(coinbase_txid(rpc, rpc.call("getblockhash", 1)))
        fork = mine_fork(rpc, vault.refund(funding), None if other is None else other.refund(other_funding(rpc, other)))
        result = {"reanchorHeight": REFUND_HEIGHT + 1, "reanchorBlock": contract_hash(fork[1])}
        if other is not None:
            result["other"] = {"refundHeight": REFUND_HEIGHT + 2, "refundBlock": contract_hash(fork[2])}
    result["tip"] = rpc.call("getblockcount")
    return result


def extend(rpc, blocks):
    """Mines `blocks` more empty blocks on the fork, past its tip at 120.
    Returns the new tip's height and hash."""
    tip = rpc.call("getblockcount")
    require(tip >= FORK_TIP and blocks > 0, "Expected the fork's tip and at least one block")
    address = rpc.call("decodescript", MINER_SCRIPT.hex())["address"]
    for height in range(tip + 1, tip + blocks + 1):
        block = mine(rpc, address, height, branch=1)
    return {"tip": rpc.call("getblockcount"), "block": contract_hash(block)}


def mine_funding(rpc, vault):
    """Mines another funding of the vault on the fork, and a block on it. The
    vault takes a deposit for a block with one descendant."""
    tip = rpc.call("getblockcount")
    require(tip >= FORK_TIP, "Expected the fork's tip")
    address = rpc.call("decodescript", MINER_SCRIPT.hex())["address"]
    # Its coinbase pays for nothing else here.
    funding = vault.funding(coinbase_txid(rpc, rpc.call("getblockhash", 3)))
    block = mine(rpc, address, tip + 1, [funding], branch=1)
    require(contains(rpc, block, funding), "Expected the funding on the fork")
    mine(rpc, address, tip + 2, branch=1)
    return {"fundingTxidRpc": funding.txid()[::-1].hex(), "fundingHeight": tip + 1, "tip": tip + 2}


def mine_payout(rpc, vault, funding_txid):
    """Mines the payment to the vault's recipient."""
    payout, tip = vault.payout(funding_txid), rpc.call("getblockcount")
    checked, = rpc.call("testmempoolaccept", [payout.serialize().hex()])
    require(checked["allowed"], f"Bitcoin Core refuses the payout: {checked.get('reject-reason')}")
    address = rpc.call("decodescript", MINER_SCRIPT.hex())["address"]
    block = mine(rpc, address, tip + 1, [payout], branch=1)
    require(contains(rpc, block, payout), "Expected the payout in its block")
    return {"payoutTxidRpc": payout.txid()[::-1].hex(), "payoutHeight": tip + 1, "tip": tip + 1}


def mine_private(rpc, base, blocks):
    """Mines `blocks` blocks from `base` on a third branch, two seconds later
    than the main chain's at each height, after invalidating the active
    chain above `base`. It stands in for a miner's private branch, heavier
    than the public chain that the node had."""
    tip = rpc.call("getblockcount")
    require(tip >= FORK_TIP and REFUND_HEIGHT < base < tip and base + blocks > tip,
            "Expected a private branch above the fork point that outgrows the active chain")
    public = rpc.call("getblockhash", base + 1)
    address = rpc.call("decodescript", MINER_SCRIPT.hex())["address"]
    rpc.call("invalidateblock", public)
    branch = [mine(rpc, address, height, branch=2) for height in range(base + 1, base + blocks + 1)]
    require(rpc.call("getbestblockhash") == branch[-1], "Expected the private branch as the active chain")
    return {"tip": base + blocks, "public": public, "private": branch[0]}


def restore_public(rpc, public, private, blocks):
    """Makes the public branch active again and mines `blocks` more blocks
    on it, as the rest of the network does while the miner stays private."""
    require(blocks > 0, "Expected at least one block")
    rpc.call("reconsiderblock", public)
    rpc.call("invalidateblock", private)
    tip = rpc.call("getblockcount")
    address = rpc.call("decodescript", MINER_SCRIPT.hex())["address"]
    hashes = [mine(rpc, address, height, branch=1) for height in range(tip + 1, tip + blocks + 1)]
    require(rpc.call("getbestblockhash") == hashes[-1], "Expected the public branch as the active chain")
    return {"tip": tip + blocks}


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    fixture = commands.add_parser("fixture", help="mine both branches on a new node and write their blocks")
    fixture.add_argument("datadir", type=Path)
    fixture.add_argument("bitcoind", type=Path)
    fixture.add_argument("output", type=Path)
    for stage, about in (("main", "the main branch"), ("fork", "the fork branch"), ("fund", "another funding"),
                         ("payout", "the payment to the recipient")):
        live = commands.add_parser(stage, help=f"mine {about} on a running node")
        live.add_argument("--rpc-port", type=int, required=True)
        live.add_argument("--cookie", type=Path, required=True)
        live.add_argument("--chain-id", type=bytes.fromhex, required=True)
        live.add_argument("--depositor", type=bytes.fromhex, required=True)
        live.add_argument("--contract-id", type=bytes.fromhex, required=True)
        if stage == "payout":
            live.add_argument("--funding", type=bytes.fromhex, required=True,
                              help="the funding's txid, as Core shows it")
        elif stage != "fund":
            live.add_argument("--other-depositor", type=bytes.fromhex,
                              help="also mine this account's funding and refund")
    more = commands.add_parser("extend", help="mine more blocks on the fork on a running node")
    more.add_argument("--rpc-port", type=int, required=True)
    more.add_argument("--cookie", type=Path, required=True)
    more.add_argument("--blocks", type=int, default=1)
    private = commands.add_parser("private", help="mine a private branch above a height on a running node")
    private.add_argument("--rpc-port", type=int, required=True)
    private.add_argument("--cookie", type=Path, required=True)
    private.add_argument("--base", type=int, required=True)
    private.add_argument("--blocks", type=int, required=True)
    public = commands.add_parser("public", help="make the public branch active and heavier again")
    public.add_argument("--rpc-port", type=int, required=True)
    public.add_argument("--cookie", type=Path, required=True)
    public.add_argument("--public", required=True, help="the public block that `private` invalidated")
    public.add_argument("--private", required=True, help="the first block of the private branch")
    public.add_argument("--blocks", type=int, required=True)
    args = parser.parse_args()
    if args.command == "fixture":
        with start_regtest(args.bitcoind, args.datadir, disable_wallet=True) as rpc:
            chain = build(rpc)
        write_private(args.output, chain.encode("ascii"))
        return
    rpc = BitcoinRPC(args.rpc_port, args.cookie)
    if args.command == "extend":
        print(json.dumps(extend(rpc, args.blocks)), flush=True)
        return
    if args.command == "private":
        print(json.dumps(mine_private(rpc, args.base, args.blocks)), flush=True)
        return
    if args.command == "public":
        print(json.dumps(restore_public(rpc, args.public, args.private, args.blocks)), flush=True)
        return
    vault = Vault(args.chain_id, args.depositor, args.contract_id)
    if args.command == "fund":
        print(json.dumps(mine_funding(rpc, vault)), flush=True)
        return
    if args.command == "payout":
        print(json.dumps(mine_payout(rpc, vault, args.funding[::-1])), flush=True)
        return
    other = None if args.other_depositor is None else Vault(args.chain_id, args.other_depositor, args.contract_id)
    print(json.dumps(mine_live(rpc, vault, args.command, other)), flush=True)


if __name__ == "__main__":
    main()
