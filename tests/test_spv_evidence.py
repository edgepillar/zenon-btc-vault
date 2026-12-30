from contextlib import redirect_stdout
import io
import json
from pathlib import Path
from struct import pack
import sys
import unittest
from unittest import mock

from regtest import RegtestError, RPCError
from vault_evidence import spv_evidence
from vault_evidence.spv_evidence import (Block, Chain, NotInBlocks, Parameters, advance, answer_proposal, evidence,
                                         final_evidence, find_one, hash256, merkle_branch, parse_transaction, prove,
                                         tx_proof, witness_proof)


ROOT = Path(__file__).resolve().parent.parent
SPV = ROOT / "research" / "zeno-multi-asset-vault"
# Bitcoin Core's blocks and the arguments that the Rust encoder derives from
# them, which the contract tests pass to the vault on the executor.
CORE_CHAIN = SPV / "vault-spv" / "tests" / "core-regtest.txt"
CORE_ARGUMENTS = SPV / "contract-spv" / "core-fixture.txt"
FORK_HEIGHT = 108


def fields(path):
    return dict(line.split(" ", 1) for line in path.read_text(encoding="ascii").splitlines()
                if line and not line.startswith("#"))


def blocks(kind):
    return [Block(bytes.fromhex(line.split(" ", 1)[1]))
            for line in CORE_CHAIN.read_text(encoding="ascii").splitlines() if line.startswith(kind + " ")]


MAIN = blocks("main")
FORK = MAIN[:FORK_HEIGHT - 1] + blocks("fork")
ARGUMENTS = fields(CORE_ARGUMENTS)


def main_chain(tip=114):
    return Chain(1, MAIN[:tip])


def fork_chain(tip=120):
    return Chain(1, FORK[:tip])


def extended(blocks, count):
    """`blocks` and `count` linked blocks above them, each holding the last
    block's coinbase. Chain checks the links and the Merkle roots only."""
    blocks = list(blocks)
    coinbase = blocks[-1].transactions[0]
    for index in range(count):
        header = (blocks[-1].header[:4] + blocks[-1].hash + coinbase.txid
                  + (1_296_700_000 + index).to_bytes(4, "little") + blocks[-1].header[72:80])
        blocks.append(Block(header + b"\x01" + coinbase.raw))
    return blocks


def argument(name):
    return bytes.fromhex(ARGUMENTS[name])


def heights(name, first, last):
    """Headers `first..=last` from a fixture header list that starts at 1."""
    return argument(name)[80 * (first - 1):80 * last]


class FakeRPC:
    """Serves blocks from height 1 as Bitcoin Core's RPC does, with a
    transaction index if `index`."""

    def __init__(self, chain_blocks, index=False):
        self.hashes = [block.hash[::-1].hex() for block in chain_blocks]
        self.raw = {block.hash[::-1].hex(): block.raw.hex() for block in chain_blocks}
        self.txids = {block.hash[::-1].hex(): [tx.txid[::-1].hex() for tx in block.transactions]
                      for block in chain_blocks}
        self.index = index
        self.methods = []
        self.calls = []

    def call(self, method, *params, limit=None):
        self.methods.append(method)
        self.calls.append((method, *params))
        if method == "getblock" and params[1] == 0:
            # A whole block may take more than the default limit.
            assert limit == spv_evidence.BLOCK_RPC_LIMIT, limit
        if method == "getblockcount":
            return len(self.hashes)
        if method == "getblockhash":
            return self.hashes[params[0] - 1]
        if method == "getblock" and params[1] == 0:
            return self.raw[params[0]]
        if method == "getblock" and params[1] == 1:
            return {"tx": self.txids[params[0]]}
        if method == "getblockheader" and params[1:] == (False,):
            return self.raw[params[0]][:160]
        if method == "getblockheader" and len(params) == 1:
            height = self.hashes.index(params[0]) + 1
            return {"height": height, "confirmations": len(self.hashes) - height + 1}
        if method == "getrawtransaction" and params[1:] == (True,):
            found = [block for block, txids in self.txids.items() if params[0] in txids]
            if not (self.index and found):
                raise RegtestError("getrawtransaction: RPC error -5")
            return {"txid": params[0], "blockhash": found[0]}
        raise AssertionError(method)

    def read(self, verbosity):
        """The heights of the blocks read with `getblock` at `verbosity`."""
        return [self.hashes.index(call[1]) + 1 for call in self.calls if call[0] == "getblock" and call[2] == verbosity]


def folded(leaf, index, branch):
    """The root that a branch leads to, as the contract's verifier folds it."""
    for level, other in enumerate(branch):
        leaf = hash256(other + leaf if index >> level & 1 else leaf + other)
    return leaf


def variable(number):
    """Bitcoin's compact form of a number."""
    for limit, mark, size in ((0xfd, b"", 1), (1 << 16, b"\xfd", 2), (1 << 32, b"\xfe", 4)):
        if number < limit:
            return mark + number.to_bytes(size, "little")


def block_of(coinbase, *transactions):
    """A block with these transactions, whose root is folded from the last one's branch."""
    raw = [coinbase, *transactions]
    txids = [parse_transaction(each)[0].txid for each in raw]
    last = len(raw) - 1
    header = pack("<I", 4) + bytes(32) + folded(txids[last], last, merkle_branch(txids, last)) + pack("<III", 0, 0, 0)
    return Block(header + variable(len(raw)) + b"".join(raw))


def run(rpc, *flags):
    """The evidence CLI's output against `rpc`."""
    argv = ["spv_evidence", "--rpc-port", "1", "--cookie", "cookie", *flags]
    output = io.StringIO()
    with mock.patch.object(spv_evidence, "BitcoinRPC", return_value=rpc), \
            mock.patch.object(sys, "argv", argv), redirect_stdout(output):
        spv_evidence.main()
    return json.loads(output.getvalue())


class EncodingTests(unittest.TestCase):
    def test_proofs_match_the_rust_encoder(self):
        main, fork = main_chain(), fork_chain()
        funding = argument("funding_txid")
        refund = main.block(FORK_HEIGHT).transactions[1].txid
        self.assertEqual(fork.block(FORK_HEIGHT + 1).transactions[1].txid, refund)
        self.assertEqual(tx_proof(main, funding), argument("funding_proof"))
        self.assertEqual(witness_proof(main, refund), argument("refund_witness"))
        self.assertEqual(tx_proof(main, refund), argument("refund_proof"))
        self.assertEqual(witness_proof(fork, refund), argument("reconfirmed_witness"))
        self.assertEqual(tx_proof(fork, refund), argument("reconfirmed_proof"))
        self.assertEqual(main.headers(1, 114), argument("main_headers"))
        self.assertEqual(fork.headers(1, 120), argument("fork_headers"))
        self.assertEqual(main.block(FORK_HEIGHT).hash, argument("refund_block"))
        self.assertEqual(fork.block(FORK_HEIGHT + 1).hash, argument("reanchor_block"))

    def test_refuses_malformed_blocks(self):
        raw = bytes.fromhex(CORE_CHAIN.read_text(encoding="ascii").splitlines()[-1].split(" ", 1)[1])
        with self.assertRaisesRegex(RegtestError, "Trailing bytes"):
            Block(raw + b"\x00")
        # The coinbase's lock time is part of its txid.
        changed = bytearray(raw)
        changed[-1] ^= 1
        with self.assertRaisesRegex(RegtestError, "Merkle root"):
            Block(bytes(changed))
        with self.assertRaisesRegex(RegtestError, "do not link"):
            Chain(1, [MAIN[0], MAIN[2]])


class ParsingTests(unittest.TestCase):
    """What the blocks of the tests' small chains do not have."""

    def test_reads_numbers_of_every_size(self):
        read = spv_evidence._varint
        for number, raw in ((0, "00"), (252, "fc"), (253, "fdfd00"), (0xffff, "fdffff"), (0x1_0000, "fe00000100"),
                            (0xffff_ffff, "feffffffff"), (1 << 32, "ff0000000001000000")):
            data = bytes.fromhex(raw)
            self.assertEqual(read(b"\x07" + data + b"\x09", 1), (number, 1 + len(data)))
            self.assertEqual(read(data, 0), (number, len(data)))
            for cut in range(len(data)):
                with self.assertRaisesRegex(RegtestError, "Truncated Bitcoin"):
                    read(data[:cut], 0)

    def test_reads_transactions_with_many_parts_and_long_scripts(self):
        inputs = [bytes([at % 256]) * 36 + variable(at) + b"\x51" * at + b"\xff" * 4 for at in range(260)]
        outputs = [(at, b"\x52" * (at * 300)) for at in range(254)]
        body = (variable(260) + b"".join(inputs) + variable(254)
                + b"".join(value.to_bytes(8, "little") + variable(len(script)) + script for value, script in outputs))
        stacks = [[b"\x53" * (at % 3)] * (at % 4) for at in range(260)]
        stacks[7] = [b"\x54" * 70_000]
        witnesses = b"".join(variable(len(stack)) + b"".join(variable(len(item)) + item for item in stack)
                             for stack in stacks)
        start, end = pack("<I", 2), pack("<I", 9)
        for raw, held in ((start + body + end, []), (start + b"\x00\x01" + body + witnesses + end, stacks)):
            found, at = parse_transaction(b"\x07" + raw + b"\x09", 1)
            self.assertEqual((found.raw, at), (raw, 1 + len(raw)))
            self.assertEqual((found.outputs, found.witnesses), (outputs, held))
            self.assertEqual(found.txid, hash256(start + body + end))
        with self.assertRaisesRegex(RegtestError, "needs an input"):
            parse_transaction(start + variable(0) + variable(1) + bytes(9) + end)

    def test_every_leaf_of_a_tree_leads_to_its_root(self):
        leaves = [hash256(bytes([at])) for at in range(70)]
        for count in range(1, len(leaves) + 1):
            # Bitcoin repeats the last hash of a level with an odd number of them.
            level = leaves[:count]
            while len(level) > 1:
                level += level[-1:] * (len(level) % 2)
                level = [hash256(b"".join(pair)) for pair in zip(level[::2], level[1::2])]
            self.assertEqual(spv_evidence._merkle_root(leaves[:count]), level[0])
            for index in range(count):
                self.assertEqual(folded(leaves[index], index, merkle_branch(leaves[:count], index)), level[0])
        with mock.patch.object(spv_evidence, "MAX_BRANCH_DEPTH", 3):
            merkle_branch(leaves[:8], 7)
            with self.assertRaisesRegex(RegtestError, "deeper than the verifier accepts"):
                merkle_branch(leaves[:9], 8)

    def test_proves_what_fits_and_no_coinbase(self):
        def paying(size):
            """A transaction of so many bytes with one output."""
            script = size - 4 - 1 - 41 - 1 - 8 - 3 - 4
            return (pack("<I", 2) + b"\x01" + b"\x11" * 36 + b"\x00" + bytes(4) + b"\x01" + bytes(8) + variable(script)
                    + b"\x51" * script + bytes(4))

        coinbase = MAIN[0].transactions[0].raw
        for size, fits in ((65_535, True), (65_536, False)):
            block = block_of(coinbase, paying(size))
            chain, txid = Chain(7, [block]), block.transactions[1].txid
            self.assertEqual(len(block.transactions[1].raw), size)
            if fits:
                self.assertTrue(tx_proof(chain, txid).endswith(b"\xff\xff" + block.transactions[1].raw))
                continue
            with self.assertRaisesRegex(RegtestError, "exceeds 65,535 bytes"):
                tx_proof(chain, txid)
        for build in (tx_proof, witness_proof):
            with self.assertRaisesRegex(RegtestError, "cannot prove the coinbase"):
                build(chain, block.transactions[0].txid)

    def test_the_last_commitment_of_a_coinbase_counts(self):
        raw = MAIN[FORK_HEIGHT - 1].transactions[1].raw
        txid = parse_transaction(raw)[0].txid
        commitment = hash256(hash256(bytes(32) + hash256(raw)) + b"\x07" * 32)
        mark = spv_evidence.WITNESS_COMMITMENT

        def proven(*scripts, reserved=(b"\x07" * 32,)):
            outputs = b"".join(bytes(8) + variable(len(script)) + script for script in scripts)
            coinbase = (pack("<I", 2) + b"\x00\x01\x01" + bytes(32) + b"\xff" * 4 + b"\x02\x51\x51" + b"\xff" * 4
                        + variable(len(scripts)) + outputs + variable(len(reserved))
                        + b"".join(variable(len(item)) + item for item in reserved) + bytes(4))
            block = block_of(coinbase, raw)
            proof = witness_proof(Chain(7, [block]), txid)
            self.assertIn(b"\x07" * 32 + pack(">H", len(block.transactions[0].stripped)), proof)

        # A script may go on behind it, and others may stand before it.
        for scripts in ([mark + commitment], [mark + commitment + b"\x51"], [mark + bytes(32), mark + commitment],
                        [mark + commitment, mark + commitment[:31]], [mark + commitment, b"\x51" * 40]):
            proven(*scripts)
        for scripts in ([mark + commitment, mark + bytes(32)], [mark + commitment[::-1]]):
            with self.assertRaisesRegex(RegtestError, "does not commit to the block's witnesses"):
                proven(*scripts)
        for scripts, reserved in (([b"\x51"], (b"\x07" * 32,)), ([mark + commitment], ()),
                                  ([mark + commitment], (b"\x07" * 31,)), ([mark + commitment], (b"\x07" * 32,) * 2)):
            with self.assertRaisesRegex(RegtestError, "Expected a BIP 141 witness commitment"):
                proven(*scripts, reserved=reserved)


class SearchTests(unittest.TestCase):
    def test_an_index_names_blocks_of_the_active_chain_within_the_bounds(self):
        txid = MAIN[FORK_HEIGHT - 1].transactions[1].txid
        for low, end in ((108, 108), (1, 114), (108, 114), (1, 108)):
            rpc = FakeRPC(MAIN, index=True)
            self.assertEqual((find_one(rpc, [txid], low, end), rpc.read(1)), ((txid, 108), []))
        with self.assertRaisesRegex(NotInBlocks, "below the loaded blocks"):
            find_one(FakeRPC(MAIN, index=True), [txid], 109, 114)
        # The index still knows a block that another one has replaced, and one that is the newest of all.
        for confirmations, read in ((-1, list(range(114, 107, -1))), (1, [])):
            rpc = FakeRPC(MAIN, index=True)
            call = rpc.call
            rpc.call = lambda method, *params, **more: (
                {"height": 108, "confirmations": confirmations} if method == "getblockheader"
                else call(method, *params, **more))
            self.assertEqual((find_one(rpc, [txid], 1, 114), rpc.read(1)), ((txid, 108), read))

    def test_says_what_to_do_about_a_block_that_the_node_has_pruned(self):
        txid = MAIN[FORK_HEIGHT - 1].transactions[1].txid

        def pruned(code):
            rpc = FakeRPC(MAIN)
            call = rpc.call

            def answer(method, *params, **more):
                if method == "getblock" and rpc.hashes.index(params[0]) + 1 <= 110:
                    raise RPCError(method, code)
                return call(method, *params, **more)
            rpc.call = answer
            return rpc

        with self.assertRaisesRegex(RegtestError, "does not have block 110, and no block above that holds"):
            find_one(pruned(-1), [txid], 1, 114)
        with self.assertRaisesRegex(RegtestError, f"`getblockfrompeer {MAIN[107].hash[::-1].hex()}`"):
            Chain.from_rpc(pruned(-1), 108, 112)
        # Any other error is not for this.
        with self.assertRaises(RPCError):
            find_one(pruned(-28), [txid], 1, 114)


class RelayerTests(unittest.TestCase):
    """The relayer rebuilds, byte for byte, the arguments that the contract
    tests in `contract-spv/src/tests/core_chain.rs` pass to the vault."""

    def test_recent_evidence_above_the_checkpoint(self):
        stored = [0, 48]
        funding = argument("funding_txid")
        refund = MAIN[FORK_HEIGHT - 1].transactions[1].txid
        self.assertEqual(
            prove(main_chain(103), "admit_funding", stored, txid=funding),
            ("admit_funding", evidence(heights("main_headers", 49, 103), argument("funding_proof"))))
        self.assertEqual(
            prove(main_chain(), "record_bitcoin_refund", stored, txid=refund),
            ("record_bitcoin_refund", evidence(heights("main_headers", 49, 114), argument("refund_witness"))))
        fork = fork_chain(115)
        self.assertEqual(
            prove(fork, "hold_bitcoin_refund", stored, height=FORK_HEIGHT),
            ("hold_bitcoin_refund", evidence(heights("fork_headers", 49, 115))))
        reanchor = evidence(heights("fork_headers", 49, 115), argument("reconfirmed_proof"))
        for call in ("reanchor_bitcoin_refund", "approve_refund_delivery"):
            self.assertEqual(prove(fork, call, stored, txid=refund), (call, reanchor))

    def test_final_evidence_at_or_below_the_checkpoint(self):
        stored = [0, 48, 96, 113]
        fork = fork_chain()
        refund = MAIN[FORK_HEIGHT - 1].transactions[1].txid
        self.assertEqual(
            prove(fork, "admit_funding", stored, txid=argument("funding_txid")),
            ("admit_final_funding",
             final_evidence(113, heights("fork_headers", 102, 113), argument("funding_proof"))))
        self.assertEqual(
            prove(fork, "record_bitcoin_refund", stored, txid=refund),
            ("record_final_bitcoin_refund",
             final_evidence(113, heights("fork_headers", 109, 113), argument("reconfirmed_witness"))))
        self.assertEqual(
            prove(fork, "approve_refund_delivery", stored, txid=refund),
            ("approve_final_refund_delivery",
             final_evidence(113, heights("fork_headers", 109, 113), argument("reconfirmed_proof"))))
        # A stored checkpoint closer above the block gives a shorter link.
        self.assertEqual(
            prove(fork, "hold_bitcoin_refund", [0, 48, 96, 110, 113], height=FORK_HEIGHT),
            ("hold_final_bitcoin_refund", final_evidence(110, heights("fork_headers", 108, 110))))

    def test_replacement_reads_the_witness(self):
        # A held refund's replacement carries the refund's witness, as a
        # record does; here the fork reconfirms the same signed refund.
        refund = MAIN[FORK_HEIGHT - 1].transactions[1].txid
        self.assertEqual(
            prove(fork_chain(115), "replace_bitcoin_refund", [0, 48], txid=refund),
            ("replace_bitcoin_refund",
             evidence(heights("fork_headers", 49, 115), argument("reconfirmed_witness"))))
        self.assertEqual(
            prove(fork_chain(), "replace_bitcoin_refund", [0, 48, 96, 113], txid=refund),
            ("replace_final_bitcoin_refund",
             final_evidence(113, heights("fork_headers", 109, 113), argument("reconfirmed_witness"))))

    def test_advances_within_the_vaults_headers(self):
        # The contract tests' first advance: 100 headers, capped at block 48.
        self.assertEqual(advance(main_chain(100), 0), (evidence(heights("main_headers", 1, 100)), 48))
        # Compact records leave room for the whole main chain.
        self.assertEqual(advance(main_chain(), 0), (evidence(heights("main_headers", 1, 114)), 48))
        # The vault takes 370 headers, or as many as its deployment says; the
        # rest waits for the next advance.
        longer = Chain(1, extended(MAIN, 300))
        for most in (370, 185):
            built, stored = advance(longer, 0, Parameters(most=most))
            self.assertEqual((built, stored), (evidence(longer.headers(1, most)), 48))
            self.assertEqual(len(built), 2 + most * 44)
        self.assertEqual(advance(longer, 0), advance(longer, 0, Parameters(most=370)))
        # A deeper checkpoint trails the presented tip by more blocks.
        self.assertEqual(advance(longer, 0, Parameters(depth=330))[1], 40)
        self.assertEqual(advance(main_chain(), 95), (evidence(heights("main_headers", 96, 114)), 107))
        # Two more advances along the fork propose blocks 96 and 113.
        self.assertEqual(advance(fork_chain(), 48), (evidence(heights("fork_headers", 49, 120)), 96))
        self.assertEqual(advance(fork_chain(), 96), (evidence(heights("fork_headers", 97, 120)), 113))
        with self.assertRaisesRegex(RegtestError, "too close"):
            advance(main_chain(103), 96)

    def test_answers_a_pending_checkpoint(self):
        # A proposal on the fork at 113, from the checkpoint at 96.
        fork_113 = FORK[112].hash
        # A node on the fork holds it, so the relayer finalizes it with the
        # same evidence as the proposal.
        self.assertEqual(
            answer_proposal(fork_chain(), 96, 113, fork_113),
            ("finalize_checkpoint", evidence(heights("fork_headers", 97, 120)), True, 113))
        # A node on the main chain does not, so it presents its own chain,
        # which replaces the proposal when it is the heavier one.
        self.assertEqual(
            answer_proposal(main_chain(), 96, 113, fork_113),
            ("advance_checkpoint", evidence(heights("main_headers", 97, 114)), False, 107))
        # Both branches hold block 107, below the fork point.
        for chain in (main_chain(), fork_chain()):
            self.assertTrue(answer_proposal(chain, 96, 107, FORK[106].hash)[2])
        # A proposal above the node's tip, or with another hash, is not held.
        self.assertFalse(answer_proposal(main_chain(105), 96, 106, MAIN[105].hash)[2])
        self.assertFalse(answer_proposal(main_chain(), 96, 103, bytes(32))[2])
        with self.assertRaisesRegex(RegtestError, "within one advance"):
            answer_proposal(fork_chain(), 48, 97, fork_113)
        with self.assertRaisesRegex(RegtestError, "32-byte"):
            answer_proposal(fork_chain(), 96, 113, fork_113[:31])

    def test_refuses_evidence_beyond_the_vaults_headers(self):
        # From the genesis checkpoint a chain of 370 headers proves a funding,
        # and one more header does not fit. A delivery takes one fewer, since
        # the vault delivers nothing at the edge.
        funding, refund = argument("funding_txid"), MAIN[FORK_HEIGHT - 1].transactions[1].txid
        for call, txid, most in (("admit_funding", funding, 370), ("approve_refund_delivery", refund, 369)):
            for headers in (most, most + 1):
                chain = Chain(1, extended(MAIN, headers - len(MAIN)))
                with self.subTest(call=call, headers=headers):
                    if headers == most:
                        self.assertEqual(prove(chain, call, [0], txid=txid)[0], call)
                        continue
                    with self.assertRaisesRegex(RegtestError, "advance the checkpoint first"):
                        prove(chain, call, [0], txid=txid)
        # A proof can outgrow the vault's payload too.
        with mock.patch.object(spv_evidence, "MAX_PAYLOAD", 4_000):
            with self.assertRaisesRegex(RegtestError, "exceeds the 4000-byte call payload"):
                prove(main_chain(103), "admit_funding", [0], txid=funding)
        with self.assertRaisesRegex(RegtestError, "hold takes the anchor height"):
            prove(main_chain(), "hold_bitcoin_refund", [0, 48], txid=argument("funding_txid"))
        with self.assertRaisesRegex(LookupError, "not in the loaded blocks"):
            prove(main_chain(101), "admit_funding", [0, 48], txid=argument("funding_txid"))

    def test_derives_the_stored_heights_from_the_checkpoint(self):
        stored = spv_evidence.stored_checkpoints
        self.assertEqual(stored(0), [0])
        self.assertEqual(stored(48), [0, 48])
        self.assertEqual(stored(113), [0, 48, 96, 113])
        self.assertEqual(stored(200), [0, 48, 96, 144, 192, 200])
        # A first checkpoint off the multiples stays stored below them.
        self.assertEqual(stored(150, first=100), [100, 144, 150])
        with self.assertRaisesRegex(RegtestError, "below the first checkpoint"):
            stored(99, first=100)

    def test_reads_the_node_over_rpc(self):
        rpc = FakeRPC(FORK)
        chain = Chain.from_rpc(rpc, 65)
        self.assertEqual((chain.start, chain.tip_height), (65, 120))
        self.assertEqual(chain.headers(65, 120), heights("fork_headers", 65, 120))
        # The checkpoint calls read headers alone, which hold no transactions.
        headers = Chain.from_rpc(FakeRPC(FORK), 65, headers=True)
        self.assertEqual((headers.start, headers.tip_height), (65, 120))
        self.assertEqual(headers.headers(65, 120), heights("fork_headers", 65, 120))
        self.assertEqual([block.hash for block in headers.blocks], [block.hash for block in chain.blocks])
        with self.assertRaisesRegex(RegtestError, "headers alone"):
            tx_proof(headers, MAIN[FORK_HEIGHT - 1].transactions[1].txid)
        refund = MAIN[FORK_HEIGHT - 1].transactions[1].txid[::-1].hex()
        expected = {
            "method": "approve_final_refund_delivery",
            "evidence": final_evidence(113, heights("fork_headers", 109, 113), argument("reconfirmed_proof")).hex(),
        }
        for index in (False, True):
            for heights_flag in (["--stored", "0,48,96,113"], ["--checkpoint", "113"]):
                rpc = FakeRPC(FORK, index)
                self.assertEqual(run(rpc, *heights_flag, "approve_refund_delivery", "--txid", refund), expected)
                # Only the block that holds the refund, at 109, is read whole.
                # Without an index, the transaction lists are read down to it.
                self.assertEqual(rpc.read(0), [109])
                self.assertEqual(rpc.read(1), [] if index else list(range(120, 108, -1)))
                self.assertEqual(min(call[1] for call in rpc.calls if call[0] == "getblockhash"), 109)

    def test_reads_one_block_whole_for_a_proof(self):
        funding = argument("funding_txid")
        stored = [0, 48, 96]
        whole = Chain(1, MAIN)
        for index in (False, True):
            # A block above the checkpoint takes headers from just above it.
            rpc = FakeRPC(MAIN, index)
            method, built = prove(whole, "admit_funding", stored, txid=funding)
            self.assertEqual(run(rpc, "--checkpoint", "96", "admit_funding", "--txid", funding[::-1].hex()),
                             {"method": method, "evidence": built.hex()})
            height = whole.locate(funding)[0]
            self.assertEqual(rpc.read(0), [height])
            self.assertEqual(min(call[1] for call in rpc.calls if call[0] == "getblockhash"), 97)
            # A transaction below the first checkpoint cannot be proven.
            rpc = FakeRPC(MAIN, index)
            with self.assertRaisesRegex(LookupError, "below" if index else "not in the loaded blocks"):
                run(rpc, "--checkpoint", "113", "--first-checkpoint", str(height), "admit_funding",
                    "--txid", funding[::-1].hex())
            self.assertEqual(rpc.read(0), [])
        # A hold proves only that the chain moved on, so it reads headers.
        for checkpoint, anchor in ((113, 100), (96, 100)):
            rpc = FakeRPC(MAIN)
            stored = spv_evidence.stored_checkpoints(checkpoint)
            method, built = prove(whole, "hold_bitcoin_refund", stored, height=anchor)
            self.assertEqual(run(rpc, "--checkpoint", str(checkpoint), "hold_bitcoin_refund",
                                 "--anchor-height", str(anchor)), {"method": method, "evidence": built.hex()})
            self.assertNotIn("getblock", rpc.methods)
            self.assertEqual(min(call[1] for call in rpc.calls if call[0] == "getblockhash"),
                             min(anchor, checkpoint + 1))
        with self.assertRaisesRegex(RegtestError, "hold takes the anchor height"):
            run(FakeRPC(MAIN), "--checkpoint", "96", "hold_bitcoin_refund", "--txid", funding[::-1].hex())

    def test_answers_a_proposal_over_rpc(self):
        argv = ["spv_evidence", "--rpc-port", "1", "--cookie", "cookie", "--checkpoint", "96",
                "answer_proposal", "--pending-height", "113", "--pending-hash", FORK[112].hash.hex()]
        output = io.StringIO()
        rpc = FakeRPC(FORK)
        with mock.patch.object(spv_evidence, "BitcoinRPC", return_value=rpc), \
                mock.patch.object(sys, "argv", argv), redirect_stdout(output):
            spv_evidence.main()
        self.assertEqual(json.loads(output.getvalue()), {
            "method": "finalize_checkpoint", "evidence": evidence(heights("fork_headers", 97, 120)).hex(),
            "held": True, "checkpoint": 113,
        })
        self.assertNotIn("getblock", rpc.methods)
        # The checkpoint calls read from just above the checkpoint.
        self.assertEqual(min(call[1] for call in rpc.calls if call[0] == "getblockhash"), 97)
        with mock.patch.object(sys, "argv", argv[:-2]), self.assertRaisesRegex(RegtestError, "--pending-hash"):
            spv_evidence.main()


if __name__ == "__main__":
    unittest.main()
