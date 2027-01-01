"""Check on real nodes what a Lane A program relies on when its Bitcoin node restarts.

One node makes the blocks. The other belongs to a party and has that peer
alone. After a shutdown it comes back with the chain of that time, and from its
first answer on it must not count as up to date before it has every block. It
opens the party's wallet when it starts, since it could not do so later: by then
it may have pruned blocks that the wallet has not seen. After a crash it has the
vault's funding back from that wallet, but its peer hears of the funding only
when the program looks for it. A header without its block, which anyone can make
on Signet, does not stop the program.
"""

import argparse
from contextlib import ExitStack
from pathlib import Path
import time
from types import SimpleNamespace

from lane_a.depositor import WALLET, Depositor
from lane_a.swap import NO_BLOCK, connect, open_wallet, require_in_step
from lane_a.timing import NotYet
from regtest import BitcoinRPC, RegtestError, bitcoin_amount, require
from tests.lane_a_counterparty import Operator
from tests.lane_a_operators import COINS, Bitcoind, wait_until
from tests.regtest_lane_a_operators import Regtest

# Bitcoin Core keeps the last 288 blocks.
MISSED_BLOCKS = 700


def in_step(rpc):
    try:
        require_in_step(rpc, 1)
    except (NotYet, OSError):
        return False
    return True


def catch_up(rpc, height):
    """Looks without a pause until the node counts as up to date. Returns how often it showed an older chain before."""
    older, deadline = 0, time.monotonic() + 40
    while not in_step(rpc):
        require(time.monotonic() < deadline, "The node does not catch up")
        try:
            older += rpc.call("getblockcount") < height
        except OSError:
            continue
    require(rpc.call("getblockcount") == height, "The node counted as up to date before it had every block")
    return older


def run(bitcoind, directory):
    network, here = Regtest(), SimpleNamespace(address="127.0.0.1", runner="127.0.0.1")
    with ExitStack() as stack:
        def start(options):
            node = Bitcoind(Operator(directory), (), bitcoind, network, options)
            node.start()
            stack.callback(node.stop)
            return node

        def answers():
            try:
                return chain.call("getblockcount")
            except (OSError, RegtestError):
                return None
        miner = start(network.outsider_options(here))
        party = start([*network.party_options("127.0.0.1"), "-prune=1", "-fastprune"])
        chain = BitcoinRPC(miner.rpc_port, miner.cookie)
        network.open(chain)
        own = connect({"rpc_port": party.rpc_port, "cookie": party.cookie}, network.terms)
        open_wallet(own, WALLET)
        own.call("createwallet", "stays-closed")
        address = own.call("getnewaddress", "", "bech32m", wallet=WALLET)
        network.purse.pay({address: COINS["depositor"]})
        network.mine()
        catch_up(own, answers())

        own.call("submitheader", chain.call("generateblock", "raw(51)", [], False)["hex"][:160])
        info = own.call("getblockchaininfo")
        require(info["headers"] == info["blocks"] + 1 and in_step(own), "A header without its block stops the program")
        print("PASS: the node counts as up to date although it knows a header without its block", flush=True)

        party.stop()
        chain.call("generatetodescriptor", MISSED_BLOCKS, "raw(51)", timeout=60)
        party.start()
        older = catch_up(own, answers())
        require(older, "The node never showed its old chain")
        print(f"PASS: {older} looks at a node that missed {MISSED_BLOCKS} blocks came too early, and none was believed",
              flush=True)
        own.call("pruneblockchain", answers() - 288)
        require(own.call("listwallets") == [WALLET], "The node did not open the party's wallet")
        try:
            own.call("loadwallet", "stays-closed")
        except RegtestError as error:
            require(str(error).endswith("RPC error -4"), str(error))
        else:
            raise RegtestError("The node had not pruned the blocks that the other wallet lacks")
        print("PASS: the node had the party's wallet open, and could not open one that had stayed closed", flush=True)

        # The coin has to be on the disk, and nobody may hear of the funding before the crash.
        party.stop()
        miner.stop()
        party.start()
        connect({"rpc_port": party.rpc_port, "cookie": party.cookie}, network.terms)
        funded = own.call("walletcreatefundedpsbt", [], [{address: bitcoin_amount(network.terms.vault_sats)}], 0,
                          {"fee_rate": 2 * network.terms.feerate}, True, wallet=WALLET)
        raw = own.call("walletprocesspsbt", funded["psbt"], wallet=WALLET)["hex"]
        txid = own.call("sendrawtransaction", raw)
        party.cut_power()
        miner.start()
        wait_until(answers, time.monotonic() + 40, 0.1, "The mining node is not ready")
        catch_up(own, answers())
        own.call("getwalletinfo", wallet=WALLET)
        require(txid in own.call("getrawmempool") and txid not in chain.call("getrawmempool"),
                "Expected a funding that only the party's node has")
        outpoint = {"txid": txid, "vout": 0}
        program = SimpleNamespace(rpc=own, outpoint=outpoint, record={"funding_tx": raw})
        try:
            Depositor.funding_block(program)
        except NotYet as error:
            require(str(error) == NO_BLOCK, str(error))
        else:
            raise RegtestError("The funding is in a block already")
        wait_until(lambda: txid in chain.call("getrawmempool"), time.monotonic() + 40, 0.1,
                   "The peer did not hear of the funding")
        network.mine()
        catch_up(own, answers())
        require(Depositor.funding_block(program).height == answers(), "The program does not find the funding")
        print("PASS: after a crash the peer heard of the funding as soon as the program looked for it", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("bitcoind", type=Path)
    parser.add_argument("directory", type=Path, help="an empty directory for the nodes' files")
    args = parser.parse_args()
    run(args.bitcoind, args.directory)


if __name__ == "__main__":
    main()
