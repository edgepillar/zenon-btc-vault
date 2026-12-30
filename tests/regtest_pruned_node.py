"""What a real node says of itself reaches those who depend on it.

The owner of a deposit asks a pruned node, which no longer has the block of the payment. The program then says which
block is missing, also when it reads one block after another. A block that the node still has is proven as usual. And
when the node refuses a chain that is much longer than its own, it warns of that, and the relayer's operator hears it.

    python3 -B -m tests.regtest_pruned_node <empty directory> <bitcoind>
"""

import argparse
from pathlib import Path
from types import SimpleNamespace

from regtest import RegtestError, require, start_regtest
from tests import regtest_vault_spv_core as core
from vault_evidence.light_owner import Node
from vault_evidence.light_relayer import choose, look_all

# Small files for the blocks, some 250 in each.
OPTIONS = ("-fastprune", "-prune=1")
BLOCKS, PRUNED = 1_500, 1_000


def says(rpc, low, txid, expected):
    try:
        Node(rpc, low).find([txid])
    except RegtestError as error:
        require(expected in str(error), f"Expected '{expected}', not '{error}'")
    else:
        raise RegtestError(f"Expected '{expected}'")


def warns(rpc, height):
    """The node refuses its ten newest blocks, and later takes them back."""
    root = SimpleNamespace(height=height, hash=bytes.fromhex(rpc.call("getblockhash", height))[::-1])
    tip = rpc.call("getblockcount")
    refused = [rpc.call("getblockhash", at) for at in (tip, tip - 9)]
    require(choose(look_all([rpc], root)) == (1, {}), "Expected a node that warns of nothing")
    for block in refused:
        rpc.call("invalidateblock", block)
    _, alerts = choose(look_all([rpc], root))
    # Up to version 30 Core has other words for it.
    said = "Found invalid chain", "We do not appear to fully agree with our peers"
    require(list(alerts) == ["node-1-warns"] and alerts["node-1-warns"].removeprefix("Node 1 warns: ").startswith(said),
            f"Expected the node's own warning, not {alerts}")
    rpc.call("reconsiderblock", refused[1])
    require(rpc.call("getblockcount") == tip and choose(look_all([rpc], root)) == (1, {}),
            "Expected the warning to end with its cause")
    print("PASS: " + alerts["node-1-warns"], flush=True)


def run(bitcoind, datadir):
    with start_regtest(bitcoind, datadir, disable_wallet=True, options=OPTIONS[:1]) as rpc:
        address = rpc.call("decodescript", core.MINER_SCRIPT.hex())["address"]
        for _ in range(0, BLOCKS, 100):
            rpc.call("generatetoaddress", 100, address, timeout=60)
    with start_regtest(bitcoind, datadir, resume=True, disable_wallet=True, options=OPTIONS) as rpc:
        lowest = rpc.call("pruneblockchain", PRUNED) + 1
        require(100 < lowest <= PRUNED + 1, f"Expected a pruned node, and it keeps all from {lowest} on")
        # Every coinbase output is unspent, so the node knows its block without reading it.
        lost, kept = (rpc.call("getblockheader", rpc.call("getblockhash", height))["merkleroot"]
                      for height in (lowest - 1, lowest))
        block = rpc.call("getblockhash", lowest - 1)
        says(rpc, 0, bytes.fromhex(lost)[::-1], f"The node does not have block {lowest - 1}. If it has pruned that, "
             f"`getblockfrompeer {block}`")
        says(rpc, 100, bytes(32), f"The node does not have block {lowest - 1}, and no block above that holds")
        _, height, *_ = Node(rpc).find([bytes.fromhex(kept)[::-1]])
        require(height == lowest, "Expected the lowest block that the node keeps")
        print(f"PASS: a node that keeps blocks from {lowest} on says that it lacks block {lowest - 1}", flush=True)
        warns(rpc, lowest)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("datadir", type=Path)
    parser.add_argument("bitcoind", type=Path)
    args = parser.parse_args()
    run(args.bitcoind, args.datadir)


if __name__ == "__main__":
    main()
