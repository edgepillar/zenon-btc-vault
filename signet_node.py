"""Run Bitcoin Core on the public Signet for the Lane A pilot.

The node only connects out to Signet peers and binds its RPC to loopback. It
starts in manual prune mode, which keeps every block it downloads until
`prune` removes all but the newest. The data directory then holds the chain
state and the recent blocks that the pilot reads, so a cache of it starts
the next run near the tip.

`sync` starts the node, waits until it has validated the chain that its
peers announce or its time runs out, prunes it unless asked not to, stops
it and prints a JSON summary on its last line. It fails if the node did not
sync, after the summary, so that a cache of the pruned directory still
keeps the progress.
"""

import argparse
from contextlib import contextmanager
import json
from pathlib import Path
import socket
import subprocess
import sys
import time

from regtest import BitcoinRPC, RegtestError, require


SIGNET_GENESIS = "00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6"
# Bitcoin Core keeps at least the newest 288 blocks when it prunes.
KEEP_BLOCKS = 288
# A node with fewer outbound peers may follow a tip that the network has left.
MIN_PEERS = 4
PROGRESS_SECONDS = 60
PRUNE_SECONDS = 30 * 60


def synced(info, peers):
    """Whether the node has validated every header that it knows of, on
    Signet, with enough peers to trust that the headers reach the tip."""
    return (info["chain"] == "signet" and not info["initialblockdownload"]
            and info["blocks"] == info["headers"] > 0 and peers >= MIN_PEERS)


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def command(bitcoind, datadir, port, dbcache, walletdir=None):
    """The node's flags. Without `walletdir` it loads no wallet; the pilot's
    wallets stay outside the cached data directory."""
    args = [
        str(bitcoind), "-signet", f"-datadir={datadir}", "-server", "-listen=0",
        "-rpcbind=127.0.0.1", "-rpcallowip=127.0.0.1", f"-rpcport={port}",
        "-prune=1", f"-dbcache={dbcache}", "-printtoconsole=0",
    ]
    return args + ([f"-walletdir={walletdir}"] if walletdir else ["-disablewallet=1"])


@contextmanager
def start_signet(bitcoind, datadir, *, dbcache=450, walletdir=None, startup_seconds=600):
    """A running Signet node and its RPC. A node restored from a cache can
    take minutes to load its chain state before it answers."""
    require(datadir.is_dir(), "Expected a Signet data directory")
    require(walletdir is None or (walletdir.is_dir() and walletdir.resolve() != datadir.resolve()),
            "Keep the wallets in a directory of their own")
    port = free_port()
    node = subprocess.Popen(command(bitcoind, datadir, port, dbcache, walletdir), cwd=datadir,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    rpc = BitcoinRPC(port, datadir / "signet" / ".cookie")
    try:
        deadline = time.monotonic() + startup_seconds
        while True:
            require(node.poll() is None, "Bitcoin Core exited during startup; check signet/debug.log")
            try:
                rpc.call("getblockchaininfo")
                break
            except (OSError, RegtestError):
                require(time.monotonic() < deadline, "Bitcoin Core RPC did not become ready")
                time.sleep(1)
        require(rpc.call("getblockhash", 0) == SIGNET_GENESIS, "The node is not on the default Signet")
        yield rpc
    finally:
        stop(node, rpc)


def stop(node, rpc):
    if node.poll() is None:
        try:
            rpc.call("stop")
        except (OSError, RegtestError):
            node.terminate()
    try:
        node.wait(timeout=300)
    except subprocess.TimeoutExpired:
        node.kill()
        node.wait(timeout=10)


def report(event, **fields):
    """Progress goes to stderr: the pilot's driver keeps stdout for its
    messages to the Zenon side."""
    print(f"SIGNET_{event}", json.dumps(fields, sort_keys=True), file=sys.stderr, flush=True)


def wait_synced(rpc, timeout_seconds):
    """Waits for `synced`, reporting progress each minute, and returns the
    node's last state, its peers, the seconds it waited and whether it
    synced. A busy node can answer an RPC late, so a call that times out
    is retried."""
    start = time.monotonic()
    last = None
    while True:
        try:
            info = rpc.call("getblockchaininfo")
            peers = rpc.call("getconnectioncount")
        except OSError:
            time.sleep(5)
            continue
        elapsed = time.monotonic() - start
        if synced(info, peers) or elapsed >= timeout_seconds:
            return info, peers, elapsed, synced(info, peers)
        if last is None or elapsed - last >= PROGRESS_SECONDS:
            report("PROGRESS", seconds=round(elapsed), blocks=info["blocks"], headers=info["headers"],
                   progress=round(float(info["verificationprogress"]), 6), peers=peers,
                   disk=info["size_on_disk"])
            last = elapsed
        time.sleep(5)


def sync(bitcoind, datadir, *, timeout_seconds, dbcache, prune):
    with start_signet(bitcoind, datadir, dbcache=dbcache) as rpc:
        start = rpc.call("getblockchaininfo")
        report("START", blocks=start["blocks"], headers=start["headers"], disk=start["size_on_disk"],
               version=rpc.call("getnetworkinfo")["subversion"])
        info, peers, seconds, done = wait_synced(rpc, timeout_seconds)
        # A node that has not synced is pruned too, so that the next run
        # resumes from a data directory of about the same size.
        pruned = None
        if prune and info["blocks"] > KEEP_BLOCKS:
            # Deleting the block files of a first sync, about 26 GB, takes
            # longer than an ordinary call.
            pruned = rpc.call("pruneblockchain", info["blocks"] - KEEP_BLOCKS, timeout=PRUNE_SECONDS)
            info = rpc.call("getblockchaininfo")
        tip = rpc.call("getblockheader", info["bestblockhash"])
        return {
            "synced": done, "start_blocks": start["blocks"], "blocks": info["blocks"],
            "headers": info["headers"], "tip": info["bestblockhash"], "tip_time": tip["time"],
            "sync_seconds": round(seconds), "peers": peers, "pruned_below": pruned,
            "disk": info["size_on_disk"],
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subcommands = parser.add_subparsers(dest="command", required=True)
    run = subcommands.add_parser("sync", help="sync, prune and stop the node")
    run.add_argument("bitcoind", type=Path)
    run.add_argument("datadir", type=Path)
    run.add_argument("--timeout-minutes", type=int, default=240)
    run.add_argument("--dbcache", type=int, default=450, help="Bitcoin Core's -dbcache, in MiB")
    run.add_argument("--no-prune", action="store_true")
    args = parser.parse_args()
    try:
        summary = sync(args.bitcoind, args.datadir, timeout_seconds=args.timeout_minutes * 60,
                       dbcache=args.dbcache, prune=not args.no_prune)
    except (RegtestError, OSError) as error:
        parser.exit(1, f"Signet node failed: {error}\n")
    print(json.dumps(summary, sort_keys=True), flush=True)
    if not summary["synced"]:
        parser.exit(1, f"Signet did not sync within {args.timeout_minutes} minutes\n")


if __name__ == "__main__":
    main()
