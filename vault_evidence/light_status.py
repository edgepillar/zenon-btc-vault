"""Say how the light client in a vault stands, for anybody who looks from outside with a Bitcoin node of their own.

A relayer's alerts come from the relayer's own machine. This looks at the vault's proven state alone, so it also notices
a relayer that is down. `survey` compares the client with the node's chain and returns what it sees, with one finding
for each thing that needs somebody's attention:

- `node`: the node is below the client's root, so it can say nothing;
- `old`: the node has seen no block for `age` minutes. It may have lost its network, and then it says little about the
  client;
- `warning`: what the node itself warns of, as that it does not know new rules of the network;
- `disconnected`: the node's chain does not hold the client's root. One of the two is on another chain for good;
- `branch`: the client follows a branch that leaves the node's chain;
- `behind`: more than `behind` of the node's blocks are missing in the client;
- `room`: the vault has room for fewer than `room` blocks to come, so it takes no deposit;
- `silent`: no input has reached the client for more than `silent` Momentums, so its clock stands or soon will.

Each can pass by itself, as when two blocks come at the same time, so a watcher looks again before it wakes anybody.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from struct import unpack_from
import sys
import time

from regtest import BitcoinRPC, RegtestError
from vault_evidence.light_owner import AUTHORIZED, REFUNDED, REGISTERED, Vault, vault_key
from vault_evidence.light_relayer import LEVEL, Client, Missing, Node, Place, shared, warned
from vault_evidence.spv_owner import hash_of, known

STATES = {REGISTERED: "registered", AUTHORIZED: "authorized", REFUNDED: "refunded"}


def survey(client, node, momentum, behind, silent, room=0, age=None, now=None, warning=""):
    """What the client shows beside the node's chain, and the findings by key."""
    root, tip = client.root, client.tip
    seen = {"root": root.height, "tip": tip.height, "node": node.height, "lacks": None, "lastInput": client.last,
            "room": client.room // LEVEL, "rootHash": root.hash[::-1].hex(), "tipHash": tip.hash[::-1].hex()}
    findings = {}
    if client.room < LEVEL * room:
        findings["room"] = f"The vault has room for {seen['room']} blocks to come only, so it takes no deposit"
    if momentum - client.last > silent:
        findings["silent"] = f"No input has reached the client for {momentum - client.last} Momentums"
    minutes = 0 if age is None else (now - unpack_from("<I", node.header(node.height), 68)[0]) // 60
    if age is not None and minutes >= age:
        findings["old"] = f"The node has seen no block for {minutes} minutes"
    if warning:
        findings["warning"] = f"The node warns: {warning}"
    if node.height < root.height:
        return seen, {"node": f"The node is at block {node.height}, below the client's root {root.height}", **findings}
    if node.hash(root.height) != root.hash:
        return seen, {"disconnected": f"The node's chain does not hold the client's root {root}", **findings}
    # The highest block that both have, on whichever branch the client has it.
    seen["lacks"] = node.height - shared(client, node).height
    # A node that lies behind says nothing about the blocks above its tip.
    height = min(node.height, tip.height)
    block = Place(tip.hash if height == tip.height else client.hash_at(height), height, 0)
    if block.hash != node.hash(height):
        findings["branch"] = f"The client follows a branch with block {block}, which is not on the node's chain"
    if seen["lacks"] > behind:
        findings["behind"] = f"The client lacks {seen['lacks']} of the node's blocks"
    return seen, findings


def main():
    parser = argparse.ArgumentParser(description="Say how the light client in a vault stands. Standard input holds the "
                                     "Momentum, the values that the survey has asked for by key, in hex, and the "
                                     "limits.")
    parser.add_argument("--rpc-port", type=int, required=True)
    parser.add_argument("--cookie", type=Path, required=True)
    args = parser.parse_args()
    asked = json.load(sys.stdin)
    values = {bytes.fromhex(key): known(value, bytes.fromhex) for key, value in asked["values"].items()}
    txid, state = known(asked.get("txid"), lambda shown: hash_of(shown)[::-1]), None
    try:
        client = Client(values)
        if txid is not None:
            record = client.value(vault_key(txid, 0))
            state = "none" if record is None else STATES[Vault.read(record).state]
        rpc = BitcoinRPC(args.rpc_port, args.cookie)
        seen, findings = survey(client, Node(rpc), asked["momentum"], asked["behind"], asked["silent"],
                                asked.get("room", 0), asked.get("age"), int(time.time()), warned(rpc))
    except Missing as missing:
        print(json.dumps({"missing": missing.key.hex()}))
        return
    except OSError as error:
        raise RegtestError(f"The Bitcoin node did not answer: {error}") from error
    print(json.dumps({**seen, "deposit": state, "findings": findings}))


if __name__ == "__main__":
    main()
