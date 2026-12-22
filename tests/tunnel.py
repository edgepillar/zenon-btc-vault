"""Joins the two runners of a workflow run over WireGuard, so that each can connect to the other.

A runner is behind a NAT and accepts no connections. So each asks STUN servers where others see one of its UDP ports,
and `open` puts the answer on its card, which the workflow keeps as an artifact. `join` waits for the other's card.
WireGuard then sends from that same port until its packets pass both NATs.

This needs NATs that show every peer the same port. That of a runner on Azure does, and that of one on AWS does not: on
2026-12-22 it was so for ten and for six of sixteen runners. `check` finds out before a run has done anything else.
"""

import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import secrets
import socket
import struct
import subprocess
import time

from regtest import require

ADDRESSES = {"depositor": "10.97.0.1", "counterparty": "10.97.0.2"}
PORT, DEVICE = 51_820, "lane-a"
STUN_SERVERS = [("stun.l.google.com", 19_302), ("stun.cloudflare.com", 3_478)]
STUN_COOKIE, XOR_MAPPED_ADDRESS = 0x2112A442, 0x0020


def read_answer(answer, number):
    """The address and port in a STUN server's answer to the request with this number (RFC 8489), or None."""
    if len(answer) < 20 or answer[4:20] != struct.pack("!I", STUN_COOKIE) + number:
        return None
    start = 20
    while start + 4 <= len(answer):
        kind, size = struct.unpack("!HH", answer[start:start + 4])
        value = answer[start + 4:start + 4 + size]
        if kind == XOR_MAPPED_ADDRESS and len(value) == 8:
            port, address = struct.unpack("!HI", value[2:])
            return socket.inet_ntoa(struct.pack("!I", address ^ STUN_COOKIE)), port ^ STUN_COOKIE >> 16
        start += 4 + size + -size % 4
    return None


def seen_address(udp, server):
    number = secrets.token_bytes(12)
    for _ in range(10):
        udp.sendto(struct.pack("!HHI", 1, 0, STUN_COOKIE) + number, server)
        try:
            answer = read_answer(udp.recv(2_048), number)
        except socket.timeout:
            continue
        if answer:
            return answer
    return None


def find_endpoint():
    """Where every peer sees this machine's port. Each call also keeps the NAT from closing it."""
    with closing(socket.socket(socket.AF_INET, socket.SOCK_DGRAM)) as udp:
        udp.bind(("0.0.0.0", PORT))
        udp.settimeout(1)
        seen = {seen_address(udp, server) for server in STUN_SERVERS}
    require(None not in seen, "A STUN server does not answer")
    require(len(seen) == 1, f"The NAT shows this port to each peer as another one: {sorted(seen)}")
    return list(seen.pop())


def make_key():
    """A private WireGuard key and its public key."""
    private = subprocess.run(["wg", "genkey"], stdout=subprocess.PIPE, text=True, check=True).stdout
    return private, subprocess.run(["wg", "pubkey"], input=private, stdout=subprocess.PIPE, text=True,
                                   check=True).stdout.strip()


def join(own_address, key_file, address, public_key, endpoint, seconds=120):
    """Brings the tunnel up, and waits until the other machine answers."""
    host, port = endpoint
    for command in (["ip", "link", "add", DEVICE, "type", "wireguard"],
                    ["wg", "set", DEVICE, "listen-port", str(PORT), "private-key", str(key_file),
                     "peer", public_key, "endpoint", f"{host}:{int(port)}", "allowed-ips", f"{address}/32",
                     "persistent-keepalive", "5"],
                    ["ip", "address", "add", own_address, "peer", address, "dev", DEVICE],
                    # Small enough for any path between two data centers.
                    ["ip", "link", "set", DEVICE, "mtu", "1280", "up"]):
        subprocess.run(["sudo", "-n", *command], check=True)
    deadline = time.monotonic() + seconds
    while subprocess.run(["ping", "-c", "1", "-W", "1", address], stdout=subprocess.DEVNULL).returncode:
        require(time.monotonic() < deadline, "The other machine does not answer")


def open_port(card, key_file):
    """Makes this machine's key. Puts on its card what the other one needs."""
    private, public = make_key()
    key_file.write_text(private, encoding="ascii")
    (card / "tunnel.json").write_text(json.dumps({"public_key": public, "endpoint": find_endpoint()}))


def has_failed(jobs, name):
    return any(job["name"] == name and job["conclusion"] not in (None, "success") for job in jobs)


def fetch_card(party, own_card, card, seconds=900):
    """Waits for the other machine's card, an artifact of the same workflow run."""
    run, repository = os.environ["GITHUB_RUN_ID"], os.environ["GITHUB_REPOSITORY"]
    endpoint = json.loads((own_card / "tunnel.json").read_text())["endpoint"]
    deadline = time.monotonic() + seconds
    while subprocess.run(["gh", "run", "download", run, "-R", repository, "-n", f"{party}-card", "-D", str(card)],
                         stderr=subprocess.DEVNULL).returncode:
        jobs = subprocess.run(["gh", "api", f"repos/{repository}/actions/runs/{run}/jobs"], stdout=subprocess.PIPE,
                              check=True).stdout
        require(not has_failed(json.loads(jobs)["jobs"], party), "The other machine has failed")
        require(time.monotonic() < deadline, "The other machine gave no card")
        time.sleep(5)
        require(find_endpoint() == endpoint, "The NAT has given the port another address")


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("step", choices=["check", "open", "join"])
    parser.add_argument("party", choices=sorted(ADDRESSES))
    parser.add_argument("key_file", type=Path, nargs="?", help="where this machine keeps its private key")
    parser.add_argument("own_card", type=Path, nargs="?", help="the directory with what the other machine gets")
    parser.add_argument("card", type=Path, nargs="?", help="a new directory for what the other machine gave")
    args = parser.parse_args()
    os.umask(0o077)
    if args.step == "check":
        find_endpoint()
        return
    if args.step == "open":
        open_port(args.own_card, args.key_file)
        return
    other, = set(ADDRESSES) - {args.party}
    fetch_card(other, args.own_card, args.card)
    join(ADDRESSES[args.party], args.key_file, ADDRESSES[other], **json.loads((args.card / "tunnel.json").read_text()))


if __name__ == "__main__":
    main()
