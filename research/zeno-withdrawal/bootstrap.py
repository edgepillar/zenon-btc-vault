"""Wait for the disposable devnet to pass its height-10 transport switch."""

import json
import re
import subprocess
import sys
import time
from urllib.error import URLError
from urllib.request import ProxyHandler, Request, build_opener


RPC_LIMIT = 64 * 1024
DEVNET_CHAIN_ID = 69
PROJECT = "zeno-devnet"
OPENER = build_opener(ProxyHandler({}))


def frontier(port):
    request = Request(
        f"http://127.0.0.1:{port}",
        data=b'{"jsonrpc":"2.0","id":1,"method":"ledger.getFrontierMomentum","params":[]}',
        headers={"Content-Type": "application/json"},
    )
    try:
        with OPENER.open(request, timeout=4) as response:
            raw = response.read(RPC_LIMIT + 1)
    except (URLError, TimeoutError, ConnectionError):
        return None
    if len(raw) > RPC_LIMIT:
        raise RuntimeError("Devnet bootstrap RPC exceeded its byte limit")
    result = json.loads(raw).get("result")
    if result is None:
        return None
    if result["chainIdentifier"] != DEVNET_CHAIN_ID:
        raise RuntimeError("Devnet bootstrap RPC returned an unexpected chain")
    return result


def wait_for_transport_switch():
    deadline = time.monotonic() + 240
    while True:
        pillar, rpc = frontier(35991), frontier(35997)
        pillar_height = pillar["height"] if pillar else None
        rpc_height = rpc["height"] if rpc else None
        if (
            pillar_height is not None and pillar_height >= 11
            and rpc_height is not None and rpc_height >= 11
            and abs(time.time() - rpc["timestamp"]) <= 60
        ):
            print(f"Devnet transport ready at producer {pillar_height} and RPC {rpc_height}", flush=True)
            return True, pillar_height, rpc_height
        if time.monotonic() >= deadline:
            rpc_age = int(time.time() - rpc["timestamp"]) if rpc else None
            print(f"Devnet transport pending at producer {pillar_height} and RPC {rpc_height} (RPC age {rpc_age}s)",
                  flush=True)
            return False, pillar_height, rpc_height
        time.sleep(5)


def restart_bootstrap_services(services):
    containers = []
    for service in services:
        container = subprocess.check_output(
            [
                "docker", "ps", "--all", "--quiet",
                "--filter", f"label=com.docker.compose.project={PROJECT}",
                "--filter", f"label=com.docker.compose.service={service}",
            ],
            text=True, timeout=10,
        ).strip()
        if re.fullmatch(r"[a-f0-9]{12,64}", container) is None:
            raise RuntimeError(f"Expected one isolated bootstrap container for {service}")
        containers.append(container)
    print(f"Restarting the isolated bootstrap services once ({', '.join(services)})", flush=True)
    subprocess.run(["docker", "restart", "--timeout", "10", *containers], check=True, timeout=75)


def bootstrap_transport():
    ready, producer_height, rpc_height = wait_for_transport_switch()
    if ready:
        return
    services = ("rpc",) if producer_height is not None and producer_height >= 11 else (
        "pillar", "pillar2", "pillar3", "observer", "rpc",
    )
    restart_bootstrap_services(services)
    ready, new_producer, new_rpc = wait_for_transport_switch()
    if not ready and (new_producer or 0) > (producer_height or 0) and (new_rpc or 0) > (rpc_height or 0):
        print("Both isolated nodes advanced after restart. Waiting once more for the transport switch.", flush=True)
        ready, _, _ = wait_for_transport_switch()
    if not ready:
        raise SystemExit("The isolated devnet did not pass the transport switch")


def report_frontiers():
    for role, port in (("producer", 35991), ("rpc", 35997)):
        try:
            tip = frontier(port)
            if tip is not None and type(tip["height"]) is int and type(tip["timestamp"]) is int:
                age = int(time.time()) - tip["timestamp"]
                print(f"VALIDITY_CONFIG_FRONTIER role={role} height={tip['height']} age_seconds={age}", flush=True)
                continue
        except (AttributeError, KeyError, RuntimeError, TypeError, ValueError):
            pass
        print(f"VALIDITY_CONFIG_FRONTIER role={role} status=unavailable", flush=True)


if __name__ == "__main__":
    if sys.argv[1:] == ["--report-frontiers"]:
        report_frontiers()
    else:
        if len(sys.argv) != 1:
            raise SystemExit("Usage: bootstrap.py [--report-frontiers]")
        bootstrap_transport()
