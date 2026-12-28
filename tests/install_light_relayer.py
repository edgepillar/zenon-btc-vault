"""Installs the light vault's relayer with the commands on its page, and lets systemd start it. Only on a runner of CI.
A rehearsal on mainnet's blocks also builds the module with the page's commands.

The commands run as they stand, but for the checkout, which takes the place of the clone, and the webhook's token, which
nobody is there to type. No Zenon node and no gateway answers here, so the service gets as far as asking for its node,
and systemd has it wait for the next try. With a configuration that it cannot start with it stays down, and its
failure unit tells the operator's webhook.

A run on the devnet lets the same commands install its relayer, step by step, with light-service.ts:

    python3 -m tests.install_light_relayer key DEVNET INTERFACE
    python3 -m tests.install_light_relayer units
    python3 -m tests.install_light_relayer start

Before the first one DEVNET holds the programs, and INTERFACE is the module's. Before the second one relayer.json and
webhook.json are in the home directory. This one builds the module for mainnet in ~/vault-build, with a root from the
Bitcoin node at PORT, and prints what the commands print while they run:

    python3 -m tests.install_light_relayer build PORT COOKIE
"""

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
PAGE = (ROOT / "research/zeno-multi-asset-vault/contract-light-client/README.md").read_text(encoding="utf-8")
UNIT = "spv-relayer@light.service"
TOKEN = os.environ.get("ALERT_TOKEN", "token-of-this-run")
CLONE = "sudo git clone https://github.com/edgepillar/zenon-btc-vault.git /opt/zenon-btc-vault\n"
INTERFACE = {"interface_version": 1, "encoding": "zeno-v1", "code_hash": "00" * 32, "methods": [], "events": [],
             "errors": [], "storage": [], "on_deposit": None}


def shown(heading, language):
    """The page's blocks below a heading, up to the next one."""
    section = re.split(r"^##+ .*\n", PAGE.split(f"# {heading}\n")[1], maxsplit=1, flags=re.M)[0]
    return re.findall(rf"```{language}\n(.*?)```", section, re.S)


BUILD, = shown("Building the module", "sh")
SERVICE_KEY, UNITS, START = shown("As a service", "sh")
RELAYER, HOOK = (json.loads(shown(heading, "json")[0]) for heading in ("Running a relayer", "As a service"))


def run(commands):
    """Runs commands as an operator's shell would, but ends at the first that fails, and returns what they print."""
    print(commands, flush=True)
    asks = f"systemd-ask-password() {{ printf %s {TOKEN}; }}\n"
    done = subprocess.run(["bash", "-euo", "pipefail", "-c", asks + commands], stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, text=True)
    print(done.stdout, flush=True)
    done.check_returncode()
    return done.stdout


def state():
    asked = ["systemctl", "show", UNIT, "--property=ActiveState,SubState,Result,ExecMainCode,ExecMainStatus"]
    return dict(line.split("=", 1) for line in run(" ".join(asked)).splitlines())


def until(what, found, seconds=90):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if value := found():
            return value
        time.sleep(1)
    print(run(f"sudo journalctl -u {UNIT} -u spv-relayer-failure@light.service --no-pager"))
    raise SystemExit(f"Timed out waiting for {what}")


def webhook():
    """An operator's webhook on this machine, and what it has got."""
    got = []

    class Hook(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            got.append((self.path, self.headers["Authorization"], json.loads(body)))
            self.send_response(204)
            self.end_headers()

        def log_message(self, *_):
            pass

    server = HTTPServer(("127.0.0.1", 0), Hook)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server.server_port, got


def address_of(printed):
    address = json.loads(re.search(r"^VAULT_KEY (.*)$", printed, re.M)[1])["address"]
    assert re.fullmatch(r"z1[0-9a-z]{38}", address), address
    return address


def prepare():
    """What the page takes for granted: Node.js where the template looks for it, and a node's group."""
    run(f"sudo ln -sfn '{shutil.which('node')}' /usr/bin/node\nsudo groupadd --system --force bitcoin")


def check_out():
    """Puts this checkout where the page clones the repository, and like that it belongs to root."""
    run(f"[[ -e /opt/zenon-btc-vault ]] || sudo cp -R '{ROOT}' /opt/zenon-btc-vault")


def build(port, cookie):
    node = " 8332 /var/lib/bitcoind/.cookie "
    assert BUILD.count(node) == 1
    check_out()
    subprocess.run(["bash", "-euxo", "pipefail", "-c", BUILD.replace(node, f" {port} '{cookie}' ")], check=True)


def step(name, *places):
    """One of the steps for a run on the devnet."""
    if name == "key":
        devnet, interface = places
        prepare()
        check_out()
        # A devnet that runs keeps more there than the programs need.
        run(f"sudo install -d /opt/spv-relayer\n"
            f"sudo cp -R '{devnet}'/{{package.json,node_modules,flows,src}} /opt/spv-relayer/\n"
            f"sudo install -m 0644 '{interface}' {RELAYER['vault']['interface']}")
        return {"address": address_of(run(SERVICE_KEY)), "relayer": RELAYER, "hook": HOOK}
    printed = run({"units": UNITS, "start": START}[name])
    assert name == "start" or "\nLIGHT_RELAYER_CHECKED {" in f"\n{printed}"
    return {}


def main():
    prepare()
    member, = shown("Your nodes", "sh")
    assert "bitcoin" in run(member + 'id --name --groups "$USER"').split()
    # Nobody has built the module here, so the second block has nothing to copy.
    install, _, owner_key, _ = shown("Installing the programs", "sh")
    assert install.startswith(CLONE)
    run(install.replace(CLONE, f"sudo cp -R '{ROOT}' /opt/zenon-btc-vault\n"))
    address_of(run(owner_key))

    relayer, hook = json.loads(json.dumps(RELAYER)), dict(HOOK)
    port, got = webhook()
    address = address_of(run(SERVICE_KEY))
    relayer["key"]["address"] = address
    hook["url"] = f"http://127.0.0.1:{port}/hooks/relayer"
    home = Path.home()
    (home / "relayer.json").write_text(json.dumps(relayer))
    (home / "webhook.json").write_text(json.dumps(hook))
    # The configuration names the module's interface.
    (home / "interface.json").write_text(json.dumps(INTERFACE))
    run(f"sudo install -m 0644 '{home}/interface.json' {relayer['vault']['interface']}")
    checked = {"caller": address, "contract": relayer["vault"]["contract"], "spent": 0}
    assert f"LIGHT_RELAYER_CHECKED {json.dumps(checked, separators=(',', ':'))}\n" in run(UNITS)

    run(START)
    failure = until("the relayer to miss its Zenon node", lambda: re.search(
        r"LIGHT_RELAYER_FAILED (.*)", run(f"sudo journalctl -u {UNIT} --no-pager -o cat")))
    print("The relayer says:", failure[1])
    until("systemd to try again later", lambda: state()["SubState"] == "auto-restart", 20)
    run(f"sudo systemctl stop {UNIT}")
    now = state()
    assert (now["ActiveState"], now["ExecMainCode"], now["ExecMainStatus"]) == ("inactive", "1", "1"), now
    assert got == [], got

    # A configuration that it cannot start with. systemd does not try that again, and the operator hears of it.
    relayer["key"]["index"] = 1
    (home / "relayer.json").write_text(json.dumps(relayer))
    run(f"sudo install -o spv-relayer -m 0400 '{home}/relayer.json' /etc/spv-relayer/light/\n"
        f"sudo systemctl start {UNIT}")
    until("the failure unit to tell the webhook", lambda: got)
    now = state()
    assert (now["ActiveState"], now["Result"], now["ExecMainStatus"]) == ("failed", "exit-code", "78"), now
    (path, authorization, alert), = got
    assert (path, alert["key"], alert["state"], alert["source"]) == ("/hooks/relayer", "unit-failed", "raised", "light")
    assert authorization == f"Bearer {TOKEN}"
    print("The webhook got:", alert)


if __name__ == "__main__":
    if os.environ.get("GITHUB_ACTIONS") != "true":
        raise SystemExit("This installs a service on the machine, so it runs on a runner of CI only")
    if sys.argv[1:2] == ["build"]:
        build(*sys.argv[2:])
    elif sys.argv[1:]:
        print(json.dumps(step(*sys.argv[1:])))
    else:
        main()
