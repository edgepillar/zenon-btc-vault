"""Installs the light vault's relayer with the commands on its page, and lets systemd start it. Only on a runner of CI.
A rehearsal on mainnet's blocks also builds the module with the page's commands.

The commands run as they stand, but for the checkout, which takes the place of the clone, and the webhook's token, which
nobody is there to type. No Zenon node and no gateway answers here, so the service gets as far as asking for its node,
tells the operator's webhook and goes on asking. With a configuration that it cannot start with it stays down, and its
failure unit tells the webhook. A deposit's program, which waits for more than a day, is started again until its node is
up, and the line for a watcher's crontab reports nothing. At last a second vault's relayer starts beside the first one.

A run on the devnet lets the same commands install its relayer, step by step, with light-service.ts:

    python3 -m tests.install_light_relayer key DEVNET MODULE
    python3 -m tests.install_light_relayer units
    python3 -m tests.install_light_relayer start

Before the first one DEVNET holds the programs, and MODULE is the module's file without its ending, beside which its
interface and its rules lie. Before the second one relayer.json and webhook.json are in the home directory. This one
builds the module for mainnet in ~/vault-build, with a root from the Bitcoin node at PORT, and prints what the commands
print while they run. Then it builds the module again in ~/again as somebody else would, with that root's height and the
node at OTHER_PORT, and compares the two:

    python3 -m tests.install_light_relayer build PORT COOKIE OTHER_PORT OTHER_COOKIE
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

from vault_evidence import light_rules

ROOT = Path(__file__).resolve().parents[1]
PAGE = (ROOT / "research/zeno-multi-asset-vault/contract-light-client/README.md").read_text(encoding="utf-8")
UNIT = "spv-relayer@light.service"
TOKEN = os.environ.get("ALERT_TOKEN", "token-of-this-run")
CLONE = "sudo git clone https://github.com/edgepillar/zenon-btc-vault.git /opt/zenon-btc-vault\n"
# What the build leaves beside a module, for one that nobody has built.
INTERFACE = {"interface_version": 1, "encoding": "zeno-v1", "code_hash": "00" * 32, "methods": [], "events": [],
             "errors": [], "storage": [], "on_deposit": None}
RULES = {"codeHash": "00" * 32, **light_rules.read(
    (ROOT / "research/zeno-multi-asset-vault/contract-light-client/src/mainnet.rs").read_text(encoding="utf-8"))}


def shown(heading, language):
    """The page's blocks below a heading, up to the next one."""
    section = re.split(r"^##+ .*\n", PAGE.split(f"# {heading}\n")[1], maxsplit=1, flags=re.M)[0]
    return re.findall(rf"```{language}\n(.*?)```", section, re.S)


BUILD, AGAIN = shown("Building the module", "sh")
SERVICE_KEY, UNITS, TRY, START = shown("As a service", "sh")
WAITS, = shown("A deposit and its refund", "sh")
CRON, = shown("Watching from outside", "crontab")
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
    asked = ["systemctl", "show", UNIT, "--property=ActiveState,Result,ExecMainCode,ExecMainStatus"]
    return dict(line.split("=", 1) for line in run(" ".join(asked)).splitlines())


def until(what, found, seconds=90):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if value := found():
            return value
        time.sleep(1)
    print(run(f"sudo journalctl -u {UNIT} -u spv-relayer-failure@light.service -u vault-deposit --no-pager"))
    raise SystemExit(f"Timed out waiting for {what}")


def webhook():
    """An operator's webhook on this machine, what it has got, and whether it takes the token."""
    got, accepts = [], threading.Event()
    accepts.set()

    class Hook(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            if accepts.is_set():
                got.append((self.path, self.headers["Authorization"], json.loads(body)))
            self.send_response(204 if accepts.is_set() else 401)
            self.end_headers()

        def log_message(self, *_):
            pass

    server = HTTPServer(("127.0.0.1", 0), Hook)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server.server_port, got, accepts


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


def install_module(built):
    """Puts what the programs need of a module where the relayer's configuration has it."""
    vault = RELAYER["vault"]
    run("\n".join(f"sudo install -m 0644 '{built}.{part}.json' {vault[part]}" for part in ("interface", "rules")))


def with_root(height):
    """The commands with which somebody builds the module again, in a directory of their own."""
    asked, = re.findall(r"^python3 .*\n", BUILD, re.M)
    assert AGAIN.count(" 981360 ") == 1
    return BUILD.replace(asked, AGAIN.replace(" 981360 ", f" {height} ")).replace("$HOME/", "$HOME/again/")


def build(port, cookie, other_port, other_cookie):
    def run_with(commands, port, cookie):
        node = " 8332 /var/lib/bitcoind/.cookie "
        assert commands.count(node) == 1
        subprocess.run(["bash", "-euxo", "pipefail", "-c", commands.replace(node, f" {port} '{cookie}' ")], check=True)

    home = Path.home()
    check_out()
    run_with(BUILD, port, cookie)
    (home / "again").mkdir()
    run_with(with_root(json.loads((home / "root.json").read_text())["root"]), other_port, other_cookie)
    module = "vault-build/sdk/examples/btc_vault_light/artifacts/btc_vault_light_mainnet.wasm"
    assert (home / module).read_bytes() == (home / "again" / module).read_bytes(), "Two builds from one root differ"


def step(name, *places):
    """One of the steps for a run on the devnet."""
    if name == "key":
        devnet, module = places
        prepare()
        check_out()
        # A devnet that runs keeps more there than the programs need.
        run(f"sudo install -d /opt/spv-relayer\n"
            f"sudo cp -R '{devnet}'/{{package.json,node_modules,flows,src}} /opt/spv-relayer/")
        install_module(module)
        return {"address": address_of(run(SERVICE_KEY)), "relayer": RELAYER, "hook": HOOK}
    printed = run({"units": UNITS, "start": START}[name])
    assert name == "start" or "\nLIGHT_RELAYER_CHECKED {" in f"\n{printed}"
    return {}


def owner(address):
    """What a depositor and somebody outside leave running, here without a node that answers."""
    home = Path.home()
    deposit, status = (json.loads(shown(heading, "json")[0])
                       for heading in ("A deposit and its refund", "Watching from outside"))
    deposit["key"].update(file=str(home / "owner.key.json"), passwordFile=str(home / "owner.password"), address=address)
    (home / "deposit.json").write_text(json.dumps(deposit))
    (home / "status.json").write_text(json.dumps(status))
    # A depositor whose vault has lost its relayer runs one by hand. This has a key already, and needs no other here.
    relayer = json.loads(json.dumps(RELAYER))
    del relayer["key"]["passwordCredential"]
    relayer["key"].update(deposit["key"])
    relayer["budget"]["state"], relayer["alert"] = str(home / "budget.json"), ["/usr/bin/true"]
    (home / "relayer.json").write_text(json.dumps(relayer))
    check, = (line for line in shown("Installing the programs", "sh")[-1].splitlines() if " --check " in line)
    assert "LIGHT_RELAYER_CHECKED " in run(f"cd /opt/spv-relayer\n{check}")
    run(WAITS)
    journal = ["sudo", "journalctl", "--unit=vault-deposit", "--output=cat", "--no-pager"]
    missed = "LIGHT_DEPOSIT_FAILED The Zenon node does not answer: "
    until("the deposit's program to be started again",
          lambda: subprocess.check_output(journal, text=True).count(missed) > 1, 240)
    run(" ".join(journal) + "\nsudo systemctl stop vault-deposit")
    # It ran as its owner, and leaves the name free for the next one.
    assert run("systemctl show vault-deposit --property=LoadState --value") == "not-found\n"

    schedule, command = re.fullmatch(r"((?:\S+ ){5})(.*)\n", CRON).groups()
    assert schedule == "*/5 * * * * " and "%" not in command
    # cron gives a command no more than this. With the program's own status nothing went to the monitor.
    done = subprocess.run(["/bin/sh", "-c", command], env={"HOME": str(home), "PATH": "/usr/bin:/bin"}, check=False)
    said = (home / "status.log").read_text()
    print("The watcher says:", said)
    assert done.returncode == 1 and "\nLIGHT_STATUS_FAILED The Zenon node does not answer: " in f"\n{said}", done


def second(relayer, hook, got):
    """The relayer of another vault on the same machine, by the same commands with its name in place of the first's."""
    files, home = Path("/opt/spv-relayer/second"), Path.home() / "second"

    def named(text):
        return text.replace("spv-relayer/light", "spv-relayer/second").replace("@light.service", "@second.service")

    def again(commands):
        return run(f"export HOME='{home}'\n{named(commands)}")

    home.mkdir()
    user, key = SERVICE_KEY.split("\n", 1)
    assert user.startswith("sudo useradd ")
    relayer = json.loads(named(json.dumps(relayer)))
    relayer["key"]["address"] = address_of(again(key))
    run(f"sudo install -d {files}")
    for part in ("interface", "rules"):
        shared = relayer["vault"][part]
        relayer["vault"][part] = str(files / Path(shared).name)
        run(f"sudo install -m 0644 {shared} {files}/")
    (home / "relayer.json").write_text(json.dumps(relayer))
    (home / "webhook.json").write_text(json.dumps({**hook, "source": "second"}))
    assert "\nLIGHT_RELAYER_CHECKED {" in f"\n{again(UNITS)}"
    again(START)
    alert = until("the second relayer to miss its Zenon node", lambda: next(
        (alert for _, _, alert in got if alert["source"] == "second"), None))
    assert (alert["key"], alert["state"]) == ("failed", "raised"), got
    states = run("systemctl is-active spv-relayer@light.service spv-relayer@second.service").split()
    assert states == ["active", "active"], states


def main():
    # As on a machine whose administrator lets nobody read what somebody else makes. `sudo` takes the second of these where
    # PAM sets it, and the first one elsewhere.
    os.umask(0o077)
    run("sudo sed -i -E 's/^UMASK.*/UMASK 077/' /etc/login.defs")
    prepare()
    member, = shown("Your nodes", "sh")
    assert "bitcoin" in run(member + 'id --name --groups "$USER"').split()
    # Nobody has built the module here, so the second block has nothing to copy.
    install, remove, _, owner_key, _ = shown("Installing the programs", "sh")
    assert install.count(CLONE) == 1
    install = install.replace(CLONE, f"sudo cp -R '{ROOT}' /opt/zenon-btc-vault\n")
    run(install)
    owned = address_of(run(owner_key))

    relayer, hook = json.loads(json.dumps(RELAYER)), dict(HOOK)
    port, got, accepts = webhook()
    address = address_of(run(SERVICE_KEY))
    relayer["key"]["address"] = address
    hook["url"] = f"http://127.0.0.1:{port}/hooks/relayer"
    home = Path.home()
    (home / "relayer.json").write_text(json.dumps(relayer))
    (home / "webhook.json").write_text(json.dumps(hook))
    for part, content in (("interface", INTERFACE), ("rules", RULES)):
        (home / f"module.{part}.json").write_text(json.dumps(content))
    install_module(home / "module")
    checked = {"caller": address, "contract": relayer["vault"]["contract"], "spent": 0}
    assert f"LIGHT_RELAYER_CHECKED {json.dumps(checked, separators=(',', ':'))}\n" in run(UNITS)

    # The command ends once the webhook has taken the alert, and fails if it does not take it.
    run(TRY)
    (_, authorization, alert), = got
    print("The webhook got:", alert)
    assert (authorization, alert["key"], alert["state"]) == (f"Bearer {TOKEN}", "unit-failed", "raised")
    got.clear()
    accepts.clear()
    assert run(f"if {TRY.strip()}; then echo taken; else echo refused; fi") == "refused\n"
    accepts.set()

    run(START)
    until("the relayer to miss its Zenon node", lambda: got)
    print("The webhook got:", got[0][2])
    assert {**got[0][2], "message": "", "text": ""} == {
        "source": "light", "key": "failed", "state": "raised", "message": "", "text": ""}
    assert got[0][2]["message"].startswith("The Zenon node does not answer: ")
    assert state()["ActiveState"] == "active"
    run(f"sudo systemctl stop {UNIT}")
    now = state()
    assert (now["ActiveState"], now["ExecMainCode"], now["ExecMainStatus"]) == ("inactive", "1", "0"), now
    # The next one can tell the end of this alert.
    kept = json.loads(run(f"sudo cat {relayer['budget']['state']}"))
    assert kept == {"spent": [], "raised": ["failed"]}, kept
    assert len(got) == 1, got
    got.clear()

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

    # The programs of another commit take the place of these. What the relayer has of its own stays.
    relayer["key"]["index"] = 0
    (home / "relayer.json").write_text(json.dumps(relayer))
    run(remove + install)
    install_module(home / "module")
    assert f"LIGHT_RELAYER_CHECKED {json.dumps(checked, separators=(',', ':'))}\n" in run(UNITS)
    run(START)
    until("the relayer to miss its Zenon node again", lambda: len(got) > 1)
    assert got[1][2]["key"] == "failed", got
    second(relayer, hook, got)
    owner(owned)


if __name__ == "__main__":
    if os.environ.get("GITHUB_ACTIONS") != "true":
        raise SystemExit("This installs a service on the machine, so it runs on a runner of CI only")
    if sys.argv[1:2] == ["build"]:
        build(*sys.argv[2:])
    elif sys.argv[1:]:
        print(json.dumps(step(*sys.argv[1:])))
    else:
        main()
