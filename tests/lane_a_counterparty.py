"""Run the Lane A counterparty for the swap harness, apart from the depositor.

The harness plays both operators. What it does for the counterparty's
operator, it does with that party's own files: its signer's state, its TLS
key and its payout policy. The parties exchange only their certificates.

On a runner that `.github/scripts/lane-a-peer-host.sh` prepared, the
counterparty is another system user with its own copy of the signer, in a
network namespace of its own. Elsewhere it is a process of the same user on
loopback, with the same commands.
"""

from contextlib import contextmanager
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from regtest import RegtestError, require
from regtest_taproot import REFUND_DELAY
from vault_evidence import lane_a_peer
from vault_evidence.lane_a_peer import PEER_REQUESTS, PinnedTls, request_peer


def channel(stream):
    """A request function over one line-delimited JSON stream to a signer."""
    def invoke(op, *, error=None, **fields):
        request = json.dumps({"op": op, **fields}, separators=(",", ":"))
        require(len(request) < 8_192, "Oversize adaptor request")
        stream.write(request + "\n")
        stream.flush()
        response = stream.readline(8_193)
        require(0 < len(response) <= 8_192 and response.endswith("\n"), "Invalid adaptor response")
        response = json.loads(response)
        if error:
            require(response == {"error": error}, f"Expected adaptor refusal: {error}")
        else:
            require(set(response) == {"result"}, f"Adaptor operation failed: {response.get('error', op)}")
            return response["result"]
    return invoke


class ProcessStream:
    def __init__(self, process):
        self.process = process

    def write(self, line):
        self.process.stdin.write(line)

    def flush(self):
        self.process.stdin.flush()

    def readline(self, limit):
        return self.process.stdout.readline(limit)


class PeerStream:
    """Sends each request to the counterparty on an authenticated connection of its own.

    A party closes a connection whose next request takes too long, and a swap can wait hours for a block.
    """

    def __init__(self, address, tls):
        self.address, self.tls = address, tls

    def write(self, line):
        self.line = line.encode("ascii")

    def flush(self):
        self.response = request_peer(self.address, self.line, self.tls)

    def readline(self, limit):
        return self.response.decode("ascii")


def stop(process, name, expected=0):
    process.stdin.close()
    try:
        status = process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()
        raise RegtestError(f"{name} did not stop")
    require(status == expected, f"{name} exited unexpectedly")


class Operator:
    """Runs one party's commands on its own files, as another user if `prefix` says so."""

    def __init__(self, base, prefix=()):
        self.prefix = list(prefix)
        self.home = Path(self.run("mktemp", "-d", "-p", str(base)).strip())

    def run(self, *command, text=None):
        done = subprocess.run([*self.prefix, *command], input=text, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              text=True, cwd="/", timeout=30)
        require(done.returncode == 0, f"A party's operator could not run {command[0]}")
        return done.stdout

    def write(self, name, text):
        self.run("sh", "-c", 'umask 077 && cat > "$1"', "sh", str(self.home / name), text=text)
        return self.home / name

    def read(self, name):
        return self.run("cat", str(self.home / name))

    def reads(self, path):
        """Whether this party can list a directory or read a file."""
        return subprocess.run([*self.prefix, "test", "-r", str(path)], cwd="/").returncode == 0

    def make_identity(self, name):
        """A self-signed certificate, whose key never leaves this party, and the key's path."""
        certificate, key = self.home / f"{name}.pem", self.home / f"{name}.key"
        self.run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                 "-days", "2", "-subj", f"/CN=lane-a-{name}", "-keyout", str(key), "-out", str(certificate))
        return certificate, key

    def close(self):
        self.run("rm", "-r", str(self.home))


def require_apart(depositor, counterparty, depositor_state):
    """Each party reads its own private directories, so a refusal means more than a failed command, and neither
    reads the other's."""
    require(all(depositor.reads(path) for path in (depositor.home, depositor_state)) and
            counterparty.reads(counterparty.home), "A party cannot read its own files")
    require(not depositor.reads(counterparty.home) and
            not any(counterparty.reads(path) for path in (depositor.home, depositor_state)),
            "One party can read the other's files")


def allow_payout(outpoint, sats, script, refund_delay=REFUND_DELAY):
    """A policy file's text: one agreed vault output, of its whole value, to the agreed recipient, from a vault
    whose only script path is the depositor's refund after the agreed delay."""
    policy = {"outpoint": f"{outpoint['txid']}:{outpoint['vout']}", "sats": sats, "script": script,
              "refund_delay": refund_delay}
    return json.dumps(policy) + "\n"


def refuse_strangers(address, stranger):
    """The party answers neither another certificate nor a connection without TLS."""
    for tls in (stranger, None):
        try:
            response = request_peer(address, b'{"op":"public_key"}\n', tls, timeout=15)
        except OSError:
            continue
        require(b"result" not in response, "The counterparty answered a stranger")


class Counterparty:
    """The counterparty's requests: those of the signing round go over the network, as the depositor's, and
    the others go to the party's process, as its own operator's."""

    def __init__(self, operator, peer, own):
        self._operator, self.peer, self._own = operator, peer, own

    def __call__(self, op, **fields):
        return (self.peer if op in PEER_REQUESTS else self._own)(op, **fields)

    def allow_payout(self, *terms, **changes):
        self._operator.write("state/payout-policy", allow_payout(*terms, **changes))


@contextmanager
def counterparty_party(executable, depositor_state):
    """The counterparty in a process of its own, which the depositor reaches only over mutual TLS.

    `depositor_state` is the depositor's private directory, which another user must not be able to read.
    """
    user, host = os.environ.get("LANE_A_PEER_USER"), os.environ.get("LANE_A_PEER_HOST", "127.0.0.1")
    prefix, enter, server = [], [], Path(lane_a_peer.__file__).resolve()
    with tempfile.TemporaryDirectory() as directory:
        base = directory
        if user:
            install, base = Path(os.environ["LANE_A_PEER_INSTALL"]), os.environ["LANE_A_PEER_HOME"]
            executable, server = install / "lane-a-adaptor", install / "lane_a_peer.py"
            prefix = ["sudo", "-n", "-u", user, "--"]
            enter = ["sudo", "-n", "ip", "netns", "exec", user, "setpriv", f"--reuid={user}", f"--regid={user}",
                     "--init-groups", "--no-new-privs"]
        depositor, counterparty = Operator(directory), Operator(base, prefix)
        try:
            if user:
                require_apart(depositor, counterparty, depositor_state)
            counterparty.run("mkdir", "-m", "700", str(counterparty.home / "state"))
            certificate, key = counterparty.make_identity("counterparty")
            own_certificate, own_key = depositor.make_identity("depositor")
            stranger = depositor.make_identity("stranger")
            # The operators exchange their certificates and nothing else.
            trusted = counterparty.write("depositor.pem", depositor.read(own_certificate.name))
            pinned = depositor.write("counterparty.pem", counterparty.read(certificate.name))
            command = [*enter, sys.executable, "-I", "-B", str(server), str(executable), "counterparty",
                       str(counterparty.home / "state"), "--listen", f"{host}:0", "--tls-certificate",
                       str(certificate), "--tls-key", str(key), "--tls-peer", str(trusted)]
            with subprocess.Popen(command, cwd="/", stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, text=True) as process:
                try:
                    announcement = process.stdout.readline(8_193)
                    require(announcement.endswith("\n"), "The counterparty did not announce its port")
                    address = (host, json.loads(announcement)["port"])
                    refuse_strangers(address, PinnedTls(*stranger, pinned, server_side=False))
                    tls = PinnedTls(own_certificate, own_key, pinned, server_side=False)
                    yield Counterparty(counterparty, channel(PeerStream(address, tls)),
                                       channel(ProcessStream(process)))
                finally:
                    stop(process, "Counterparty party")
        finally:
            counterparty.close()
