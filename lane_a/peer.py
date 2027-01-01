"""Run one Lane A party's signer for its operator and, over TCP, for its peer.

The operator reaches every request of the signer on standard input and
output. The peer reaches the signer only over a TCP connection, and only for
the requests of a two-party signing round: the public key, `begin`, `sign`,
`combine` and `discard`. It cannot create the adaptor secret, adapt a
presignature or abort, so the party that holds the secret alone decides when
the payout is completed.

The first line on standard output gives the port the party listens on. It
serves one peer connection at a time, the newest: a peer whose network has
broken off dials again, and the old connection would not say so. Each request
must arrive whole within `--peer-timeout` seconds, five minutes by default, or
the party closes the connection, however steadily the peer sends single bytes.

That deadline does not stop a stranger who keeps sending small valid requests,
so outside loopback the party listens only with mutual TLS 1.3. Each party
has a self-signed certificate, the two operators exchange them, and each side
accepts only the other's exact certificate. A connection authenticates beside
the one being served and is closed if that takes more than ten seconds, so a
stranger does not take the peer's turn. The party holds at most sixteen
connections, so nobody can use up the files and threads that its own work needs.
A stranger who keeps that many open can still crowd the peer out, which a
firewall has to stop.
`openssl` makes a certificate and its key:

    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \\
        -days 30 -subj /CN=lane-a-party -keyout key.pem -out certificate.pem

The round itself is bound to both keys, so a partial signature from any key
but the peer's fails `combine`.
"""

import argparse
from contextlib import suppress
import ipaddress
import json
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import threading
import time

# The signer reads requests of at most this many bytes, newline included, and
# stops at a longer one.
MAX_LINE = 8_192
# A peer connection whose next request is not whole after this many seconds
# is closed.
PEER_TIMEOUT = 300
# The peer answers within a moment. After this many seconds its network or this party's has broken off, and the party
# asks again on a new connection.
ANSWER_TIMEOUT = 60
# A connection has this many seconds to authenticate.
HANDSHAKE_TIMEOUT = 10
# The party closes a new connection while it holds this many, authenticated or
# not.
MAX_CONNECTIONS = 16
PEER_REQUESTS = frozenset({"public_key", "begin", "sign", "combine", "discard"})


class SignerStopped(Exception):
    """The signer closed its output or answered with an invalid line."""


class Refused(Exception):
    """A request line that is not sent to the signer."""


def unique_object(pairs):
    keys = [key for key, _ in pairs]
    if len(keys) != len(set(keys)):
        raise ValueError("duplicate key")
    return dict(pairs)


def canonical_request(line):
    """The operation of a request line and the line to send the signer.

    The signer parses the same compact JSON that this check read, so a request
    with a repeated key cannot name one operation here and another there.
    """
    if len(line) > MAX_LINE or not line.endswith(b"\n"):
        raise Refused("oversize_request")
    try:
        request = json.loads(line.decode("utf-8"), object_pairs_hook=unique_object)
    except ValueError:
        raise Refused("invalid_request") from None
    if not isinstance(request, dict) or not isinstance(request.get("op"), str):
        raise Refused("invalid_request")
    forwarded = (json.dumps(request, separators=(",", ":")) + "\n").encode("ascii")
    if len(forwarded) > MAX_LINE:
        raise Refused("oversize_request")
    return request["op"], forwarded


def refusal(reason):
    return (json.dumps({"error": reason}, separators=(",", ":")) + "\n").encode("ascii")


class Signer:
    """The signer process, taking one request at a time from either channel."""

    def __init__(self, process):
        self._process = process
        self._lock = threading.Lock()
        self._closed = False

    def close(self):
        """Close the signer's input once no request is in flight."""
        with self._lock:
            self._closed = True
            try:
                self._process.stdin.close()
            except OSError:
                pass

    def call(self, line):
        with self._lock:
            if self._closed:
                raise SignerStopped
            try:
                self._process.stdin.write(line)
                self._process.stdin.flush()
                response = self._process.stdout.readline(MAX_LINE + 1)
            except OSError:
                raise SignerStopped from None
        if not 0 < len(response) <= MAX_LINE or not response.endswith(b"\n"):
            raise SignerStopped
        return response


def answer(signer, line, allowed=None):
    """The response to one request line, and whether the channel can go on."""
    try:
        op, forwarded = canonical_request(line)
    except Refused as error:
        # After a line longer than the limit the channel cannot find the next request.
        return refusal(str(error)), len(line) <= MAX_LINE and line.endswith(b"\n")
    if allowed is not None and op not in allowed:
        return refusal("not_offered_to_peer"), True
    return signer.call(forwarded), True


class PinnedTls:
    """TLS 1.3 with one party's certificate that accepts only its peer's."""

    def __init__(self, certificate, key, peer, *, server_side):
        if not ssl.HAS_TLSv1_3:
            raise ValueError("this Python has no TLS 1.3")
        if Path(key).stat().st_mode & 0o077:
            raise ValueError("the TLS key must be private to its owner")
        self.peer = ssl.PEM_cert_to_DER_cert(Path(peer).read_text(encoding="ascii"))
        self.server_side = server_side
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server_side else ssl.PROTOCOL_TLS_CLIENT)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_3
        # The certificate is pinned, so the name in it says nothing more.
        self.context.check_hostname = False
        self.context.verify_mode = ssl.CERT_REQUIRED
        self.context.load_cert_chain(certificate, key)
        self.context.load_verify_locations(cafile=str(peer))

    def wrap(self, connection, timeout=HANDSHAKE_TIMEOUT):
        """The authenticated channel, or an `OSError` with the connection closed."""
        channel = None
        try:
            connection.settimeout(timeout)
            channel = self.context.wrap_socket(connection, server_side=self.server_side,
                                               do_handshake_on_connect=False)
            channel.do_handshake()
            # The peer's key could have signed another certificate.
            if channel.getpeercert(binary_form=True) != self.peer:
                raise ssl.SSLError("another certificate than the peer's")
        except (OSError, ValueError) as error:
            (channel or connection).close()
            if isinstance(error, OSError):
                raise
            raise OSError("the TLS handshake failed") from None
        return channel


class LineReader:
    """Reads request lines, giving each one a deadline of its own.

    A socket's timeout starts again with every byte that arrives, so on its
    own it lets a peer spread one line over weeks.
    """

    def __init__(self, connection, timeout):
        self._connection = connection
        self._timeout = timeout
        self._pending = b""

    def readline(self):
        """The next line, its first MAX_LINE + 1 bytes if it is longer, or
        what the peer sent before it closed the connection."""
        deadline = time.monotonic() + self._timeout
        while b"\n" not in self._pending and len(self._pending) <= MAX_LINE:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise socket.timeout("the request did not arrive in time")
            self._connection.settimeout(remaining)
            chunk = self._connection.recv(4_096)
            if not chunk:
                line, self._pending = self._pending, b""
                return line
            self._pending += chunk
        end = min(self._pending.find(b"\n") + 1 or MAX_LINE + 1, MAX_LINE + 1)
        line, self._pending = self._pending[:end], self._pending[end:]
        return line


def linger(connection, limit=65_536, seconds=1):
    """Close only after the peer can read the last response.

    Closing a socket with unread input resets the connection, and the reset
    can discard the response before the peer reads it. So the party ends its
    output first and reads, for a bounded time, what the peer still sends.
    """
    try:
        connection.shutdown(socket.SHUT_WR)
        connection.settimeout(seconds)
        while limit > 0:
            chunk = connection.recv(min(limit, 4_096))
            if not chunk:
                return
            limit -= len(chunk)
    except OSError:
        return


def serve_peer(respond, connection, timeout=PEER_TIMEOUT):
    """Answer one peer connection until it closes, sends an oversize line or
    leaves a request unfinished for `timeout` seconds. `respond` gives the
    response to a line, and whether the connection can go on."""
    with connection:
        requests = LineReader(connection, timeout)
        while True:
            line = requests.readline()
            if not line:
                return
            response, going_on = respond(line)
            connection.settimeout(timeout)
            connection.sendall(response)
            if not going_on:
                linger(connection)
                return


def open_listener(address):
    """A listening socket on an IPv4 or IPv6 address."""
    return socket.create_server(address, family=socket.AF_INET6 if ":" in address[0] else socket.AF_INET)


def listen_for_peers(respond, listener, stopped, timeout=PEER_TIMEOUT, tls=None):
    """Serve one peer connection at a time.

    With `tls`, each connection authenticates in a thread of its own before
    it gets its turn, so a stranger cannot take the peer's place. It ends the
    peer's connection before it, which may be a dead one.
    """
    serving, newest, changing = threading.Lock(), None, threading.Lock()
    places = threading.BoundedSemaphore(MAX_CONNECTIONS)

    def serve(connection):
        nonlocal newest
        with changing:
            older, newest = newest, connection
        if older is not None:
            # Not with the method of a TLS connection, after which its own thread could still send in the clear.
            with suppress(OSError):
                socket.socket.shutdown(older, socket.SHUT_RDWR)
        try:
            with serving:
                serve_peer(respond, connection, timeout)
        except SignerStopped:
            stopped.set()
        except OSError:
            pass

    def authenticate(connection):
        try:
            serve(tls.wrap(connection))
        except OSError:
            pass
        finally:
            # Only now, or the peer itself could open any number of connections.
            places.release()

    while not stopped.is_set():
        try:
            connection, _ = listener.accept()
        except OSError:
            # Such as too many open files, which can pass. A caller that closes the listener sets `stopped` first.
            stopped.wait(1)
            continue
        if tls is None:
            serve(connection)
        elif places.acquire(blocking=False):
            threading.Thread(target=authenticate, args=(connection,), daemon=True).start()
        else:
            connection.close()


def request_peer(address, line, tls=None, timeout=ANSWER_TIMEOUT):
    """The response of the party at `address` to one request line.

    The signer keeps a round's state, not the connection, so a party can ask
    for each step on a connection of its own.
    """
    connection = socket.create_connection(address, timeout=HANDSHAKE_TIMEOUT)
    with connection if tls is None else tls.wrap(connection) as channel:
        channel.settimeout(timeout)
        channel.sendall(line)
        return LineReader(channel, timeout).readline()


def serve_operator(signer, requests, responses):
    """Answer the operator until it closes its input."""
    while True:
        line = requests.readline(MAX_LINE + 1)
        if not line:
            return
        response, going_on = answer(signer, line)
        responses.write(response)
        responses.flush()
        if not going_on:
            return


def parse_address(text):
    host, separator, port = text.rpartition(":")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if not separator or not host or not port.isdigit() or int(port) > 65_535:
        raise argparse.ArgumentTypeError("expected HOST:PORT")
    return host, int(port)


def is_loopback(host):
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host == "localhost"


def positive_seconds(text):
    try:
        seconds = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError("expected a number of seconds") from None
    if not 0 < seconds <= 86_400:
        raise argparse.ArgumentTypeError("expected more than 0 and at most 86400 seconds")
    return seconds


def run(cli, role, state, address, requests, responses, peer_timeout=PEER_TIMEOUT, tls=None):
    with subprocess.Popen([str(cli), role, str(state)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as process:
        signer = Signer(process)
        stopped = threading.Event()
        with open_listener(address) as listener:
            responses.write((json.dumps({"port": listener.getsockname()[1]}) + "\n").encode("ascii"))
            responses.flush()
            peers = threading.Thread(target=listen_for_peers, daemon=True,
                                     args=(lambda line: answer(signer, line, PEER_REQUESTS), listener, stopped,
                                           peer_timeout, tls))
            peers.start()
            try:
                serve_operator(signer, requests, responses)
            except SignerStopped:
                pass
            finally:
                stopped.set()
                signer.close()
        return process.wait(timeout=5)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("cli", type=Path, help="the lane-a-adaptor signer")
    parser.add_argument("role", choices=("depositor", "counterparty"))
    parser.add_argument("state", type=Path, help="the party's private state directory")
    parser.add_argument("--listen", type=parse_address, default=("127.0.0.1", 0), metavar="HOST:PORT")
    parser.add_argument("--peer-timeout", type=positive_seconds, default=PEER_TIMEOUT, metavar="SECONDS",
                        help="close a peer connection whose next request is not whole after this long")
    parser.add_argument("--tls-certificate", type=Path, metavar="PEM", help="this party's certificate")
    parser.add_argument("--tls-key", type=Path, metavar="PEM", help="the certificate's key")
    parser.add_argument("--tls-peer", type=Path, metavar="PEM", help="the only certificate to accept from the peer")
    args = parser.parse_args()
    identity = (args.tls_certificate, args.tls_key, args.tls_peer)
    if any(identity) and not all(identity):
        parser.error("--tls-certificate, --tls-key and --tls-peer go together")
    if not any(identity) and not is_loopback(args.listen[0]):
        parser.error("outside loopback the party listens only with --tls-certificate, --tls-key and --tls-peer")
    try:
        tls = PinnedTls(*identity, server_side=True) if all(identity) else None
    except (OSError, ValueError) as error:
        parser.error(f"cannot use the TLS identity: {error}")
    status = run(args.cli, args.role, args.state, args.listen, sys.stdin.buffer, sys.stdout.buffer,
                 args.peer_timeout, tls)
    if status != 0:
        parser.exit(1, "Lane A party: the signer exited unexpectedly\n")


if __name__ == "__main__":
    main()
