"""Run one Lane A party's signer for its operator and, over TCP, for its peer.

The operator reaches every request of the signer on standard input and
output. The peer reaches the signer only over a TCP connection, and only for
the requests of a two-party signing round: the public key, `begin`, `sign`,
`combine` and `discard`. It cannot create the adaptor secret, adapt a
presignature or abort, so the party that holds the secret alone decides when
the payout is completed.

The first line on standard output gives the port the party listens on. It
serves one peer connection at a time, and closes one that sends nothing for
`--peer-timeout` seconds, five minutes by default, so a peer that stalls
mid-request cannot hold the party for good. The connection has no authentication
or encryption of its own: across machines it needs a tunnel or TLS. The
round itself is bound to both keys, so a partial signature from any key but
the peer's fails `combine`.
"""

import argparse
import json
from pathlib import Path
import socket
import subprocess
import sys
import threading

# The signer reads requests of at most this many bytes, newline included, and
# stops at a longer one.
MAX_LINE = 8_192
# A peer connection that sends nothing for this many seconds is closed.
PEER_TIMEOUT = 300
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


def serve_peer(signer, connection, timeout=PEER_TIMEOUT):
    """Answer one peer connection until it closes, sends an oversize line or
    sends nothing for `timeout` seconds."""
    connection.settimeout(timeout)
    with connection, connection.makefile("rb") as requests, connection.makefile("wb") as responses:
        while True:
            line = requests.readline(MAX_LINE + 1)
            if not line:
                return
            response, going_on = answer(signer, line, PEER_REQUESTS)
            responses.write(response)
            responses.flush()
            if not going_on:
                linger(connection)
                return


def listen_for_peers(signer, listener, stopped, timeout=PEER_TIMEOUT):
    while not stopped.is_set():
        try:
            connection, _ = listener.accept()
        except OSError:
            return
        try:
            serve_peer(signer, connection, timeout)
        except SignerStopped:
            stopped.set()
            return
        except OSError:
            continue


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


def positive_seconds(text):
    try:
        seconds = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError("expected a number of seconds") from None
    if not 0 < seconds <= 86_400:
        raise argparse.ArgumentTypeError("expected more than 0 and at most 86400 seconds")
    return seconds


def run(cli, role, state, address, requests, responses, peer_timeout=PEER_TIMEOUT):
    with subprocess.Popen([str(cli), role, str(state)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as process:
        signer = Signer(process)
        stopped = threading.Event()
        family = socket.AF_INET6 if ":" in address[0] else socket.AF_INET
        with socket.create_server(address, family=family) as listener:
            responses.write((json.dumps({"port": listener.getsockname()[1]}) + "\n").encode("ascii"))
            responses.flush()
            peers = threading.Thread(target=listen_for_peers, args=(signer, listener, stopped, peer_timeout),
                                     daemon=True)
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
                        help="close a peer connection that sends nothing for this long")
    args = parser.parse_args()
    status = run(args.cli, args.role, args.state, args.listen, sys.stdin.buffer, sys.stdout.buffer,
                 args.peer_timeout)
    if status != 0:
        parser.exit(1, "Lane A party: the signer exited unexpectedly\n")


if __name__ == "__main__":
    main()
