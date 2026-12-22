"""Run a Lane A signer process and ask it one request at a time."""

import json
import subprocess

from lane_a.peer import MAX_LINE, Signer
from regtest import RegtestError, require


class SignerRefusal(RegtestError):
    """The signer's reason for refusing a request."""

    def __init__(self, op, reason):
        super().__init__(f"The signer refused {op}: {reason}")
        self.reason = reason


class SignerProcess:
    """A party's signer over its private state directory or, without a role, an observer that holds no key."""

    def __init__(self, executable, role=None, state=None):
        party = () if role is None else (role, str(state))
        # A signer that cannot start says why on standard error, which is the operator's log.
        self._process = subprocess.Popen([str(executable), *party], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self._signer = Signer(self._process)

    def __call__(self, op, **fields):
        line = json.dumps({"op": op, **fields}, separators=(",", ":")).encode("ascii") + b"\n"
        require(len(line) <= MAX_LINE, "Oversize signer request")
        response = json.loads(self._signer.call(line))
        if set(response) == {"error"}:
            raise SignerRefusal(op, response["error"])
        return response["result"]

    def close(self):
        self._signer.close()
        try:
            self._process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self._process.kill()
            self._process.wait()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
