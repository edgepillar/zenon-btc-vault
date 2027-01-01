"""Deliver a standing relayer's alert to its operator's webhook.

The relayer's service hands each alert to its alert command as one line of
JSON on standard input: `{"key": ..., "state": "raised" | "cleared",
"message": ...}`. This command posts it, as JSON, to the URL in its
configuration file:

    {"url": "https://alerts.example/hooks/relayer", "source": "spv-relayer",
     "tokenCredential": "alert-token"}

The body adds the configuration's `source` and a one-line `text` to the
alert's fields, so a chat webhook can show it as it is. A token, from a
systemd credential (`tokenCredential`) or a file (`tokenFile`), goes in an
`Authorization: Bearer` header. The URL must use HTTPS, except on the
loopback interface. The command follows no redirect and uses no proxy, so
the token goes to the configured host alone. It tries up to three times,
one and then two seconds apart, after a network error, a timeout, a 429 or
a 5xx answer, and gives up at once on any other answer. It exits with 0
once the webhook accepts the alert with a 2xx answer, with 1 when it cannot
deliver it, and with 78 when its configuration, token or input is wrong.

With `--unit-failed` it reads no input. It builds the alert from the
variables that systemd sets for a unit that another unit's `OnFailure=`
started: `MONITOR_UNIT`, `MONITOR_SERVICE_RESULT`, `MONITOR_EXIT_CODE` and
`MONITOR_EXIT_STATUS`. The relayer's own alerts stop when its service does;
this one says that the service failed and systemd will not restart it.
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

EXIT_DELIVERY = 1
EXIT_CONFIG = 78
ATTEMPTS = 3
TIMEOUT_SECONDS = 10
LOOPBACK = {"localhost", "127.0.0.1", "::1"}
STATES = {"raised", "cleared"}
CREDENTIAL_NAME = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.@-")


class ConfigError(Exception):
    """A configuration, token or input that the command cannot use."""


class DeliveryError(Exception):
    """An alert that the webhook did not accept."""


def printable(text):
    """Whether the text is ASCII without blanks and control characters."""
    return all(0x21 <= ord(c) <= 0x7e for c in text)


def load_config(text):
    try:
        config = json.loads(text)
    except json.JSONDecodeError as error:
        raise ConfigError(f"The webhook configuration is not JSON: {error}") from None
    if not isinstance(config, dict):
        raise ConfigError("The webhook configuration must be a JSON object")
    unknown = set(config) - {"url", "source", "tokenCredential", "tokenFile"}
    if unknown:
        raise ConfigError(f"The webhook configuration has unknown fields: {', '.join(sorted(unknown))}")
    url, source = config.get("url"), config.get("source")
    if not isinstance(url, str) or not isinstance(source, str) or not source:
        raise ConfigError("The webhook configuration needs a URL and a source")
    try:
        parts = urlsplit(url)
        # Python looks at the port only when asked, and at blanks and other letters only when it sends the request.
        usable = parts.scheme in ("https", "http") and parts.hostname and parts.port != 0 and printable(url)
    except ValueError:
        usable = False
    if not usable:
        raise ConfigError(f"The webhook URL {url} is not an HTTP URL")
    if parts.scheme == "http" and parts.hostname not in LOOPBACK:
        raise ConfigError(f"The webhook URL {url} must use HTTPS off the loopback interface")
    if parts.username is not None or parts.password is not None:
        raise ConfigError("The webhook URL cannot hold credentials; use a token")
    credential, path = config.get("tokenCredential"), config.get("tokenFile")
    if credential is not None and path is not None:
        raise ConfigError("The webhook configuration names both a token credential and a token file")
    if credential is not None and (not isinstance(credential, str) or not credential
                                   or credential in (".", "..") or not set(credential) <= CREDENTIAL_NAME):
        raise ConfigError("The token credential's name cannot be empty or hold a slash")
    if path is not None and (not isinstance(path, str) or not path):
        raise ConfigError("The token file needs a path")
    return config


def read_token(config, env):
    """The bearer token, or None. A token file must not be readable by its
    group or others, and a credential not by others: systemd lets the
    service's user read its credential through an ACL, whose mask shows as
    the group's bits."""
    if config.get("tokenFile") is not None:
        path, shared = Path(config["tokenFile"]), 0o077
    elif config.get("tokenCredential") is not None:
        directory = env.get("CREDENTIALS_DIRECTORY")
        if not directory:
            raise ConfigError(f"The token credential {config['tokenCredential']} needs CREDENTIALS_DIRECTORY, "
                              "which systemd sets")
        path, shared = Path(directory) / config["tokenCredential"], 0o007
    else:
        return None
    try:
        mode = path.stat().st_mode
        # A byte outside ASCII becomes a character that no token may have.
        token = path.read_text(encoding="ascii", errors="replace").removesuffix("\n").removesuffix("\r")
    except OSError as error:
        raise ConfigError(f"The token file {path} cannot be read: {error.strerror}") from None
    if mode & shared:
        raise ConfigError(f"The token file {path} is readable by others")
    if not token or not printable(token):
        raise ConfigError(f"The token in {path} must be one line of printable ASCII")
    return token


def parse_alert(text):
    # Only a line feed ends the line. JSON leaves other ends of a line, such as U+2028, as they are within a text.
    line, _, more = text.partition("\n")
    if not line or more:
        raise ConfigError("The alert must be one line of JSON")
    try:
        alert = json.loads(line)
    except json.JSONDecodeError as error:
        raise ConfigError(f"The alert is not JSON: {error}") from None
    if (not isinstance(alert, dict) or set(alert) != {"key", "state", "message"}
            or not isinstance(alert["key"], str) or not alert["key"] or alert["state"] not in STATES
            or not isinstance(alert["message"], str)):
        raise ConfigError("The alert needs a key, a raised or cleared state and a message, and nothing else")
    return alert


def unit_failed_alert(env):
    unit = env.get("MONITOR_UNIT") or "The relayer's unit"
    result = env.get("MONITOR_SERVICE_RESULT") or "unknown"
    how, status = env.get("MONITOR_EXIT_CODE"), env.get("MONITOR_EXIT_STATUS")
    ended = f", {how} {status}" if how and status else ""
    return {"key": "unit-failed", "state": "raised", "message": f"{unit} failed with {result}{ended}"}


def body(alert, source):
    text = f"{source}: {alert['key']} {alert['state']}: {alert['message']}"
    return json.dumps({"source": source, **alert, "text": text}).encode()


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _opener():
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect()).open


def post(url, data, token, *, attempts=ATTEMPTS, timeout=TIMEOUT_SECONDS, open_=None, sleep=time.sleep):
    """Posts `data` until the webhook accepts it; returns the attempts used."""
    open_ = open_ or _opener()
    headers = {"Content-Type": "application/json", "User-Agent": "spv-relayer-alert"}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    last = None
    for attempt in range(1, attempts + 1):
        request = urllib.request.Request(url, data=data, headers=headers, method="POST")
        try:
            with open_(request, timeout=timeout) as response:
                if 200 <= response.status < 300:
                    return attempt
                last = f"answered {response.status}"
        except urllib.error.HTTPError as error:
            last = f"answered {error.code}"
            if error.code != 429 and error.code < 500:
                raise DeliveryError(f"The webhook {last}") from None
        except (urllib.error.URLError, OSError, http.client.HTTPException) as error:
            last = str(getattr(error, "reason", error)) or type(error).__name__
        if attempt < attempts:
            sleep(attempt)
    raise DeliveryError(f"The webhook did not accept the alert in {attempts} attempts; the last {last}"
                        if last.startswith("answered") else
                        f"The webhook did not accept the alert in {attempts} attempts; the last failed: {last}")


def main(argv=None, stdin=None, env=None, post_=post):
    parser = argparse.ArgumentParser(description="Deliver a standing relayer's alert to its operator's webhook.")
    parser.add_argument("config", help="the webhook's JSON configuration file")
    parser.add_argument("--unit-failed", action="store_true",
                        help="report the failed unit that systemd's OnFailure= names, instead of reading an alert")
    args = parser.parse_args(argv)
    env = os.environ if env is None else env
    try:
        try:
            text = Path(args.config).read_text(encoding="utf-8")
        except OSError as error:
            raise ConfigError(f"The webhook configuration {args.config} cannot be read: {error.strerror}") from None
        except UnicodeDecodeError:
            raise ConfigError(f"The webhook configuration {args.config} is not UTF-8") from None
        config = load_config(text)
        token = read_token(config, env)
        # The relayer writes UTF-8, whatever language the machine speaks. A part of it that is not still says something.
        alert = unit_failed_alert(env) if args.unit_failed else \
            parse_alert((stdin or sys.stdin.buffer).read().decode(errors="replace"))
    except ConfigError as error:
        print(f"SPV_ALERT_FAILED {error}", file=sys.stderr)
        return EXIT_CONFIG
    try:
        post_(config["url"], body(alert, config["source"]), token)
    except DeliveryError as error:
        print(f"SPV_ALERT_FAILED {error}", file=sys.stderr)
        return EXIT_DELIVERY
    return 0


if __name__ == "__main__":
    sys.exit(main())
