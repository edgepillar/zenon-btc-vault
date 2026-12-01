"""Pin a complete Praxis ciphertext before Settlement and open its exact payout."""

from hashlib import sha256
import json
import os
import re
import stat
import subprocess
import sys

from regtest import require

from .archives import read_member
from .proofs import digest32, read_json, write_private


REGISTRATION = "native-proof-registration.json"
SP1_REGISTRATION_SCHEMA = 6
SP1_WINDOWED_LAYOUT = "windowed"
SP1_ADAPTIVE_47_LAYOUT = "adaptive-47"
SP1_LAYOUTS = (SP1_WINDOWED_LAYOUT, SP1_ADAPTIVE_47_LAYOUT)
SP1_VERIFYING_KEY = "sp1-groth16.vk"
SP1_PROOF = "sp1-groth16-proof.bin"
SP1_PROOF_BYTES = 356
SP1_VERIFYING_KEY_SHA256 = "4388a21c687fdd5f218d7e3d13190cac4c5355818d3605fd5fb811df468ee696"
SP1_PROGRAM_KEY = "004e38a45e9b0c0f3f007a149dddeb9b4d2c682a47977bc75aa56b2e63013511"
WRAPPER_REGISTRATION_SCHEMAS = (2, 3, 4, 5, SP1_REGISTRATION_SCHEMA)
COMPLETION = "native-praxis-completion.json"
COMPLETION_SCHEMA = "zenon-btc-vault/praxis-ciphertext-completion-v1"
SEAL = "native-praxis-seal.json"
SCHEMA = "zenon-btc-vault/praxis-seal-v1"
MAX_PAYOUT_BYTES = 16_384
COMPLETE = re.compile(
    rb"PRAXIS_CIPHERTEXT_COMPLETE instance=([0-9a-f]{64}) registration_sha256=([0-9a-f]{64}) "
    rb"signed_bytes_sha256=([0-9a-f]{64}) payload_bytes=([0-9]{1,5}) "
    rb"ciphertext_bytes=([0-9]{1,19}) ciphertext_sha256=([0-9a-f]{64})"
)


def sp1_registration_fields(layout):
    require(layout is None or layout in SP1_LAYOUTS, "Unknown registered SP1 layout")
    fields = {"praxisSp1KeySha256": SP1_VERIFYING_KEY_SHA256, "praxisSp1ProgramKey": SP1_PROGRAM_KEY}
    if layout is not None:
        fields["praxisSp1Layout"] = layout
    return fields


def run_praxis(arguments, *, payload=None, timeout=None):
    env = dict(os.environ)
    env.pop("PRAXIS_PROGRESS_FD", None)
    options = {"input": payload, "capture_output": True, "check": True, "env": env, "timeout": timeout}
    if os.name != "posix" or os.environ.get("PRAXIS_LIVE_PROGRESS") != "true":
        return subprocess.run(arguments, **options)
    try:
        progress = os.dup(sys.stdout.fileno())
    except (AttributeError, OSError, ValueError):
        return subprocess.run(arguments, **options)
    try:
        env["PRAXIS_PROGRESS_FD"] = str(progress)
        return subprocess.run(arguments, pass_fds=(progress,), **options)
    finally:
        os.close(progress)


def pinned_record(work, name, expected_sha):
    raw = read_member(work, name, 4096)
    require(sha256(raw).digest() == digest32(expected_sha), "The pinned Praxis record differs")
    return json.loads(raw)


def proposal_digest(work):
    return sha256(read_member(work, "proposal.json", 49_152)).hexdigest()


def requires_payout_opening(work):
    acceptance = work / "acceptance.json"
    return (work / SEAL).exists() or (acceptance.exists() and "praxisSealSha256" in read_json(acceptance))


def sync_directory(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def file_identity(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def sync_retained_seal(path, encoded):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(descriptor)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and stream.read(len(encoded) + 1) == encoded,
                "The retained Praxis seal differs from the native completion record")
        os.fsync(descriptor)
        expected = file_identity(info)
        require(file_identity(os.fstat(descriptor)) == expected == file_identity(path.lstat()),
                "The retained Praxis seal changed during recovery")


def write_seal(work, registration_sha, raw, ciphertext, byte_budget, *, encrypt_timeout=None, recover_only=False):
    require(not (work / "acceptance.json").exists(), "Praxis sealing requires the pending devnet proposal")
    seal_path = work / SEAL
    retained_seal = seal_path.exists() or seal_path.is_symlink()
    require(not retained_seal or recover_only, "A Praxis ciphertext seal already exists")
    registration = pinned_record(work, REGISTRATION, registration_sha)
    require(0 < len(raw) <= MAX_PAYOUT_BYTES and sha256(raw).hexdigest() == registration["signedBytesSha256"],
            "The signed payout differs from its registration")
    captured_proposal = proposal_digest(work)
    completion_path = work / COMPLETION
    recovered = completion_path.exists()
    if not recovered:
        require(not recover_only, "Praxis seal recovery requires the native completion record")
        require(not ciphertext.exists(), "The existing ciphertext has no completion record")
        try:
            run = run_praxis([
                str(work / "release-proof"), "praxis-encrypt-pending", str(work), registration_sha, "-",
                str(byte_budget), str(ciphertext), captured_proposal,
            ], payload=raw, timeout=encrypt_timeout)
        except subprocess.TimeoutExpired as exc:
            print(f"NATIVE_PRAXIS_ENCRYPT_TIMEOUT timeout_seconds={exc.timeout}", flush=True)
            recovered = completion_path.exists()
            if not recovered:
                raise
        else:
            markers = [match for line in run.stdout.splitlines() if (match := COMPLETE.fullmatch(line))]
            require(len(markers) == 1, "The encryptor did not report one complete ciphertext")
            reported = tuple(part.decode("ascii") for part in markers[0].groups())

    require(stat.S_ISREG(completion_path.lstat().st_mode), "The Praxis completion record must be a regular file")
    completion = json.loads(read_member(work, COMPLETION, 4096))
    expected = {
        "schema": COMPLETION_SCHEMA, "instance": registration["instance"], "registrationSha256": registration_sha,
        "signedBytesSha256": registration["signedBytesSha256"], "payloadBytes": len(raw),
        "proposalSha256": captured_proposal,
    }
    require(isinstance(completion, dict) and all(completion.get(key) == value for key, value in expected.items()) and
            type(completion.get("payloadBytes")) is int and type(completion.get("ciphertextBytes")) is int and
            len(raw) < completion["ciphertextBytes"] <= byte_budget,
            "The completed ciphertext differs from the pending proposal, registered payout or byte budget")
    size = completion["ciphertextBytes"]
    ciphertext_sha = completion["ciphertextSha256"]
    digest32(ciphertext_sha)
    if recovered:
        verify_ciphertext(ciphertext, completion, durable=True, work=work)
    else:
        info = ciphertext.lstat()
        require(reported == (registration["instance"], registration_sha, registration["signedBytesSha256"],
                             str(len(raw)), str(size), ciphertext_sha) and
                stat.S_ISREG(info.st_mode) and info.st_size == size,
                "The encryptor output differs from its completion record")

    sync_directory(ciphertext.parent)
    require(proposal_digest(work) == captured_proposal and not (work / "acceptance.json").exists(),
            "The pending proposal changed during Praxis encryption")
    seal = {**expected, "schema": SCHEMA, "ciphertextBytes": size, "ciphertextSha256": ciphertext_sha}
    encoded = (json.dumps(seal, separators=(",", ":")) + "\n").encode("ascii")
    if retained_seal:
        sync_retained_seal(seal_path, encoded)
    else:
        write_private(seal_path, encoded, durable=True)
    sync_directory(work)
    if recovered:
        print(f"NATIVE_PRAXIS_COMPLETION_REUSED {ciphertext_sha} {size}")
    print(f"NATIVE_PRAXIS_SEALED {sha256(encoded).hexdigest()} {ciphertext_sha} {size}")


def load_seal(work, registration_sha, seal_sha, *, accepted, records=None):
    directory = work if records is None else records
    seal = pinned_record(directory, SEAL, seal_sha)
    registration = pinned_record(directory, REGISTRATION, registration_sha)
    digest32(seal["ciphertextSha256"])
    require(seal["schema"] == SCHEMA and seal["registrationSha256"] == registration_sha and
            seal["instance"] == registration["instance"] and seal["signedBytesSha256"] == registration["signedBytesSha256"] and
            seal["proposalSha256"] == proposal_digest(work) and
            type(seal["payloadBytes"]) is int and 0 < seal["payloadBytes"] <= MAX_PAYOUT_BYTES and
            type(seal["ciphertextBytes"]) is int and seal["payloadBytes"] < seal["ciphertextBytes"] < 1 << 63,
            "The Praxis seal differs from the selected pending proposal or registration")
    if accepted:
        acceptance = read_json(work / "acceptance.json")
        require(acceptance.get("praxisSealSha256") == seal_sha, "Settlement acceptance lacks the selected Praxis seal")
    else:
        require(not (work / "acceptance.json").exists(), "The Praxis seal requires a pending Settlement proposal")
    return seal


def verify_layout(work, seal, *, records=None, prefix=None):
    directory = work if records is None else records
    command = "praxis-plan" if prefix is None else "praxis-check-header"
    run = subprocess.run([str(work / "release-proof"), command, str(directory), seal["registrationSha256"],
                          str(seal["payloadBytes"])], input=prefix, capture_output=True, check=True, timeout=120)
    binding = f"PRAXIS_PLAN instance={seal['instance']} registration_sha256={seal['registrationSha256']} ".encode("ascii")
    suffix = f" payload_bytes={seal['payloadBytes']} ciphertext_bytes={seal['ciphertextBytes']}".encode("ascii")
    require(sum(line.startswith(binding) and line.endswith(suffix) for line in run.stdout.splitlines()) == 1,
            "The sealed ciphertext size differs from the registered Praxis statement")


def verify_ciphertext(ciphertext, seal, *, durable=False, work=None):
    size = seal["ciphertextBytes"]
    info = ciphertext.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_size == size, "The sealed ciphertext size or type differs")
    expected = file_identity(info)
    digest = sha256()
    descriptor = os.open(ciphertext, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as stream:
        require(file_identity(os.fstat(descriptor)) == expected, "The sealed ciphertext changed before opening")
        remaining = size
        if work is not None:
            # This window covers the fixed header and the capped encrypted payload.
            prefix = stream.read(min(remaining, 32 << 10))
            verify_layout(work, seal, prefix=prefix)
            digest.update(prefix)
            remaining -= len(prefix)
        while remaining:
            block = stream.read(min(remaining, 4 << 20))
            require(block, "The sealed ciphertext ended early")
            digest.update(block)
            remaining -= len(block)
        require(not stream.read(1), "The sealed ciphertext has trailing bytes")
        require(digest.hexdigest() == seal["ciphertextSha256"], "The sealed ciphertext digest differs")
        if durable:
            os.fsync(descriptor)
        require(file_identity(os.fstat(descriptor)) == expected == file_identity(ciphertext.lstat()),
                "The sealed ciphertext changed during verification")


def open_payout(work, bundle, bundle_sha, seal, ciphertext, output, baby_steps, giant_steps, *, sp1_proof_sha=None):
    require(ciphertext.stat().st_size == seal["ciphertextBytes"], "The sealed ciphertext size differs")
    registration = pinned_record(work, REGISTRATION, seal["registrationSha256"])
    require((registration["schema"] == SP1_REGISTRATION_SCHEMA) == (sp1_proof_sha is not None),
            "The selected payout and its SP1 proof pin must agree")
    if sp1_proof_sha is not None:
        bundle = work / SP1_PROOF
        bundle_sha = digest32(sp1_proof_sha).hex()
    run = run_praxis([
        str(work / "release-proof"), "praxis-decrypt", str(work), seal["registrationSha256"],
        str(bundle), bundle_sha, str(ciphertext), seal["ciphertextSha256"], str(seal["payloadBytes"]),
        str(baby_steps), str(giant_steps), str(output),
    ])
    expected = (f"PRAXIS_PAYOUT_OPENED instance={seal['instance']} registration_sha256={seal['registrationSha256']} "
                f"ciphertext_sha256={seal['ciphertextSha256']} signed_bytes_sha256={seal['signedBytesSha256']}")
    require(run.stdout.splitlines().count(expected.encode("ascii")) == 1, "The decryptor did not report the selected payout")
    raw = read_member(output.parent, output.name, MAX_PAYOUT_BYTES)
    require(len(raw) == seal["payloadBytes"] and sha256(raw).hexdigest() == seal["signedBytesSha256"],
            "The opened payout differs from the signed transaction commitment")
    return raw
