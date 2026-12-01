"""Seal the private portions of a disposable regtest handoff."""

import argparse
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from struct import pack, unpack
import subprocess

from regtest import RegtestError, require, start_regtest

from . import regtest_release
from .archives import read_member
from .praxis_payout import proposal_digest
from .proofs import digest32, read_json, write_private
from .regtest_checkpoint import MAX_CHECKPOINT_BYTES, capture_blocks, restore_blocks


MAX_RELAYER_BACKUP_BYTES = 1024 * 1024
MAX_REGISTRATION_BYTES = 16 * 1024
MEMBER_LIMITS = (MAX_CHECKPOINT_BYTES, MAX_REGISTRATION_BYTES, MAX_RELAYER_BACKUP_BYTES)
DOMAIN = b"zenon-btc-vault/regtest-handoff\x00\x01"
MAX_ENVELOPE_BYTES = sum(MEMBER_LIMITS) + 4096
MANIFEST = "regtest-handoff.json"
ENVELOPE = "regtest-handoff.der"
RECIPIENT = "regtest-recipient.pem"
PRIVATE_KEY = "regtest-recipient.key"
BACKUP = "regtest-relayer.sqlite"
REGISTERED_PAYOUT = "registration.json"


def seal_handoff(blocks, registration, relayer_backup, recipient, binding):
    data = bytearray(DOMAIN + digest32(binding))
    for member, limit in zip((blocks, registration, relayer_backup), MEMBER_LIMITS):
        require(0 < len(member) <= limit, "A regtest handoff member exceeds its bound")
        data.extend(pack(">I", len(member)))
        data.extend(member)
    result = subprocess.run(
        ["openssl", "cms", "-encrypt", "-binary", "-outform", "DER", "-aes-256-gcm",
         "-recip", str(recipient), "-keyopt", "rsa_padding_mode:oaep", "-keyopt", "rsa_oaep_md:sha256"],
        input=data, capture_output=True, timeout=30,
    )
    require(result.returncode == 0 and 0 < len(result.stdout) <= MAX_ENVELOPE_BYTES,
            "Could not seal the bounded regtest handoff")
    return result.stdout


def open_handoff(envelope, recipient, private_key, binding, envelope_sha):
    require(0 < len(envelope) <= MAX_ENVELOPE_BYTES and sha256(envelope).digest() == digest32(envelope_sha),
            "The sealed regtest handoff differs from its recorded digest")
    result = subprocess.run(
        ["openssl", "cms", "-decrypt", "-binary", "-inform", "DER",
         "-recip", str(recipient), "-inkey", str(private_key)],
        input=envelope, capture_output=True, timeout=30,
    )
    require(result.returncode == 0, "The sealed regtest handoff did not authenticate")
    stream = BytesIO(result.stdout)
    prefix = DOMAIN + digest32(binding)
    require(stream.read(len(prefix)) == prefix, "The regtest handoff belongs to a different proposal")
    members = []
    for limit in MEMBER_LIMITS:
        raw_size = stream.read(4)
        require(len(raw_size) == 4, "A regtest handoff member length is incomplete")
        size, = unpack(">I", raw_size)
        require(0 < size <= limit, "A regtest handoff member exceeds its bound")
        member = stream.read(size)
        require(len(member) == size, "A regtest handoff member is incomplete")
        members.append(member)
    require(not stream.read(1), "The regtest handoff contains trailing data")
    blocks, registration, relayer_backup = members
    return blocks, registration, relayer_backup


def create_recipient(work):
    key, certificate = work / PRIVATE_KEY, work / RECIPIENT
    require(all(not path.exists() and not path.is_symlink() for path in (key, certificate)),
            "The regtest handoff recipient already exists")
    result = subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:3072", "-noenc",
         "-subj", "/CN=zenon-btc-vault-regtest", "-days", "1",
         "-keyout", str(key), "-out", str(certificate)],
        capture_output=True, timeout=30, umask=0o077,
    )
    require(result.returncode == 0, "Could not create the ephemeral regtest recipient")


def seal_pending_release(work, bitcoind):
    require(not (work / "acceptance.json").exists(), "A regtest handoff requires a pending Settlement proposal")
    raw = read_member(work, REGISTERED_PAYOUT, MAX_REGISTRATION_BYTES)
    registration = json.loads(raw)
    withdrawal, _, _, _, _ = regtest_release.verify_contract(work, registration)
    require(registration["profile"] == regtest_release.TAPROOT_PROFILE, "Expected a Taproot regtest handoff")
    binding = proposal_digest(work)
    with start_regtest(bitcoind, work / "bitcoin", resume=True) as rpc:
        _, height, wallets = regtest_release.taproot_release_state(rpc, withdrawal, registration)
        tip = rpc.call("getbestblockhash")
        blocks = capture_blocks(rpc, height, tip)
        if "relayer" not in wallets:
            rpc.call("loadwallet", "relayer")
        rpc.call("backupwallet", str(work / BACKUP), wallet="relayer")
    sealed = seal_handoff(blocks, raw, read_member(work, BACKUP, MAX_RELAYER_BACKUP_BYTES),
                          work / RECIPIENT, binding)
    digest = sha256(sealed).hexdigest()
    manifest = {
        "schema": 1, "proposalSha256": binding, "height": height, "tip": tip,
        "blocksSha256": sha256(blocks).hexdigest(), "bytes": len(sealed), "sha256": digest,
    }
    write_private(work / ENVELOPE, sealed)
    write_private(work / MANIFEST, (json.dumps(manifest, separators=(",", ":")) + "\n").encode("ascii"))
    print(f"REGTEST_HANDOFF_SEALED height={height} bytes={len(sealed)} sha256={digest}", flush=True)


def restore_pending_release(work, bitcoind):
    require(not (work / "acceptance.json").exists() and not (work / REGISTERED_PAYOUT).exists(),
            "The regtest handoff requires a new workspace with the pending Settlement proposal")
    binding = proposal_digest(work)
    manifest = read_json(work / MANIFEST, 2048)
    envelope = read_member(work, ENVELOPE, MAX_ENVELOPE_BYTES)
    require(manifest["schema"] == 1 and manifest["proposalSha256"] == binding and
            manifest["bytes"] == len(envelope), "The sealed regtest manifest differs from the pending proposal")
    blocks, raw, backup = open_handoff(envelope, work / RECIPIENT, work / PRIVATE_KEY, binding, manifest["sha256"])
    registration = json.loads(raw)
    withdrawal, _, _, _, _ = regtest_release.verify_contract(work, registration)
    require(registration["profile"] == regtest_release.TAPROOT_PROFILE, "Expected a Taproot regtest handoff")

    datadir = work / "bitcoin"
    datadir.mkdir(mode=0o700)
    write_private(work / BACKUP, backup)
    with start_regtest(bitcoind, datadir) as rpc:
        restore_blocks(rpc, blocks, manifest["height"], manifest["tip"], manifest["blocksSha256"])
        funding, height, wallets = regtest_release.taproot_release_state(rpc, withdrawal, registration)
        require(not wallets, "The restored public chain contains a wallet")
        rpc.call("restorewallet", "relayer", str(work / BACKUP), False)
        signed = registration["signed"]
        parent = rpc.call("decoderawtransaction", signed)["txid"]
        child = regtest_release.sign_sponsor(rpc, parent, registration["sponsor"], registration["relayer"], 5_000)
        regtest_release.register_taproot_release(rpc, withdrawal, signed, funding, child)
        require(not rpc.call("getrawmempool") and rpc.call("getbestblockhash") == manifest["tip"],
                "Validating the restored Taproot package changed the chain or mempool")
    write_private(work / REGISTERED_PAYOUT, raw)
    print(f"REGTEST_HANDOFF_RESTORED height={height} proposal_sha256={binding}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("recipient", "seal", "restore"))
    parser.add_argument("work", type=Path)
    parser.add_argument("bitcoind", nargs="?", type=Path)
    args = parser.parse_args()
    if (args.mode == "recipient") != (args.bitcoind is None):
        parser.error("seal and restore require the pinned Bitcoin Core executable")
    work = args.work.resolve()
    try:
        if args.mode == "recipient":
            create_recipient(work)
        elif args.mode == "seal":
            seal_pending_release(work, args.bitcoind.resolve())
        else:
            restore_pending_release(work, args.bitcoind.resolve())
    except (RegtestError, KeyError, ValueError, OSError, subprocess.SubprocessError) as exc:
        detail = str(exc) if isinstance(exc, RegtestError) else type(exc).__name__
        parser.exit(1, f"Regtest handoff refused: {detail}\n")


if __name__ == "__main__":
    main()
