"""Stage the independently selected Proof B and public journal for SP1."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess

from regtest import RegtestError, require

from . import native_proof_regtest as release, praxis_payout
from .archives import read_member
from .proofs import b64, digest32, read_json, write_private
from .release_proof_regtest import verify_selected_proof


def select_archived(work):
    audit = read_json(work / "accepted-release-audit.json", 32 * 1024)
    source = audit["source"]
    require((source["runId"], source["runAttempt"], source["headSha"]) ==
            (46318402491, 1, "cfbd74fc84a1afc5572b607832516f75d4c7bc2e"),
            "The archived Proof B source differs from the retained attempt")
    registered = audit["registeredProofB"]
    require(registered["instance"] == "9434f48af2c964cda23b0db5c0afbfe81509d4ca776b7802bbcb7ab74685e14c",
            "The archived Proof B differs from the retained release instance")
    return work / "registered-source", registered


def select_registered(work, registration_sha, seal_sha, bundle_sha):
    require(not (work / "release.json").exists(), "SP1 proving requires an unconfirmed registered payout")
    for pin in (registration_sha, seal_sha, bundle_sha):
        digest32(pin)
    profile = praxis_payout.pinned_record(work, release.REGISTRATION, registration_sha)
    require(profile["schema"] == praxis_payout.SP1_REGISTRATION_SCHEMA, "Expected an SP1 payout registration")
    registration = release.regtest_registration(work)
    seal = release.selected_seal(work, registration_sha, seal_sha)
    _, _, selection, _ = release.recheck_selected_release(work, registration, registration_sha, seal, seal_sha)
    verify_selected_proof(work / "release-proof", work / release.BUNDLE, bundle_sha,
                          selection["verifyingKeySha256"], selection["instance"])
    return work, {**selection, "bundleSha256": bundle_sha}


def proof_packet(source, selected):
    raw = read_member(source, release.BUNDLE, 16_384)
    require(sha256(raw).digest() == digest32(selected["bundleSha256"]), "Proof B differs from its selected digest")
    bundle = json.loads(raw)
    require(bundle["schema"] == "zenon-btc-vault/release-proof-bn254-v1" and
            bundle["instance"] == selected["instance"], "Proof B differs from the selected release statement")
    instance = digest32(selected["instance"])
    key_digest = digest32(selected["verifyingKeySha256"])
    key, proof = b64(bundle["verifyingKey"]), b64(bundle["proof"])
    require((len(key), len(proof)) == (560, 196) and sha256(key).digest() == key_digest,
            "Proof B differs from the SP1 guest input format or selected verifying key")
    return instance + key + proof, instance + key_digest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile", choices=("archived", "registered"))
    parser.add_argument("work", type=Path)
    parser.add_argument("pins", nargs="*", metavar="SHA256")
    args = parser.parse_args()
    if len(args.pins) != (3 if args.profile == "registered" else 0):
        parser.error("the registered profile requires registration, seal and Proof B digests")
    try:
        if args.profile == "registered":
            source, selected = select_registered(args.work, *args.pins)
        else:
            source, selected = select_archived(args.work)
        packet, journal = proof_packet(source, selected)
        write_private(args.work / "sp1-input.bin", packet)
        write_private(args.work / "sp1-public.bin", journal)
        print(f"RELEASE_SP1_INPUT instance={selected['instance']} key_sha256={selected['verifyingKeySha256']} "
              f"proof_b_sha256={selected['bundleSha256']} journal_sha256={sha256(journal).hexdigest()}")
    except (RegtestError, OSError, ValueError, KeyError, IndexError, TypeError, subprocess.SubprocessError) as exc:
        details = str(exc) if isinstance(exc, RegtestError) else type(exc).__name__
        parser.exit(1, f"SP1 proof input refused: {details}\n")


if __name__ == "__main__":
    main()
