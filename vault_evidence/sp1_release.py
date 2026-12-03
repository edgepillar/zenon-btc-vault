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
from .release_proof_regtest import proof_command, verify_selected_proof


PAYABLE_BUNDLE = "payable-proof-b.json"
SP1_KEY_BYTES = 560
SP1_PROOF_BYTES = 196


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
    require((len(key), len(proof)) == (SP1_KEY_BYTES, SP1_PROOF_BYTES) and sha256(key).digest() == key_digest,
            "Proof B differs from the SP1 guest input format or selected verifying key")
    return instance + key + proof, instance + key_digest


def stage_payable(work, bundle_sha, key_sha, instance):
    digest32(bundle_sha)
    journal = digest32(instance) + digest32(key_sha)
    result = proof_command(work / "release-proof", "stage-payable-sp1", work / PAYABLE_BUNDLE, bundle_sha,
                           key_sha, instance, work / "sp1-input.bin")
    require(result.returncode == 0, "The selected payable Proof B could not be staged for SP1")
    key_end = 32 + SP1_KEY_BYTES
    packet_bytes = key_end + SP1_PROOF_BYTES
    packet = read_member(work, "sp1-input.bin", packet_bytes)
    marker = (f"PAYABLE_SP1_STAGED instance={instance} key_sha256={key_sha} bundle_sha256={bundle_sha} "
              f"packet_sha256={sha256(packet).hexdigest()}")
    require(len(packet) == packet_bytes and packet[:32] == journal[:32] and
            sha256(packet[32:key_end]).digest() == journal[32:] and marker in result.stdout.splitlines(),
            "The staged payable SP1 packet differs from the selected proof")
    write_private(work / "sp1-public.bin", journal)
    return journal


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile", choices=("archived", "registered", "payable"))
    parser.add_argument("work", type=Path)
    parser.add_argument("pins", nargs="*", metavar="SHA256")
    args = parser.parse_args()
    pin_labels = {"registered": "registration, seal and Proof B", "payable": "Proof B, verifying key and instance"}
    if len(args.pins) != (0 if args.profile == "archived" else 3):
        if args.profile == "archived":
            parser.error("the archived profile uses its retained pins")
        parser.error(f"the {args.profile} profile requires {pin_labels[args.profile]} digests")
    try:
        if args.profile == "payable":
            bundle_sha, key_sha, instance = args.pins
            journal = stage_payable(args.work, bundle_sha, key_sha, instance)
        else:
            source, selected = (select_registered(args.work, *args.pins) if args.profile == "registered"
                                else select_archived(args.work))
            packet, journal = proof_packet(source, selected)
            write_private(args.work / "sp1-input.bin", packet)
            write_private(args.work / "sp1-public.bin", journal)
            instance, key_sha, bundle_sha = (selected["instance"], selected["verifyingKeySha256"],
                                             selected["bundleSha256"])
        print(f"RELEASE_SP1_INPUT instance={instance} key_sha256={key_sha} proof_b_sha256={bundle_sha} "
              f"journal_sha256={sha256(journal).hexdigest()}")
    except (RegtestError, OSError, ValueError, KeyError, IndexError, TypeError, subprocess.SubprocessError) as exc:
        details = str(exc) if isinstance(exc, RegtestError) else type(exc).__name__
        parser.exit(1, f"SP1 proof input refused: {details}\n")


if __name__ == "__main__":
    main()
