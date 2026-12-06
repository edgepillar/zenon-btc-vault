"""Bind the payable Groth16 artifact and the isolated Settlement receipt."""

from hashlib import sha256
import json
import os
from pathlib import Path
import re
import sys

from regtest import require

from .archives import checked_archive, read_member
from .payable_capture import ARCHIVE_SHA256
from .proofs import digest32, read_json, write_private


MEMBERS = {"fixture.json": 8192, "stage.json": 16384}
VK_SHA256 = "b3e14fe98042c3ff6f219172965bddd8dda586c556adac9b4acbd285e13d3cdb"
RECURSION_ROOT = "007ad39482c4460fe91d19534ecc20e27d374c3e17c0fe5f44d7cf7cb0fd2349"
REPOSITORY = "edgepillar/zenon-btc-vault"
CAPTURE = {"run": 47602345901, "artifact": 15968294435, "sha256": ARCHIVE_SHA256}


def proof_descriptor(record, name, limit):
    require(record["name"] == name and type(record["bytes"]) is int and 0 < record["bytes"] <= limit,
            "Unexpected recursion proof file")
    digest32(record["sha256"])
    return record


def check_archive(record, run, source, name_pattern, limit):
    require(record["run"] == run and record["source"] == source and re.fullmatch(name_pattern, record["name"]) and
            type(record["id"]) is int and record["id"] > 0 and
            type(record["bytes"]) is int and 0 < record["bytes"] <= limit and
            re.fullmatch(r"sha256:[a-f0-9]{64}", record["archiveDigest"]),
            "A recursion input archive differs from its expected producer or bounds")


def validate_groth16(fixture_raw, final, selection, guest, pins):
    require(final["schema"] == 1 and final["repository"] == REPOSITORY and final["stage"] == "groth16" and
            all(final[key] == selection[key] for key in ("source", "run", "attempt")),
            "Groth16 provenance differs from the selected producer")
    core = final["core"]
    require(core["schema"] == 1 and core["repository"] == REPOSITORY and
            all(core[key] == pins["core"][key] for key in ("source", "run", "attempt")),
            "Groth16 provenance refers to a different Core producer")
    core_guest = core["guest"]
    require(all(core_guest[key] == guest[key] for key in (
        "source", "run", "attempt", "artifact", "archiveSha256", "hostSha256",
        "guestKey", "guestElfSha256", "witnessSha256", "journal",
    )) and core_guest["capture"] == CAPTURE, "Groth16 provenance refers to a different guest or witness")
    check_archive(core["archive"], core["run"], core["source"], "current-payable-core", 2 * 1024**3 + 16384)
    require(type(core["proof"]["bytes"]) is int and 0 < core["proof"]["bytes"] <= 2 * 1024**3,
            "Invalid payable Core proof bounds")
    digest32(core["proof"]["sha256"])

    plan = (
        ("compress", "compressor", "compressed.bin", 16 * 1024**2),
        ("outer", "wrapper", "outer.bin", 256 * 1024**2),
        ("groth16", "wrapper", "fixture.json", MEMBERS["fixture.json"]),
    )
    require(len(final["stages"]) == len(plan), "Incomplete payable recursion chain")
    previous_sha = core["proof"]["sha256"]
    tools = pins["tools"]
    for index, (row, (stage, tool, name, limit)) in enumerate(zip(final["stages"], plan)):
        expected_tool = {**tools[tool], **{key: tools[key] for key in ("run", "attempt", "job", "source")}}
        require(row["stage"] == stage and row["tool"] == expected_tool and row["inputSha256"] == previous_sha,
                "A recursion stage used a different proof or tool")
        previous = row["input"]
        if index == 0:
            require(previous == core["archive"], "The compressor used a different Core archive")
        else:
            label = "compressed" if index == 1 else "outer"
            check_archive(previous, selection["run"], selection["source"], rf"current-payable-{label}-[1-9][0-9]*",
                          plan[index - 1][3] + 16384)
        previous_sha = proof_descriptor(row["proof"], name, limit)["sha256"]

    fixture_sha = sha256(fixture_raw).hexdigest()
    require(final["proof"] == final["stages"][-1]["proof"] and
            final["proof"] == {"name": "fixture.json", "bytes": len(fixture_raw), "sha256": fixture_sha},
            "The final Groth16 fixture differs from the recursion proof record")
    fixture = json.loads(fixture_raw)
    require(fixture["schema"] == "zeno-settlement-r4-groth16-v1" and fixture["version"] == "v2.0.0" and
            fixture["verificationKeySha256"] == VK_SHA256 and fixture["guestKey"] == guest["guestKey"] and
            fixture["journal"] == guest["journal"] and re.fullmatch(r"[a-f0-9]{512}", fixture["proof"]),
            "The Groth16 fixture does not match the selected payable statement")
    masked = bytearray(sha256(digest32(fixture["journal"])).digest())
    masked[0] &= 31
    require(fixture["publicInputs"] == [
        str(int(fixture["guestKey"], 16)), str(int.from_bytes(masked, "big")), str(int(RECURSION_ROOT, 16)),
    ], "Groth16 public inputs differ from the payable journal")
    return fixture_sha


def select_groth16(stream, selection, work, pins_dir):
    guest = read_json(pins_dir / "qualified-guest.json", 4096)
    pins = read_json(pins_dir / "qualified-recursion.json", 4096)
    with checked_archive(stream, selection["bytes"], selection["archiveSha256"], MEMBERS,
                         max_archive_bytes=32 * 1024) as archive:
        fixture = read_member(archive, "fixture.json", MEMBERS["fixture.json"])
        stage = read_member(archive, "stage.json", MEMBERS["stage.json"])
        fixture_sha = validate_groth16(fixture, json.loads(stage), selection, guest, pins)
    target = work / "groth16"
    target.mkdir(mode=0o700)
    write_private(target / "fixture.json", fixture)
    write_private(target / "stage.json", stage)
    metadata = {**selection, "fixtureSha256": fixture_sha, "stageSha256": sha256(stage).hexdigest()}
    write_private(target / "selection.json", (json.dumps(metadata) + "\n").encode())
    return fixture_sha


def record_submission(work):
    acceptance_raw = read_member(work, "acceptance.json", 96 * 1024)
    acceptance = json.loads(acceptance_raw)
    proof_dir = work / "groth16"
    selection = read_json(proof_dir / "selection.json", 4096)
    fixture_raw = read_member(proof_dir, "fixture.json", MEMBERS["fixture.json"])
    provenance_raw = read_member(proof_dir, "stage.json", MEMBERS["stage.json"])
    require(sha256(fixture_raw).hexdigest() == selection["fixtureSha256"] and
            sha256(provenance_raw).hexdigest() == selection["stageSha256"],
            "The proof material changed after artifact selection")
    fixture = json.loads(fixture_raw)
    provenance = json.loads(provenance_raw)
    accepted = acceptance["accepted"]
    eligible = acceptance["eligible"]
    require((acceptance["schema"], acceptance["chainId"], acceptance["domain"], acceptance["batch"]) == (2, 69, 1, 5) and
            len(acceptance["inputSends"]) == len(acceptance["admitted"]["ordinals"]) == 9 and
            acceptance["witnessSha256"] == provenance["core"]["guest"]["witnessSha256"] and
            acceptance["fixtureSha256"] == selection["fixtureSha256"] and
            acceptance["proofSha256"] == sha256(bytes.fromhex(fixture["proof"])).hexdigest() and
            acceptance["journal"] == fixture["journal"] and acceptance["guestKey"] == fixture["guestKey"],
            "Settlement receipt differs from the selected payable proof")
    for phase, expected in (("before", (5, 5)), ("resumed", (5, 5)), ("accepted", (6, 14)), ("eligible", (6, 14))):
        require((acceptance[phase]["nextBatch"], acceptance[phase]["consumed"]) == expected,
                "Settlement receipt has an unexpected cursor")
    for phase in ("before", "resumed"):
        require(all(acceptance[phase][field]["value"] is None for field in ("batch", "anchor")),
                "The captured batch or anchor already existed before submission")
    require(accepted["receiveCode"] == 1 and accepted["height"] < eligible["height"] == eligible["finalizeAtHeight"] and
            all(accepted[field]["value"] and accepted[field]["value"] == eligible[field]["value"]
                for field in ("batch", "anchor")),
            "The accepted batch did not reach the selected eligibility height")
    for digest in (accepted["send"], accepted["receive"], acceptance["sendDataSha256"], eligible["hash"], eligible["root"]):
        digest32(digest)

    submission = {
        "schema": 1, "repository": os.environ["GITHUB_REPOSITORY"], "source": os.environ["GITHUB_SHA"],
        "run": int(os.environ["GITHUB_RUN_ID"]), "attempt": int(os.environ["GITHUB_RUN_ATTEMPT"]),
        "capture": CAPTURE, "witnessSha256": acceptance["witnessSha256"], "groth16": selection,
        "acceptanceSha256": sha256(acceptance_raw).hexdigest(),
        "journal": acceptance["journal"], "guestKey": acceptance["guestKey"], "proofSha256": acceptance["proofSha256"],
        "send": accepted["send"], "receive": accepted["receive"], "sendDataSha256": acceptance["sendDataSha256"],
        "acceptedHeight": accepted["height"],
        "eligible": {key: eligible[key] for key in ("height", "hash", "root")},
    }
    raw = (json.dumps(submission, sort_keys=True) + "\n").encode()
    write_private(work / "submission.json", raw)
    print(f"PAYABLE_SETTLEMENT_SUBMISSION {sha256(raw).hexdigest()}")


if __name__ == "__main__":
    mode, directory, *extra = sys.argv[1:]
    if mode == "select":
        metadata, pins = extra
        print(select_groth16(sys.stdin.buffer, json.loads(metadata), Path(directory), Path(pins)))
    elif mode == "receipt" and not extra:
        record_submission(Path(directory))
    else:
        raise SystemExit("Expected select WORK METADATA PINS or receipt WORK")
