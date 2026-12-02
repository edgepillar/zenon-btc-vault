"""Verify the two Bitcoin targets against the replayed payable contract state."""

from copy import deepcopy
from hashlib import sha3_256
from pathlib import Path
from struct import pack
import sys

from regtest import RegtestError, require

from .proofs import b64, check_proof, digest32, read_json, zenon_address_bytes


def call_bytes(input_record):
    raw = b64(input_record["Payload"])
    require(len(raw) >= 141 and raw[0] == 0 and int.from_bytes(raw[137:141], "big") == len(raw) - 141,
            "Expected a canonical payable CallL2 input")
    return raw


def verify_leaf(leaf, root, path, expected):
    value = None if leaf["value"] is None else b64(leaf["value"])
    require(digest32(leaf["path"]) == path and value == expected, "Payable authorization state differs")
    check_proof(path, root, b64(leaf["proof"]), value)


def verify(evidence, proposal, statement, targets):
    contract = digest32(proposal["contract"])
    commitment = b64(proposal["commitment"])
    pre = digest32(statement["preStateRoot"])
    post = digest32(statement["postStateRoot"])
    require(len(commitment) == 499 and commitment[18:30] == pack(">IQ", 1, 4) and commitment[46:110] == pre + post,
            "Payable roots differ from the batch commitment")
    require((evidence["schema"], evidence["chainId"], evidence["domain"], evidence["batch"]) == (1, 69, 1, 4) and
            digest32(evidence["contract"]) == contract and evidence["journal"] == statement["journal"] and
            digest32(evidence["preStateRoot"]) == pre and digest32(evidence["postStateRoot"]) == post and
            digest32(evidence["module"]) == sha3_256(b64(proposal["module"])).digest(), "Payable evidence differs from the proposal")
    claims = evidence["claims"]
    require(proposal["schema"] == 2 and proposal["firstOrdinal"] == 4 and len(proposal["inputs"]) == 7 and
            len(claims) == len(targets) == 2 and [claim["target"] for claim in claims] == targets,
            "Payable evidence differs from the retained targets")
    for key in ("asset", "owner", "input"):
        require(claims[0][key] != claims[1][key], "Expected two distinct payable claims")
    require((targets[0]["txid"], targets[0]["vout"]) != (targets[1]["txid"], targets[1]["vout"]),
            "The two payable claims share an outpoint")

    for i, claim in enumerate(claims):
        target = targets[i]
        authorization = proposal["inputs"][i + 4]
        registration = proposal["inputs"][i]
        sender = authorization["Ctx"]["L1Sender"]
        owner = sha3_256(b"L1_CALLER:" + zenon_address_bytes(sender)).digest()
        asset = digest32(claim["asset"])
        outpoint = digest32(target["txid"]) + pack(">I", target["vout"])
        payout = pack(">Q", target["sats"])
        recipient = digest32(target["recipient"])
        wire = call_bytes(authorization)
        register = call_bytes(registration)
        require(wire[1:33] == digest32(claim["source"]) and wire[33:65] == register[33:65] == contract and
                wire[73:137] == bytes(64) and register[73:105] == asset and register[105:137] == bytes(24) + payout and
                wire[145:] == outpoint + asset + payout + recipient and register[145:] == outpoint + payout + recipient and
                sender == registration["Ctx"]["L1Sender"] and digest32(claim["owner"]) == owner and
                claim["input"] == authorization["Ctx"]["GlobalInputIndex"], "Payable claim differs from its admitted calls")
        key = owner + outpoint

        def path(tag):
            return sha3_256(contract + sha3_256(bytes([tag]) + key).digest()).digest()

        registration_proofs = claim["registration"]
        require(len(registration_proofs) == 3, "Expected three registration fields")
        for tag, expected in enumerate((asset, payout, recipient), 1):
            verify_leaf(registration_proofs[tag - 1], post, path(tag), expected)
        auth_path = path(4)
        verify_leaf(claim["priorAbsence"], pre, auth_path, None)
        verify_leaf(claim["authorization"], post, auth_path, pack(">Q", claim["input"]))


def main(work):
    evidence = read_json(work / "payable-authorizations.json", 49_152)
    proposal = read_json(work / "proposal.json", 49_152)
    statement = read_json(work / "statement.json", 2048)
    targets = read_json(work / "targets.json", 2048)
    verify(evidence, proposal, statement, targets)
    changed = deepcopy(evidence)
    changed["claims"][0]["authorization"]["proof"] = changed["claims"][1]["authorization"]["proof"]
    try:
        verify(changed, proposal, statement, targets)
    except RegtestError as exc:
        require(str(exc) == "State proof path differs", "Unexpected swapped-authorization control result")
    else:
        raise RegtestError("The swapped payable authorization was accepted")
    print("PAYABLE_AUTHORIZATION_REPLAY claims=2 present=8 absent=2 swapped_proof=refused")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
