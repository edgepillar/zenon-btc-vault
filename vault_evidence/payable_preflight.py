"""Compare restored Settlement journals with the qualified payable witness."""

import json
from pathlib import Path
import sys
from urllib.request import ProxyHandler, Request, build_opener

from regtest import require

from .proofs import read_json


LIMIT = 64 * 1024
OPENER = build_opener(ProxyHandler({}))
JOURNAL_METHOD = "ledger.getVaultPayableJournal"


def rpc(port, method, params):
    query = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    request = Request(f"http://127.0.0.1:{port}", data=query, headers={"Content-Type": "application/json"})
    with OPENER.open(request, timeout=15) as response:
        raw = response.read(LIMIT + 1)
    require(len(raw) <= LIMIT, "Settlement RPC response exceeds its bound")
    reply = json.loads(raw)
    require(reply["id"] == 1, "Unexpected Settlement RPC response ID")
    return reply


def compare(work):
    capture = work / "capture"
    pending = read_json(capture / "pending.json", 8192)
    proposal = read_json(capture / "proposal.json", 128 * 1024)
    statement = read_json(capture / "statement.json", 4096)
    require((pending["schema"], pending["chainId"], pending["domain"], pending["batch"], pending["height"],
             len(pending["sends"])) == (2, 69, 1, 5, 122, 9),
            "Expected the selected nine-call Batch 5 proposal")
    require((proposal["schema"], proposal["firstOrdinal"], len(proposal["inputs"])) == (2, 5, 9),
            "Payable witness range differs from the capture")
    views = {}
    for name, port in (("producer", 35991), ("rpc", 35997)):
        head = rpc(port, "ledger.getFrontierMomentum", [])["result"]
        require(head["chainIdentifier"] == 69 and head["height"] > pending["height"],
                f"The {name} view did not resume beyond the archived checkpoint")
        for phase, height, block, root in (
            ("captured", pending["height"], pending["hash"], pending["root"]),
            ("resumed", head["height"], head["hash"], head["stateRoot"]),
        ):
            result = rpc(port, JOURNAL_METHOD, [height, block, pending["submitter"], proposal["commitment"]])
            require(result.get("result") == {
                "height": height, "hash": block, "root": root,
                "journal": statement["journal"], "chainEnd": statement["chainEnd"],
            }, f"The {name} {phase} Settlement view differs from the qualified witness: {result}")
            views[f"{name}-{phase}"] = result["result"]
        rejection = rpc(port, JOURNAL_METHOD, [pending["height"], "0" * 64, pending["submitter"], proposal["commitment"]])
        require(rejection.get("error", {}).get("message") == "expected the selected canonical devnet header",
                f"The {name} RPC did not refuse the different checkpoint hash")

    return {"schema": 1, "batch": 5, "firstOrdinal": 5, "calls": 9, "views": views}


if __name__ == "__main__":
    [directory] = sys.argv[1:]
    work = Path(directory)
    evidence = json.dumps(compare(work), sort_keys=True)
    with (work / "settlement-preflight.json").open("x", encoding="ascii") as output:
        output.write(evidence + "\n")
    print("PAYABLE_SETTLEMENT_PREFLIGHT " + evidence)
