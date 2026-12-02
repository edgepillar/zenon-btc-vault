"""Compare the restored producers' Settlement journals to the retained proposal."""

import json
from pathlib import Path
import re
import sys
from urllib.request import ProxyHandler, Request, build_opener


recorded = Path(sys.argv[1])
pending = json.loads((recorded / "pending.json").read_bytes())
proposal = json.loads((recorded / "proposal.json").read_bytes())
statement = json.loads((recorded / "statement.json").read_bytes())
height = pending["height"]
if ((pending["schema"], pending["batch"], len(pending["sends"])) != (2, 4, 7)
        or type(height) is not int or height < 2):
    raise SystemExit("Expected the retained seven-input Batch 4 proposal")

expected = {
    "height": height,
    "hash": pending["hash"],
    "root": pending["root"],
    "journal": statement["journal"],
}
query = json.dumps({
    "jsonrpc": "2.0",
    "id": 1,
    "method": "ledger.getVaultPayableJournal",
    "params": [height, pending["hash"], pending["submitter"], proposal["commitment"]],
}).encode()
opener = build_opener(ProxyHandler({}))
ends = set()
for port in (35991, 35997):
    request = Request(f"http://127.0.0.1:{port}", data=query, headers={"Content-Type": "application/json"})
    with opener.open(request, timeout=15) as response:
        raw = response.read(16_385)
    if len(raw) > 16_384:
        raise SystemExit("Native journal response exceeded its byte limit")
    reply = json.loads(raw)
    if "error" in reply:
        raise SystemExit(f"Native journal query failed on port {port}: {reply['error']['message']}")
    result = reply["result"]
    chain_end = result.pop("chainEnd")
    if result != expected or not re.fullmatch(r"[0-9a-f]{64}", chain_end) or int(chain_end, 16) == 0:
        raise SystemExit(f"Native journal or checkpoint differs on port {port}")
    ends.add(chain_end)
if len(ends) != 1:
    raise SystemExit("Native input-chain ends differ between the restored views")
evidence = json.dumps({**expected, "chainEnd": ends.pop()}, sort_keys=True)
if len(sys.argv) == 3:
    with Path(sys.argv[2]).open("x", encoding="ascii") as output:
        output.write(evidence + "\n")
print("PAYABLE_NATIVE_CHECKPOINT " + evidence)
