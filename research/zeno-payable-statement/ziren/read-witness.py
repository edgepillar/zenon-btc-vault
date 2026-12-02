"""Retain the bounded schema-2 witness from its pinned Actions archive."""

from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import stat
import sys
from zipfile import ZipFile


size = int(sys.argv[1])
digest = sys.argv[2]
target = Path(sys.argv[3])
if not 0 < size <= 32_768:
    raise SystemExit("Unexpected payable witness archive size")
raw = sys.stdin.buffer.read(size + 1)
if len(raw) != size or sha256(raw).hexdigest() != digest:
    raise SystemExit("Payable witness archive differs from the selected artifact")

limits = {
    "pending.json": 8192, "assigned-inputs.json": 49_152, "proposal.json": 49_152,
    "statement.json": 2048, "targets.json": 2048, "capture.sha256": 1024,
}
with ZipFile(BytesIO(raw)) as archive:
    members = archive.infolist()
    if len(members) != len(limits) or {item.filename for item in members} != set(limits):
        raise SystemExit("Unexpected payable capture archive members")
    for member in members:
        mode = stat.S_IFMT(member.external_attr >> 16)
        if mode not in (0, stat.S_IFREG) or not 0 < member.file_size <= limits[member.filename]:
            raise SystemExit("Unexpected payable capture member")
    with archive.open("proposal.json") as source:
        witness = source.read(limits["proposal.json"] + 1)
    if len(witness) != archive.getinfo("proposal.json").file_size:
        raise SystemExit("Payable witness member size differs")

decoded = json.loads(witness)
if decoded.get("schema") != 2 or len(decoded.get("inputs", [])) != 7:
    raise SystemExit("Expected the seven-input schema-2 witness")
with target.open("xb") as output:
    output.write(witness)
print(f"PAYABLE_WITNESS {len(witness)} {sha256(witness).hexdigest()}")
