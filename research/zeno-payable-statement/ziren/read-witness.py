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

with ZipFile(BytesIO(raw)) as archive:
    members = archive.infolist()
    if len(members) != 1 or members[0].filename != "payable-wasm-witness.json":
        raise SystemExit("Unexpected payable witness archive members")
    member = members[0]
    mode = stat.S_IFMT(member.external_attr >> 16)
    if mode not in (0, stat.S_IFREG) or not 0 < member.file_size <= 49_152:
        raise SystemExit("Unexpected payable witness member")
    with archive.open(member) as source:
        witness = source.read(49_153)
    if len(witness) != member.file_size:
        raise SystemExit("Payable witness member size differs")

decoded = json.loads(witness)
if decoded.get("schema") != 2 or len(decoded.get("inputs", [])) != 7:
    raise SystemExit("Expected the seven-input schema-2 witness")
with target.open("xb") as output:
    output.write(witness)
print(f"PAYABLE_WITNESS {len(witness)} {sha256(witness).hexdigest()}")
