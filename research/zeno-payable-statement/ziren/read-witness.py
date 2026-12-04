"""Read the bounded schema-2 witness from a verified Actions archive."""

import argparse
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import re
import stat
import sys
from zipfile import ZipFile


MEMBER_LIMITS = {
    "pending.json": 8192, "assigned-inputs.json": 49_152, "proposal.json": 49_152,
    "statement.json": 2048, "targets.json": 2048, "capture.sha256": 1024,
}


def read_member(archive, name):
    with archive.open(name) as source:
        content = source.read(MEMBER_LIMITS[name] + 1)
    if len(content) != archive.getinfo(name).file_size:
        raise SystemExit("Payable capture member size differs")
    return content


def read_capture(source, size, digest, read_journal):
    if not 0 < size <= 32_768:
        raise SystemExit("Unexpected payable witness archive size")
    raw = source.read(size + 1)
    if len(raw) != size or sha256(raw).hexdigest() != digest:
        raise SystemExit("Payable witness archive differs from the selected artifact")

    journal = None
    with ZipFile(BytesIO(raw)) as archive:
        members = archive.infolist()
        if len(members) != len(MEMBER_LIMITS) or {item.filename for item in members} != set(MEMBER_LIMITS):
            raise SystemExit("Unexpected payable capture archive members")
        for member in members:
            mode = stat.S_IFMT(member.external_attr >> 16)
            if mode not in (0, stat.S_IFREG) or not 0 < member.file_size <= MEMBER_LIMITS[member.filename]:
                raise SystemExit("Unexpected payable capture member")
        witness = read_member(archive, "proposal.json")
        if read_journal:
            statement = json.loads(read_member(archive, "statement.json"))
            journal = statement.get("journal") if isinstance(statement, dict) else None
            if not isinstance(journal, str) or not re.fullmatch("[0-9a-f]{64}", journal):
                raise SystemExit("Unexpected payable capture journal")

    decoded = json.loads(witness)
    if decoded.get("schema") != 2 or len(decoded.get("inputs", [])) != 7:
        raise SystemExit("Expected the seven-input schema-2 witness")
    return witness, journal


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("size", type=int)
    parser.add_argument("digest")
    parser.add_argument("target", type=Path)
    parser.add_argument("journal", nargs="?")
    parser.add_argument("--journal-file", type=Path)
    args = parser.parse_args()
    witness, journal = read_capture(
        sys.stdin.buffer, args.size, args.digest, args.journal is not None or args.journal_file is not None,
    )
    if args.journal is not None and journal != args.journal:
        raise SystemExit("Payable capture journal differs from the selected statement")
    with args.target.open("xb") as output:
        output.write(witness)
    if args.journal_file is not None:
        with args.journal_file.open("x", encoding="ascii") as output:
            output.write(journal + "\n")
    print(f"PAYABLE_WITNESS {len(witness)} {sha256(witness).hexdigest()}")


if __name__ == "__main__":
    main()
