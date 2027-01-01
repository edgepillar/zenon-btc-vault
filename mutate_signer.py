"""mutate_signer.py <part> <parts>: small faults in Lane A's signer, one at a time, which its own tests should notice. Run it at the
root of a checkout, beside mutate_rust.py."""
import os, sys
from pathlib import Path
source = Path("mutate_rust.py").read_text()
space = {}
head = source[source.index("import os\n"):source.index("PART, PARTS")] + source[source.index("RULES = ["):source.index("def crate(name)")]
exec(head, space)
PART, PARTS = int(sys.argv[1]), int(sys.argv[2])
S = Path("research/lane-a-adaptor")
paths = [S / "src/party.rs", S / "src/main.rs"]
every = [(path, number, new) for path in paths for number, new in space["mutants"](path)]
print("faults", len(every), flush=True)
if PARTS == 0: raise SystemExit
def noticed():
    code, said = space["run"](["cargo", "test", "--locked", "--manifest-path", str(S / "Cargo.toml"), *os.environ.get("FILTER", "").split()])
    return bool(code) and ("test result" in said or "panicked" in said or None)
assert noticed() is False, "the tests fail without a fault"
counts = {True: 0, False: 0, None: 0}
for index, (path, number, new) in enumerate(every):
    if index % PARTS != PART: continue
    whole = path.read_text(); lines = whole.split("\n"); old, lines[number - 1] = lines[number - 1], new
    path.write_text("\n".join(lines))
    try: seen = noticed()
    finally: path.write_text(whole)
    counts[seen] += 1
    if seen is False: print(f"MISSED {path.name}:{number} | {old.strip()[:160]} | -> | {new.strip()[:160]}", flush=True)
print("done", counts)
