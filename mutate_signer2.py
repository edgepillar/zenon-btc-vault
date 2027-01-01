"""mutate_signer2.py <part> <parts> <test program> <node package>: tries the signer's faults that its own tests miss in whole swaps"""
import os, re, subprocess, sys
from pathlib import Path
source = Path("mutate_rust.py").read_text(); space = {}
exec(source[source.index("import os\n"):source.index("PART, PARTS")] + source[source.index("RULES = ["):source.index("def crate(name)")], space)
PART, PARTS, PROGRAM, PACKAGE = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], sys.argv[4]
S = Path("research/lane-a-adaptor"); CLI = os.environ["LANE_A_ADAPTOR_CLI"]
only = {tuple(line.split(" | -> | ")) for line in (line.rstrip("\n").ljust(1) for line in open("missed_signer.txt"))}
only = {(a, b.strip()) for a, *rest in (line.rstrip("\n").split(" | -> |") for line in open("missed_signer.txt")) for b in ["".join(rest)]}
every = [(path, number, new) for path in (S / "src/party.rs", S / "src/main.rs") for number, new in space["mutants"](path)]
every = [(p, n, new) for p, n, new in every if (f"MISSED {p.name}:{n} | {p.read_text().split(chr(10))[n - 1].strip()[:160]}", new.strip()[:160]) in only]
print("faults", len(every), flush=True)
def build():
    done = subprocess.run(["cargo", "build", "--locked", "--manifest-path", str(S / "Cargo.toml")], capture_output=True, text=True)
    if done.returncode: return False
    subprocess.run(["sudo", "install", "-m", "755", CLI, "/opt/lane-a-peer/lane-a-adaptor"], check=True); return True
def noticed(path):
    with_zkp = subprocess.run(["cargo", "test", "--locked", "--features", "zkp-crosscheck", "--manifest-path", str(S / "Cargo.toml")], capture_output=True, text=True)
    if with_zkp.returncode: return "the crosscheck"
    for name in ("Adaptor", "Operators"):
        try: done = subprocess.run([PROGRAM, "-test.run", f"^TestVaultLaneA{name}$", "-test.parallel=4", "-test.timeout=200s"], cwd=PACKAGE, capture_output=True, text=True, timeout=230)
        except subprocess.TimeoutExpired: return name + " without an end"
        if done.returncode: return name
    return None
assert build()
first = noticed(None); print("without a fault:", first, flush=True); assert first is None
for index, (path, number, new) in enumerate(every):
    if index % PARTS != PART: continue
    whole = path.read_text(); lines = whole.split("\n"); old, lines[number - 1] = lines[number - 1], new
    path.write_text("\n".join(lines))
    try: seen = noticed(path) if build() else "not built"
    finally: path.write_text(whole)
    print(f"{'MISSED' if seen is None else 'NOTICED by ' + seen} {path.name}:{number} | {old.strip()[:160]} | -> | {new.strip()[:160]}", flush=True)
print("done")
