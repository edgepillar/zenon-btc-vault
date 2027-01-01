"""mutate_go.py <go-zenon checkout> <test program> <part> <parts>: small faults in the Lane A wallet, which its tests should notice"""
import os, re, subprocess, sys, tempfile
from pathlib import Path
RULES = [(r"<=", "<"), (r">=", ">"), (r"(?<![<=>\-])<(?![<=\-\w])", "<="), (r"(?<![=<>\-])>(?![>=])", ">="), (r"==", "!="), (r"!=", "=="), (r"&&", "||"), (r"\|\|", "&&"),
         (r" \+ ", " - "), (r" - ", " + "), (r" / ", " * "), (r" \* ", " / "), (r"\+=", "-="), (r"\btrue\b", "false"), (r"\bfalse\b", "true"),
         (r"(?<![\w.\"'`\[\]])(\d[\d_]*)(?![\w.]*[\"'`\]])", None), (r"\bmin\(", "max("), (r"\bmax\(", "min("), (r"\bcontinue\b", "break"), (r"\bbreak\b", "continue"),
         (r"(?<![\w!)])!(?=[\w(])", ""), (r"^(\s*)(p\.[\w.]+(?: = .*|\(.*\))|delete\(.*\)|defer .*|[\w.]+ = .*)$", r"\1"), (r"^(\s*(?:\} else )?if )((?:[^;]*; )?)([^;{]*)( \{)$", r"\1\2!(\3)\4")]
def mutants(text):
    lines = text.split("\n"); inside = False
    for number, line in enumerate(lines, 1):
        bare = line.strip()
        if line.startswith(("import (", "const (", "type ")) and line.endswith(("(", "{")): inside = not line.startswith("const")
        if line in (")", "}"): inside = False
        if inside or not bare or bare.startswith("//"): continue
        code = line.split(" // ")[0]
        for pattern, new in RULES:
            for m in re.finditer(pattern, code):
                if code[:m.start()].count('"') % 2 or code[:m.start()].count("`") % 2: continue
                # Whether an error comes up is not what the wallet decides.
                if "err != nil" in code and (new in ("==",) or new and new.endswith(r"\4")) and not re.search(r"&&|\|\|", code): continue
                put = str(int(m[0].replace("_", "")) + 1) if new is None else m.expand(new)
                changed = code[:m.start()] + put + code[m.end():]
                if changed != code: yield number, changed, line
def main():
    source, program, part, parts = Path(sys.argv[1]).resolve(), str(Path(sys.argv[2]).resolve()), int(sys.argv[3]), int(sys.argv[4])
    path, wallet = source / "cmd/lane-a-wallet/main.go", Path(tempfile.mkdtemp()) / "wallet"
    def build(): return subprocess.run(["go", "build", "-mod=readonly", "-o", str(wallet), "./cmd/lane-a-wallet"], cwd=source, capture_output=True).returncode == 0
    said = []
    def fails():
        try:
            if "WORLDS" in os.environ:
                # Only the random worlds: <first>:<count>:<how often>, each time on new chains.
                first, count, times = map(int, (os.environ["WORLDS"] + ":1").split(":")[:3])
                for turn in range(times):
                    chain = subprocess.run([program, "-test.run", "^TestVaultLaneAWalletWorlds$", "-test.failfast", "-test.timeout=280s"], cwd=source / "internal/node",
                                          env={**os.environ, "LANE_A_WALLET": str(wallet), "LANE_A_WORLDS": f"{first + turn * count}:{count}"}, capture_output=True, text=True, timeout=300)
                    said[:] = [chain.stdout + chain.stderr]
                    if chain.returncode: return True
                return False
            unit = subprocess.run(["go", "test", "-mod=readonly", "-count=1", "-timeout=60s", "./cmd/lane-a-wallet"], cwd=source, capture_output=True, text=True, timeout=120)
            said[:] = [unit.stdout + unit.stderr]
            if unit.returncode: return True
            chain = subprocess.run([program, "-test.run", "^TestVaultLaneAWallet", "-test.failfast", "-test.parallel=4", "-test.timeout=150s"], cwd=source / "internal/node",
                                  env={**os.environ, "LANE_A_WALLET": str(wallet), "LANE_A_WORLDS": "1:5"}, capture_output=True, text=True, timeout=170)
            said[:] = [chain.stdout + chain.stderr]
            return chain.returncode != 0
        except subprocess.TimeoutExpired as late:
            said[:] = [f"no end: {late.cmd} {late.output}"]; return True
    assert build()
    for _ in range(int(os.environ.get("BASELINE", 3))):
        if fails():
            print("WITHOUT A FAULT", "\n".join(line[:400] for line in said[0].split("\n") if not line.startswith("{"))[-6000:], flush=True)
    if "BASELINE" in os.environ: return
    whole = path.read_text(); every = list(mutants(whole)); missed = built = 0
    if len(sys.argv) > 5:
        only = {tuple(line.split(" | -> | ")) for line in Path(sys.argv[5]).read_text().splitlines()}
        every = [m for m in every if (f"MISSED main.go:{m[0]} | {m[2].strip()[:160]}", m[1].strip()[:160]) in only]
    print("faults", len(every), flush=True)
    for index, (number, new, old) in enumerate(every):
        if index % parts != part: continue
        lines = whole.split("\n"); assert lines[number - 1] == old; lines[number - 1] = new; path.write_text("\n".join(lines))
        try:
            if not build(): continue
            built += 1; noticed = fails()
        finally: path.write_text(whole)
        if noticed and "WORLDS" in os.environ: print(f"SEEN main.go:{number} | {old.strip()[:160]} | -> | {new.strip()[:160]}", flush=True)
        if not noticed: missed += 1; print(f"MISSED main.go:{number} | {old.strip()[:160]} | -> | {new.strip()[:160]}", flush=True)
    print("done", missed, "of", built)
if __name__ == "__main__": main()
