"""mutate_lane.py <part> <parts>: small faults in the Lane A programs, which their tests should notice"""
import ast, re, subprocess, sys
from pathlib import Path
PART, PARTS = int(sys.argv[1]), int(sys.argv[2])
FILES = [f"lane_a/{name}.py" for name in ("depositor", "counterparty", "swap", "timing", "peer", "signer", "private_zenon")]
QUICK = ["timing", "counterparty", "waiting", "counterparty_program", "swap", "depositor"]
SLOW = ["operators", "world", "peer"]
RULES = [(r"<=", "<"), (r">=", ">"), (r"(?<![<=>-])<(?![<=\w])", "<="), (r"(?<![=<>-])>(?![>=])", ">="), (r"(?<![=!<>])==(?!=)", "!="), (r"!=(?!=)", "=="),
         (r"\band\b", "or"), (r"\bor\b", "and"), (r" \+ ", " - "), (r" - ", " + "), (r" // ", " * "), (r" \* ", " // "), (r"\bTrue\b", "False"), (r"\bFalse\b", "True"),
         (r"(?<![\w.\"'])(\d[\d_]*)(?=\b)(?![\w.]*[\"'])", None), (r"\bif not ", "if "), (r"\bif (?!not )(.*):$", r"if not (\1):"), (r"\bnot in\b", "in"), (r"(?<!not )\bin\b(?=.*:$)", None),
         (r"\bis not None\b", "is None"), (r"\bis None\b", "is not None"), (r"\bmin\(", "max("), (r"\bmax\(", "min("), (r"^(\s*)raise .*$", r"\1pass"),
         (r"^(\s*)(self\.[\w.]+\(.*\)|[a-z_]+\(.*\))$", r"\1pass")]
def mutants(path):
    text = path.read_text().split("\n"); skip = set()
    for node in ast.walk(ast.parse("\n".join(text))):
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant): skip.update(range(node.lineno, node.end_lineno + 1))
    for number, line in enumerate(text, 1):
        bare = line.strip()
        if number in skip or not bare or bare.startswith(("#", "import", "from ", "@", ")")) or "add_argument" in bare or "for " in bare and bare.endswith(":") and " in " in bare: continue
        code = line.split("  # ")[0]
        for pattern, new in RULES:
            for m in re.finditer(pattern, code):
                if code[:m.start()].count('"') % 2: continue
                if new is None:
                    if m[0] == "in": continue
                    put = str(int(m[0].replace("_", "")) + 1)
                else: put = m.expand(new)
                changed = code[:m.start()] + put + code[m.end():]
                if changed == code: continue
                whole = text[:]; whole[number - 1] = changed
                try: compile("\n".join(whole), str(path), "exec")
                except SyntaxError: continue
                yield number, changed, line
def fails():
    for tests in (QUICK, SLOW):
        try:
            if subprocess.run([sys.executable, "-B", "-m", "unittest", "-f", *(f"tests.test_lane_a_{t}" for t in tests)], capture_output=True, timeout=120).returncode: return True
        except subprocess.TimeoutExpired: return True
    return False
assert not fails(), "the tests fail without a fault"
every = [(Path(n), *m) for n in FILES for m in mutants(Path(n))]
only = {tuple(line.split(" | -> | ")[i] for i in (0, 1)) for line in Path(sys.argv[3]).read_text().splitlines()} if len(sys.argv) > 3 else None
if only is not None: every = [m for m in every if (f"MISSED {m[0].name}:{m[1]} | {m[3].strip()[:160]}", m[2].strip()[:160]) in only]
print("faults", len(every), flush=True); missed = 0
for index, (path, number, new, old) in enumerate(every):
    if index % PARTS != PART: continue
    whole = path.read_text(); lines = whole.split("\n"); assert lines[number - 1] == old
    lines[number - 1] = new; path.write_text("\n".join(lines))
    try: noticed = fails()
    finally: path.write_text(whole)
    if not noticed: missed += 1; print(f"MISSED {path.name}:{number} | {old.strip()[:160]} | -> | {new.strip()[:160]}", flush=True)
print("done", missed)
