"""mutate_try.py <devnet> <part> <parts>: small faults in the lines that changed since a commit, which the tests should notice"""
import re, subprocess, sys
from pathlib import Path
DEV, PART, PARTS = Path(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3])
SINCE = "c31a54a9"  # the merge of #418
V = "research/zeno-multi-asset-vault"
TS = ["spv-client", "light-relayer", "light-relayer-service", "light-owner", "light-deposit", "light-status", "vault-withdraw", "spv-account",
      "vault-receive", "vault-key", "light-rules", "light-release", "light-refund", "light-deploy", "spv-owner"]
PY = ["vault_evidence/light_relayer.py", "vault_evidence/light_status.py", "vault_evidence/light_wallet.py", "vault_evidence/light_owner.py", "vault_evidence/light_release.py", "vault_evidence/light_root.py", "vault_evidence/light_rules.py"]
TESTS = sorted(str(p.relative_to(DEV)) for p in (DEV / "flows").glob("*.test.ts") if not p.name.startswith("light-link"))
RULES = [(r"<=", "<"), (r">=", ">"), (r"(?<![<=>-])<(?![<=\w])", "<="), (r"(?<![=<>-])>(?![>=])", ">="), (r"===", "!=="), (r"!==", "==="),
         (r"(?<![=!<>])==(?!=)", "!="), (r"(?<![=!])!=(?!=)", "=="), (r"&&", "||"), (r"\|\|", "&&"), (r" and ", " or "), (r" or ", " and "),
         (r" \+ (?!\")", " - "), (r" - ", " + "), (r"\btrue\b", "false"), (r"\bfalse\b", "true"), (r"\bTrue\b", "False"), (r"\bFalse\b", "True"),
         (r"(?<![\w.\"'`])(\d[\d_]*)(?=n?\b)(?![\w.]*[\"'`])", None), (r"\?\? ", "&& "), (r"^(\s*)await set\(.*\)$", r"\1"), (r"\bif \(", "if (!("), (r"\bif not ", "if "), (r"\?\.", "?.")]
def since(name):
    found = set()
    for m in re.finditer(r"^@@ -\S+ \+(\d+)(?:,(\d+))? @@", subprocess.run(["git", "diff", "-U0", SINCE, "HEAD", "--", name], capture_output=True, text=True, check=True).stdout, re.M):
        found.update(range(int(m[1]), int(m[1]) + int(m[2] or 1)))
    return found
def changed(name):
    text = Path(name).read_text().split("\n")
    if not name.endswith(".py"): return since(name)
    # Neither a docstring nor a program's options.
    import ast
    skip = set()
    for node in ast.walk(ast.parse("\n".join(text))):
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str): skip.update(range(node.lineno, node.end_lineno + 1))
        if isinstance(node, ast.FunctionDef) and node.name == "main": skip.update(range(node.lineno, node.end_lineno + 1))
    return since(name) - skip
def mutants(path, name):
    text = path.read_text().split("\n")
    for number in sorted(changed(name)):
        line = text[number - 1]
        bare = line.strip()
        if not bare or bare.startswith(("//", "#", "*", "import", "}", "from ", '"""')): continue
        code = line.split("  // ")[0]
        for pattern, new in RULES:
            for m in re.finditer(pattern, code):
                # Not inside a text.
                if code[:m.start()].count('"') % 2 or code[:m.start()].count("`") % 2: continue
                if new is None: put = str(int(m[0].replace("_", "")) + 1)
                elif new == "if (!(":
                    depth, end = 1, m.end()
                    while end < len(code) and depth: depth += {"(": 1, ")": -1}.get(code[end], 0); end += 1
                    if depth: continue
                    yield number, code[:m.start()] + "if (!(" + code[m.end():end - 1] + "))" + code[end:], line; continue
                else: put = m.expand(new)
                if put == m[0]: continue
                yield number, code[:m.start()] + put + code[m.end():], line
def run_ts():
    return subprocess.run(["npm", "exec", "--offline", "--", "tsx", "--test", *TESTS], cwd=DEV, capture_output=True, text=True, timeout=240).returncode
def run_py():
    return subprocess.run([sys.executable, "-B", "-m", "unittest", "tests.test_light_relayer", "tests.test_light_status", "tests.test_light_wallet",
                           "tests.test_light_owner", "tests.test_light_release", "tests.test_light_root", "tests.test_light_rules"], capture_output=True, text=True, timeout=120).returncode
work = [(DEV / f"flows/{n}.ts", f"{V}/{n}.ts", run_ts) for n in TS] + [(Path(n), n, run_py) for n in PY]
assert run_ts() == 0 and run_py() == 0, "the tests fail without a fault"
every = [(path, name, run, *m) for path, name, run in work for m in mutants(path, name)]
print("faults", len(every), flush=True)
missed = 0
for index, (path, name, run, number, new, old) in enumerate(every):
    if index % PARTS != PART: continue
    whole = path.read_text(); lines = whole.split("\n"); assert lines[number - 1] == old
    lines[number - 1] = new; path.write_text("\n".join(lines))
    try: result = run()
    except subprocess.TimeoutExpired: result = 1
    finally: path.write_text(whole)
    if result == 0:
        missed += 1; print(f"MISSED {Path(name).name}:{number} | {old.strip()[:150]} | -> | {new.strip()[:150]}", flush=True)
print("done", missed)
