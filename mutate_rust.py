"""mutate_rust.py <part> <parts> <what>: small faults in the Rust code that the light vault runs, one at a time, which the tests
should notice. `what` is `crates` for the light client and the verifier with their own tests, `count` for the number of faults, or a
prepared work directory of contract-light-client/check.sh for the contract with its tests on the pinned executor."""
import os
import re
import signal
import subprocess
import sys
from pathlib import Path

PART, PARTS, WHAT = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
HERE = Path("research/zeno-multi-asset-vault")
RULES = [(r"<=", "<"), (r">=", ">"), (r"(?<= )<(?= )", "<="), (r"(?<= )>(?= )", ">="), (r"==", "!="), (r"!=", "=="),
         (r"&&", "||"), (r"\|\|(?= )", "&&"), (r" \+ ", " - "), (r" - ", " + "), (r" \* ", " + "), (r" / ", " * "), (r" % ", " / "),
         (r"<<", ">>"), (r">>", "<<"), (r"(?<= )&(?= )", "|"), (r"(?<= )\|(?= )", "&"), (r"\btrue\b", "false"), (r"\bfalse\b", "true"),
         (r" \+= ", " -= "), (r" -= ", " += "), (r"\.\.=", ".."), (r"(?<=[\w)\]])\.\.(?=[\w(])", "..="), (r"\bmin\(", "max("),
         (r"\bmax\(", "min("), (r"\bis_some\(", "is_none("), (r"\bis_none\(", "is_some("), (r"\bsaturating_sub\(", "wrapping_sub("),
         (r"(?<![\w.#'])(0x[0-9a-f_]+|\d[\d_]*)(?!\w|\.\d)", None), (r"^(\s*)(?:\} else )?if (?!let\b)(.*) \{$", "not")]


def mutants(path):
    lines = path.read_text().split("\n")
    end = next((at for at, line in enumerate(lines) if line.startswith("#[cfg(test)]")), len(lines))
    depth = 0
    for number, line in enumerate(lines[:end], 1):
        bare = line.strip()
        if not bare or bare.startswith(("//", "#[", "#![", "use ", "pub use ", "extern ", "mod ", "pub mod ", "assert", "\"", "debug_assert")):
            continue
        code = line.split(" // ")[0]
        for pattern, new in RULES:
            for m in re.finditer(pattern, code):
                if code[:m.start()].count('"') % 2:
                    continue
                if new is None:
                    text = m[0].replace("_", "")
                    put = hex(int(text, 16) + 1) if text.startswith("0x") else str(int(text) + 1)
                elif new == "not":
                    yield number, re.sub(r"if (.*) \{$", r"if !(\1) {", code)
                    continue
                else:
                    put = new
                yield number, code[:m.start()] + put + code[m.end():]
        # A statement that stands alone, as a check whose error the caller gets.
        if (bare.endswith(";") and not re.match(r"(let|const|pub|static|return|break|continue|type|\w+:|\}|\))", bare)
                and bare.count("(") == bare.count(")") and ("(" in bare or "=" in bare)):
            before = lines[number - 2].strip()
            if before.endswith((";", "{", "}")) or before.startswith("//") or not before:
                yield number, ""


def run(args, cwd=None, limit=240, **more):
    """A fault can make a test run for ever or take all of the machine's memory, which would end the job."""
    process = subprocess.Popen(["bash", "-c", 'ulimit -v 8000000; exec "$@"', "run", *args], cwd=cwd, text=True, start_new_session=True,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env={**os.environ, **more})
    try:
        said, _ = process.communicate(timeout=limit)
        return process.returncode, said
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        process.communicate()
        return 1, "test result: timeout"


def crate(name):
    return ["cargo", "test", "--locked", "--features", "pieces,signet", "--manifest-path", str(HERE / name / "Cargo.toml")]


CRATES = [HERE / "light-client/src/lib.rs", HERE / "light-client/src/state.rs"] + [
    HERE / f"vault-spv/src/{name}.rs" for name in ("chain", "coinbase", "evidence", "final_chain", "lean_hash", "merkle", "transaction",
                                                    "u256", "vault", "lib", "hash")]
if WHAT == "count":
    for path in [*CRATES, *(HERE / f"contract-light-client/src/{name}.rs" for name in ("lib", "leaves", "memory", "heap"))]:
        print(path, len(list(mutants(path))))
    raise SystemExit
if WHAT == "crates":
    paths = CRATES

    def noticed(path):
        for name in ("light-client",) if "light-client" in str(path) else ("vault-spv", "light-client"):
            code, said = run(crate(name))
            if code:
                return "test result" in said or "panicked" in said or None
        return False
else:
    work = Path(WHAT).resolve()
    sdk, contract = work / "sdk", work / "sdk/examples/btc_vault_light"
    paths = [contract / f"src/{name}.rs" for name in ("lib", "leaves", "memory", "heap")]
    wrapper = (HERE / "contract-light-client/harness/rustc-any-host.sh").resolve()

    def noticed(path):
        code, said = run(["target/debug/cargo-zeno", "build"], sdk, ZENO_EXEC=str(work / "zeno-exec-today"), RUSTC_WRAPPER=str(wrapper))
        if code:
            return None
        code, said = run(["bash", "-c", f"source {(HERE / 'upstream.sh').resolve()}; fresh_artifacts {contract}/artifacts"])
        fresh = said.strip().split("\n")[-1]
        code, said = run(["cargo", "test", "--lib", "--locked", "--package", "btc_vault_light", "--", "--test-threads=2",
                          "--include-ignored"], sdk, ZENO_EXEC=str(work / "zeno-exec-next"), INPUT_GAS="2000000", ZENO_FRESH=fresh)
        return bool(code) and ("test result" in said or "panicked" in said or None)

every = [(path, number, new) for path in paths for number, new in mutants(path)]
def shown(path, number, new):
    old = path.read_text().split("\n")[number - 1]
    return f"MISSED {path.parent.parent.name}/{path.name}:{number} | {old.strip()[:140]} | -> | {new.strip()[:140]}"


# With ONLY=<missed.txt> it tries only what an earlier trial had missed.
if "ONLY" in os.environ:
    only = {line.strip() for line in Path(os.environ["ONLY"]).read_text().splitlines()}
    every = [fault for fault in every if shown(*fault).strip() in only]
print("faults", len(every), flush=True)
assert noticed(paths[0]) is False, "the tests fail without a fault"
counts = {True: 0, False: 0, None: 0}
for index, (path, number, new) in enumerate(every):
    if index % PARTS != PART:
        continue
    whole = path.read_text()
    lines = whole.split("\n")
    old, lines[number - 1] = lines[number - 1], new
    path.write_text("\n".join(lines))
    try:
        seen = noticed(path)
    finally:
        path.write_text(whole)
    counts[seen] += 1
    if seen is False:
        print(f"MISSED {path.parent.parent.name}/{path.name}:{number} | {old.strip()[:140]} | -> | {new.strip()[:140]}", flush=True)
print("done", counts)
