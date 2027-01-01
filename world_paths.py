"""Counts in how many random worlds each line of the light vault's Python programs runs.

    python3 -B world_paths.py play <executor> <contract> <first> <count> <out.json> [options of the worlds]
    python3 -B world_paths.py sum <most> <out.json> ...      the lines that at most so many worlds run
"""
import json
import sys
from collections import Counter
from pathlib import Path

NAMES = ("light_relayer.py", "light_owner.py", "light_status.py", "spv_owner.py", "spv_evidence.py")


def lines(code):
    yield from (number for *_, number in code.co_lines() if number)
    for each in code.co_consts:
        if hasattr(each, "co_lines"):
            yield from lines(each)


def play(executor, contract, first, count, out, *options):
    monitor, tool, now = sys.monitoring, 3, set()
    monitor.use_tool_id(tool, "paths")

    def line(code, number):
        path = Path(code.co_filename)
        if path.name in NAMES and path.parent.name == "vault_evidence":
            now.add(f"{path.name}:{number}")
        return monitor.DISABLE
    monitor.register_callback(tool, monitor.events.LINE, line)
    monitor.set_events(tool, monitor.events.LINE)
    from tests import light_vault_world
    counts, worlds = Counter(), 0
    for seed in range(int(first), int(first) + int(count)):
        now.clear()
        monitor.restart_events()
        sys.argv = ["worlds", executor, contract, "--worlds", "1", "--first", str(seed), *options]
        light_vault_world.main()
        counts.update(now)
        worlds += 1
    Path(out).write_text(json.dumps({"worlds": worlds, "counts": counts}))


def total(most, *files):
    counts, worlds = Counter(), 0
    for each in map(json.loads, (Path(name).read_text() for name in files)):
        counts.update(each["counts"])
        worlds += each["worlds"]
    print("worlds", worlds)
    for name in NAMES:
        text = (Path("vault_evidence") / name).read_text()
        every = sorted(set(lines(compile(text, name, "exec"))))
        print(f"== {name}: {sum(counts[f'{name}:{number}'] > 0 for number in every)} of {len(every)} lines run")
        for number in every:
            if counts[f"{name}:{number}"] <= int(most):
                print(f"PATH {counts[f'{name}:{number}']:5} {name}:{number} {text.splitlines()[number - 1].strip()[:150]}")


if __name__ == "__main__":
    {"play": play, "sum": total}[sys.argv[1]](*sys.argv[2:])
