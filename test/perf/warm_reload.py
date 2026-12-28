#!/usr/bin/env python3
"""Compare warm async LLVM reloads with the same configuration in off mode."""
import argparse
from contextlib import ExitStack
import json
import math
from pathlib import Path
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from compiler import check, configuration, start, stop, wait_for_load, wait_ready


def open_session(stack, root, home, mode):
    home.mkdir()
    config = home / "bird.conf"
    config.write_text(configuration("llvm-aot", mode))
    proc, command = start(root, home, home / "fc", config)
    stack.callback(stop, proc)
    wait_ready(proc, home / "ctl")
    if mode == "async":
        wait_for_load(command, proc)
    # Warm both the parser and the client separately from the timed pairs.
    reload_once(command, mode)
    return command


def reload_once(command, mode):
    started = time.monotonic_ns()
    result = command("configure")
    elapsed = (time.monotonic_ns() - started) / 1_000_000
    check("Reconfigured" in result, result)
    state = command("show memory")
    expected = "loaded 2, hits 2" if mode == "async" else "loaded 0, hits 0"
    check(expected + ", misses 0, failed 0" in state, state)
    routes = command("show route table raw filter test_one")
    check(routes.count("blackhole") == 68 and "/25" not in routes, routes)
    return elapsed


def measure(root, home, repeat):
    with ExitStack() as stack:
        modes = ["off", "async"]
        clients = {mode: open_session(stack, root, home / mode, mode) for mode in modes}
        rows = []
        for turn in range(repeat):
            order = modes[::-1] if turn % 2 else modes
            row = {mode: reload_once(clients[mode], mode) for mode in order}
            rows.append(dict(turn=turn, first=order[0], delta=row["async"] - row["off"], **row))
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, default=Path.cwd())
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--repeat", type=int, default=100)
    args = parser.parse_args()
    if args.repeat < 1:
        parser.error("--repeat must be positive")
    with tempfile.TemporaryDirectory() as directory:
        rows = measure(args.build.resolve(), Path(directory), args.repeat)
    # Nearest-rank percentiles of paired differences, not difference of percentiles.
    rank = math.ceil(.95 * len(rows)) - 1
    p95 = {key: sorted(row[key] for row in rows)[rank] for key in ("off", "async", "delta")}
    args.out.write_text(json.dumps(dict(unit="ms", p95=p95, samples=rows), indent=2))
    check(p95["delta"] < 50, p95)


if __name__ == "__main__":
    main()
