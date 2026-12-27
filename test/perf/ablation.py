#!/usr/bin/env python3
"""Rotate prewarmed daemons on identical filters.py data and named predicates."""
import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import random
import re
import statistics
import sys
import tempfile
import time

from matrix import SUITE
from mappers import cpu_time, memory

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from compiler import check, start, stop, wait_ready


def build_config(suite, count):
    rnd = random.Random(1)
    nets = suite.networks(count)
    definitions = suite.definitions(nets, rnd)
    rules = [f"filter predicate{pos} {{ if {test} then accept; reject; }}"
             for pos, test in enumerate(suite.TESTS.values())]
    return "\n".join(["router id 192.0.2.1; protocol device {}", definitions, *rules,
                      "protocol static source1 { ipv4;", *suite.static_routes(rnd, nets), "}"])


def run_query(command, pos, count):
    response = command(f"show route count filter predicate{pos}")
    result = re.search(r"(\d+) of (\d+) routes", response)
    check(result and int(result[2]) == count, response)
    return int(result[1])


def open_daemon(stack, spec, text, args):
    name, mode, root = spec.split(":", 2)
    directory = Path(stack.enter_context(tempfile.TemporaryDirectory()))
    config = directory / "bird.conf"
    config.write_text(f"filter compiler mode {mode};\n" + text)
    proc, command = start(Path(root).resolve(), directory, directory / "fc", config)
    stack.callback(stop, proc)
    wait_ready(proc, directory / "ctl")
    for _ in range(250):
        if f"{args.routes} of {args.routes} routes" in command("show route count"):
            break
        time.sleep(.02)
    state = command("show memory")
    if mode == "sync":
        check("Filter compiler: llvm-aot" in state and "failed 0" in state, state)
    return name, proc, command


def sample(daemon, query, args):
    name, proc, command = daemon
    before = cpu_time(proc)
    started = time.monotonic()
    for _ in range(args.rounds):
        check(run_query(command, query[0], args.routes) == query[1], (name, query))
    wall = time.monotonic() - started
    return dict(build=name, wall=wall, cpu=cpu_time(proc) - before, **memory(proc.pid))


def rotate(daemons, predicates, args):
    rows = []
    for pos, label in enumerate(predicates):
        counts = {run_query(command, pos, args.routes) for _, _, command in daemons}
        check(len(counts) == 1, (label, counts))
        matched = counts.pop()
        for turn in range(args.repeat):
            offset = turn % len(daemons)
            for daemon in daemons[offset:] + daemons[:offset]:
                row = sample(daemon, (pos, matched), args)
                rows.append(dict(predicate=label, turn=turn, matches=matched, **row))
        print(label, matched, flush=True)
    return rows


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--suite", default=SUITE)
    parser.add_argument("--variant", action="append", required=True, metavar="NAME:MODE:BUILD")
    parser.add_argument("--routes", type=int, default=50000)
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--repeat", type=int, default=3)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    sys.path.insert(0, args.suite)
    import filters
    text = build_config(filters, args.routes)
    with ExitStack() as stack:
        daemons = [open_daemon(stack, spec, text, args) for spec in args.variant]
        rows = rotate(daemons, filters.TESTS, args)
        counters = {name: command("show memory") for name, _, command in daemons}
    medians = {}
    for name in counters:
        times = [row for row in rows if row["build"] == name]
        medians[name] = {test: {metric: statistics.median(row[metric] for row in times
                                                         if row["predicate"] == test)
                                for metric in ("cpu", "wall")} for test in filters.TESTS}
    args.out.write_text(json.dumps(dict(samples=rows, medians=medians, counters=counters,
                                        args=vars(args)), default=str, indent=2))


if __name__ == "__main__":
    main()
