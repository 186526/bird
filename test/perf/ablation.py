#!/usr/bin/env python3
"""Rotate prewarmed daemons on identical filters.py data and named predicates."""
import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import random
import re
import statistics
import sys
import tempfile
import time

from matrix import SUITE
from mappers import cpu_time, memory
from measure import version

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
    settings = "sync" if mode in ("scalar", "batch") else mode
    config.write_text(f"filter compiler mode {settings};\n" + text)
    proc, command = start(Path(root).resolve(), directory, directory / "fc", config,
                          scalar_only=mode == "scalar")
    stack.callback(stop, proc)
    wait_ready(proc, directory / "ctl")
    for _ in range(250):
        if f"{args.routes} of {args.routes} routes" in command("show route count"):
            break
        time.sleep(.02)
    else:
        raise RuntimeError(f"{name}: expected {args.routes} routes before warmup")
    return name, proc, command


def verify_compiler(state, expected_filters, evaluations, mode):
    loaded = re.search(r"Filter compiler: llvm-aot, loaded (\d+), .*failed (\d+),", state)
    check(loaded and int(loaded[1]) >= expected_filters and not int(loaded[2]), state)
    usage = re.search(r"Filter calls: (\d+), batches (\d+), fallbacks (\d+)", state)
    check(usage, state)
    calls, batches, fallbacks = map(int, usage.groups())
    if mode == "scalar":
        check(not batches, f"scalar variant ran {batches} batches")
    if mode == "batch":
        check(batches, "batch variant never batched any routes")
    # A batch can account for up to BIRD_FC_WIDTH individual routes.
    check(calls + batches <= evaluations <= calls + 16 * batches and not fallbacks,
          (evaluations, usage[0]))


def metadata(spec, proc):
    _, mode, root = spec.split(":", 2)
    binary = Path(root).resolve() / "bird"
    return dict(version=version(binary), mode=mode, cpus=sorted(os.sched_getaffinity(proc.pid)))


def sample(daemon, query, args):
    name, proc, command = daemon
    before = cpu_time(proc)
    started = time.monotonic()
    for _ in range(args.rounds):
        check(run_query(command, query[0], args.routes) == query[1], (name, query))
    wall = time.monotonic() - started
    return dict(build=name, wall=wall, cpu=cpu_time(proc) - before, **memory(proc.pid))


def warmup(command, pos, count, mode):
    if mode not in ("sync", "scalar", "batch"):
        return run_query(command, pos, count)

    def dispatches():
        state = command("show memory")
        match = re.search(r"Filter calls: (\d+), batches (\d+)", state)
        check(match, state)
        return sum(map(int, match.groups()))

    before = dispatches()
    result = run_query(command, pos, count)
    check(dispatches() > before, f"predicate{pos}: no compiled calls during warmup")
    return result


def rotate(daemons, predicates, args, variants):
    rows = []
    for pos, label in enumerate(predicates):
        counts = {warmup(command, pos, args.routes, variants[name]["mode"])
                  for name, _, command in daemons}
        check(len(counts) == 1, (label, counts))
        matched = counts.pop()
        for turn in range(args.repeat):
            offset = turn % len(daemons)
            for daemon in daemons[offset:] + daemons[:offset]:
                row = sample(daemon, (pos, matched), args)
                rows.append(dict(predicate=label, turn=turn, matches=matched, **row))
        print(label, matched, flush=True)
    return rows


def summarize(rows, predicates, repeat):
    metrics = ("cpu", "wall")
    medians = {test: {metric: statistics.median(row[metric] for row in rows
                                                if row["predicate"] == test)
                      for metric in metrics} for test in predicates}
    turns = [{metric: sum(row[metric] for row in rows if row["turn"] == turn)
              for metric in metrics} for turn in range(repeat)]
    total = {metric: statistics.median(row[metric] for row in turns) for metric in metrics}
    return medians, turns, total


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--suite", default=SUITE)
    parser.add_argument("--variant", action="append", required=True, metavar="NAME:MODE:BUILD",
                        help="Use scalar and batch to compare the same LLVM build with batching off/on")
    parser.add_argument("--routes", type=int, default=50000)
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--repeat", type=int, default=3)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    if len({spec.split(":", 1)[0] for spec in args.variant}) != len(args.variant):
        parser.error("each variant must have a distinct name")
    if min(args.routes, args.rounds, args.repeat) < 1:
        parser.error("--routes, --rounds and --repeat must be positive")
    sys.path.insert(0, args.suite)
    import filters
    text = build_config(filters, args.routes)
    with ExitStack() as stack:
        daemons = [open_daemon(stack, spec, text, args) for spec in args.variant]
        variants = {name: metadata(spec, proc)
                    for spec, (name, proc, _) in zip(args.variant, daemons)}
        rows = rotate(daemons, filters.TESTS, args, variants)
        counters = {name: command("show memory") for name, _, command in daemons}
    medians, turns, totals = {}, {}, {}
    # Each predicate has one untimed warmup query and one query per round.
    evaluations = len(filters.TESTS) * args.routes * (1 + args.repeat * args.rounds)
    for name, state in counters.items():
        if variants[name]["mode"] in ("sync", "scalar", "batch"):
            verify_compiler(state, len(filters.TESTS), evaluations, variants[name]["mode"])
        times = [row for row in rows if row["build"] == name]
        medians[name], turns[name], totals[name] = summarize(times, filters.TESTS, args.repeat)
    args.out.write_text(json.dumps(dict(samples=rows, medians=medians, counters=counters,
                                        variants=variants, turns=turns, totals=totals,
                                        args=vars(args)), default=str, indent=2))


if __name__ == "__main__":
    main()
