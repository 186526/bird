#!/usr/bin/env python3
"""Time paired control replies with the external config_load prefix-set generator."""
import argparse
import json
import math
import os
from pathlib import Path
import re
import sys
from tempfile import TemporaryDirectory
import time

from matrix import SUITE
from mappers import cpu_time
from measure import version

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from compiler import check, start, stop, wait_ready


def generate(args):
    sys.path.insert(0, args.suite)
    import config_load
    original = config_load.phases
    try:
        config_load.phases = lambda node, impl, config, changed: (config, changed)
        return config_load.prefix_sets(args, None, None)
    finally:
        config_load.phases = original


def reload_config(proc, command, file, text):
    staged = file.with_suffix(".new")
    staged.write_text(text)
    staged.replace(file)
    cpu = cpu_time(proc)
    start_time = time.monotonic_ns()
    reply = command("configure")
    elapsed = (time.monotonic_ns() - start_time) / 1e6
    check("Reconfigured" in reply, reply)
    result = dict(ms=elapsed, cpu_ms=(cpu_time(proc) - cpu) * 1000)
    report = command("show memory")
    stats = re.search(r"loaded (\d+), hits (\d+), misses (\d+), failed (\d+)", report)
    check(stats, report)
    result.update(zip(("loaded", "hits", "misses", "failed"), map(int, stats.groups())))
    return result


def wait_compiled(command):
    until = time.monotonic() + 30
    while True:
        state = command("show memory")
        check("failed 0," in state, state)
        if "loaded 10," in state:
            return
        check(time.monotonic() < until, "compiler did not finish in 30s")
        time.sleep(.01)


def measure(tmp, args, original, changed):
    file = tmp / "bird.conf"
    modes = {"off": "filter compiler mode off;\n" + original,
             "hit": "filter compiler mode async;\n" + original}
    file.write_text(modes["off"])
    proc, command = start(args.build.resolve(), tmp, tmp / "cache", file)
    try:
        wait_ready(proc, tmp / "ctl")
        check("Daemon is up" in command("show status"), "initial configuration incomplete")
        cold = reload_config(proc, command, file, modes["hit"])
        check(cold["misses"] == 10 and not cold["failed"], cold)
        wait_compiled(command)
        samples = []
        for index in range(args.repeat):
            order = ("off", "hit") if index % 2 == 0 else ("hit", "off")
            pair = {mode: reload_config(proc, command, file, modes[mode]) for mode in order}
            check(pair["hit"]["hits"] == 10 and not pair["off"]["loaded"], pair)
            pair["delta_ms"] = pair["hit"]["ms"] - pair["off"]["ms"]
            samples.append(pair)
        change = reload_config(proc, command, file, "filter compiler mode async;\n" + changed)
        check(change["hits"] == 9 and change["misses"] == 1 and not change["failed"], change)
        wait_compiled(command)
        return dict(cold=cold, changed=change, pairs=samples,
                    cpus=sorted(os.sched_getaffinity(proc.pid)))
    finally:
        stop(proc)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--suite", default=SUITE)
    parser.add_argument("--build", type=Path, default=Path.cwd())
    parser.add_argument("--prefixes", type=int, default=100000)
    parser.add_argument("--repeat", type=int, default=100)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if args.repeat < 1:
        parser.error("--repeat must be positive")
    with TemporaryDirectory() as directory:
        report = measure(Path(directory), args, *generate(args))
    deltas = sorted(pair["delta_ms"] for pair in report["pairs"])
    report["p95_delta_ms"] = deltas[math.ceil(.95 * len(deltas)) - 1]
    report.update(prefixes=args.prefixes, version=version(args.build.resolve() / "bird"))
    args.out.write_text(json.dumps(report, indent=2))
    print(f"P95 paired change {report['p95_delta_ms']:.2f} ms")
    return int(report["p95_delta_ms"] >= 50)


if __name__ == "__main__":
    sys.exit(main())
