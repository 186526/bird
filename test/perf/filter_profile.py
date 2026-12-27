#!/usr/bin/env python3
"""Count executed instructions for the external suite's route predicates."""
import argparse
import json
import os
from pathlib import Path
import random
import re
import subprocess
import sys
import tempfile
import time

from matrix import SUITE

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from compiler import check, start, stop, wait_ready


def counters(command):
    memory = command("show memory")
    values = re.search(r"Filter instructions: native (\d+), optimized IR (\d+), bytecode (\d+)", memory)
    check(values, memory)
    return list(map(int, values.groups()))


def query(command, condition, profile):
    before = counters(command) if profile else []
    answer = command("show route count where " + condition)
    after = counters(command) if profile else []
    match = re.search(r"(\d+) of (\d+) routes", answer)
    check(match, answer)
    if not profile:
        return int(match[1])
    steps = [end - start for start, end in zip(before, after)]
    return dict(matched=int(match[1]), routes=int(match[2]), native=steps[0], ir=steps[1], bytecode=steps[2])


def measure(args, suite, tmp, profile=True):
    rnd = random.Random(1)
    nets = suite.networks(args.routes)
    config = tmp / "bird.conf"
    config.write_text("\n".join([
        'router id 192.0.2.1; protocol device {}',
        'filter compiler mode sync;' if profile else '',
        suite.definitions(nets, rnd),
        "protocol static originate { ipv4;",
        *suite.static_routes(rnd, nets),
        "}",
    ]))
    proc, command = start(args.build if profile else args.ref, tmp, tmp / "fc", config)
    try:
        wait_ready(proc, tmp / "ctl")
        for _ in range(250):
            if f"{args.routes} of {args.routes} routes" in command("show route count"):
                break
            time.sleep(.02)
        result = {name: query(command, condition, profile) for name, condition in suite.TESTS.items()}
        if profile:
            check(all(row["routes"] == args.routes for row in result.values()), result)
        return result
    finally:
        stop(proc)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--suite", type=Path, default=Path(SUITE))
    parser.add_argument("--build", type=Path, default=Path.cwd())
    parser.add_argument("--ref", type=Path, help="unmodified build directory with bird and birdc")
    parser.add_argument("--routes", type=int, default=50000)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.build = args.build.resolve()
    sys.path.insert(0, str(args.suite.resolve()))
    import filters
    os.environ["BIRD_FC_PROFILE"] = "1"
    with tempfile.TemporaryDirectory() as directory:
        rows = measure(args, filters, Path(directory))
    if args.ref:
        with tempfile.TemporaryDirectory() as directory:
            expected = measure(args, filters, Path(directory), False)
        for name, row in rows.items():
            row["reference"] = expected[name]
            check(row["matched"] == expected[name], (name, row))
    totals = {kind: sum(row[kind] for row in rows.values()) for kind in ("native", "ir", "bytecode")}
    coverage = totals["native"] / sum(totals.values())
    version = subprocess.check_output([args.build / "bird", "--version"], stderr=subprocess.STDOUT,
                                      text=True, timeout=5).strip()
    args.out.write_text(json.dumps(dict(version=version, predicates=rows, totals=totals, coverage=coverage), indent=2))
    print(f"Native share of dispatched operations: {coverage:.2%}")
    return 0 if coverage >= .95 else 1


if __name__ == "__main__":
    sys.exit(main())
