#!/usr/bin/env python3
"""Verify deferred LLVM activation, warm reload, undo and eager boundaries."""
import argparse
from pathlib import Path
from tempfile import TemporaryDirectory
import time

from compiler import check, start, stop, wait_ready


def configuration(count, prefix=24, backend=""):
    rules = [f"filter rule_{index} {{ if net.len = {prefix} then accept; reject; }}"
             for index in range(count)]
    return "\n".join([backend, "router id 192.0.2.1; protocol device {}",
                      "protocol static origins { ipv4; route 10.0.0.0/24 blackhole; }", *rules])


def loaded(command, count, hits):
    for _ in range(500):
        state = command("show memory")
        check("failed 0," in state, state)
        if f"loaded {count}, hits {hits}, misses {count-hits}," in state:
            return
        time.sleep(.02)
    raise RuntimeError(state)


def exercise(build, tmp):
    config = tmp / "bird.conf"
    config.write_text(configuration(65))
    proc, command = start(build, tmp, tmp / "cache", config)
    try:
        wait_ready(proc, tmp / "ctl")
        loaded(command, 0, 0)
        query = "show route filter rule_0"
        for _ in range(3):
            check("blackhole" in command(query), "first evaluation failed")
        loaded(command, 1, 0)
        check("Reconfigured" in command("configure"), "warm reload failed")
        loaded(command, 0, 0)
        check("blackhole" in command(query), "cache lookup failed")
        loaded(command, 1, 1)
        config.write_text(configuration(65, 25))
        check("Reconfigured" in command("configure"), "edit failed")
        check("blackhole" not in command(query), "stale verdict")
        check("Reconfigured" in command("configure undo"), "undo failed")
        check("blackhole" in command(query), "undo returned wrong route")
        for index in range(1, 65):
            check("blackhole" in command(f"show route filter rule_{index}"), index)
        loaded(command, 65, 1)
        for count, backend in [(64, ""), (65, 'filter compiler "llvm-aot";')]:
            config.write_text(configuration(count, backend=backend))
            check("Reconfigured" in command("configure"), "eager reload failed")
            loaded(command, count, count)
    finally:
        stop(proc)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--build", type=Path, default=Path.cwd())
    with TemporaryDirectory(dir=Path.cwd()) as tmp:
        exercise(parser.parse_args().build.resolve(), Path(tmp))
    print("deferred LLVM activation and eager boundaries passed")
