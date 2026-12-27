#!/usr/bin/env python3
"""Exercise the interaction between flap accounting and admission limits."""
import argparse
from pathlib import Path
import tempfile
import time

from compiler import check, start, stop, wait_ready


FLAPPY = "192.0.2.0/24"
STABLE = "198.51.100.0/24"


def configuration(limit, routes, threshold):
    entries = "\n".join(f"route {network} blackhole;" for network in routes)
    return f"""
router id 192.0.2.1;
protocol device {{}}
protocol static origin {{
  ipv4 {{
    {limit} limit 1 action block;
    import damping {{
      suppress {threshold};
      withdraw penalty 1000;
      readvertise penalty 500;
    }};
  }};
  {entries}
}}
"""


def wait_for(command, query, expected):
    for _ in range(200):
        result = command(query)
        if expected in result:
            return result
        time.sleep(.02)
    raise RuntimeError(f"Expected {expected} in {query}: {result}")


def exercise(root, directory, limit, threshold):
    config = directory / "bird.conf"
    config.write_text(configuration(limit, [FLAPPY], threshold))
    proc, command = start(root, directory, directory / "fc", config)
    try:
        wait_ready(proc, directory / "ctl")
        wait_for(command, "show route", FLAPPY)
        config.write_text(configuration(limit, [STABLE], threshold))
        check("Reconfigured" in command("configure"), "cannot withdraw route")
        wait_for(command, "show route", STABLE)
        wait_for(command, "show damping", "history, withdrawn")
        config.write_text(configuration(limit, [STABLE, FLAPPY], threshold))
        check("Reconfigured" in command("configure"), "cannot reannounce route")
        admitted = limit == "import" and threshold < 1500
        if admitted:
            wait_for(command, "show route damped", FLAPPY)
        else:
            wait_for(command, "show protocols all origin", "[HIT]")
            check(FLAPPY not in command("show route damped"), "blocked route was retained")
        check(FLAPPY not in command("show route"), "limit exceeded")
        rows = command("show damping").splitlines()
        row = next(line.split() for line in rows if FLAPPY in line)
        check(int(row[4]) == (2 if admitted else 1), rows)
        check(row[6:] == (["suppressed"] if admitted else ["history,", "withdrawn"]), rows)
    finally:
        stop(proc)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, default=Path.cwd())
    args = parser.parse_args()
    for limit in ("import", "receive"):
        for threshold in (1200, 6000):
            with tempfile.TemporaryDirectory() as tmp:
                exercise(args.build.resolve(), Path(tmp), limit, threshold)
