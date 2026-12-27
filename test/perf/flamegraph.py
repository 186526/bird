#!/usr/bin/env python3
"""Record a BIRD2-Rust workload phase and render its perf samples offline."""
import argparse
import collections
from html import escape
import os
from pathlib import Path
import shlex
import subprocess
import sys

import matrix


def stacks(path):
    frames = []
    with path.open(errors="replace") as source:
        for line in source:
            if line.startswith("#"):
                continue
            if not line.strip():
                if frames:
                    yield tuple(reversed(frames))
                    frames.clear()
            elif line[0].isspace():
                parts = line.split(None, 1)
                if len(parts) == 2:
                    symbol = parts[1].rsplit(" (", 1)[0].split("+0x", 1)[0]
                    frames.append(symbol.strip())
    if frames:
        yield tuple(reversed(frames))


def render(path, title):
    counts = collections.Counter()
    for stack in stacks(path):
        for depth in range(len(stack) + 1):
            counts[stack[:depth]] += 1
    total = counts[()]
    if not total:
        raise ValueError(f"No samples in {path}")
    height = 60 + 19 * max(map(len, counts))
    offsets = collections.defaultdict(float)
    with path.with_suffix(".svg").open("w") as svg:
        print(f'<svg xmlns="http://www.w3.org/2000/svg" width="1600" height="{height}" '
              'font-family="monospace" font-size="12">', file=svg)
        print(f'<text x="8" y="18">{escape(title)} ({total} samples)</text>', file=svg)
        for key, count in sorted(counts.items()):
            width = 1600 * count / total
            left = offsets[key[:-1]]
            offsets[key[:-1]] += width
            offsets[key] = left
            top = height - (len(key) + 1) * 19
            name = key[-1] if key else "all"
            color = sum(map(ord, name)) % 40
            label = escape(name[:max(0, int((width - 5) / 7.4))])
            print(f'<g><title>{escape(name)} ({count}, {count/total:.2%})</title>'
                  f'<rect x="{left:.2f}" y="{top}" width="{width:.2f}" height="18" '
                  f'fill="hsl({color},90%,68%)" stroke="white" stroke-width=".3"/>'
                  f'<text x="{left+2:.2f}" y="{top+13}">{label}</text></g>', file=svg)
        print("</svg>", file=svg)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ref", type=Path, required=True)
    parser.add_argument("--new", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--suite", type=Path, default=matrix.SUITE)
    parser.add_argument("--load", choices=matrix.SCRIPTS, default="filters")
    parser.add_argument("--phase", type=int, default=2)
    parser.add_argument("options", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=False)
    record = ["perf", "record", "--per-thread", "--no-bpf-event", "--all-user",
              "--user-callchains", "-N", "-F", "999", "-g", "--call-graph", "dwarf"]
    environment = dict(os.environ, PERF_RECORD=f"{args.phase} {shlex.join(record)}")
    command = [sys.executable, "-B", Path(__file__).with_name("measure.py"),
               "--ref", args.ref, "--new", args.new, "--suite", args.suite, "--repeat", "1",
               "--out", args.out / "run", "--select", args.load, *args.options]
    subprocess.run(command, env=environment, timeout=1800, check=True)
    for name in ("ref", "new"):
        recordings = sorted((args.out / "run/work").glob(f"*-{name}-*/perf.data"))
        if not recordings:
            raise FileNotFoundError(f"No {name} perf.data for phase {args.phase}")
        for source in recordings:
            output = args.out / f"{source.parent.name}.stacks"
            with output.open("w") as stream:
                subprocess.run(["perf", "script", "-i", source], stdout=stream, timeout=120, check=True)
            render(output, f"{source.parent.name} / phase {args.phase}")


if __name__ == "__main__":
    main()
