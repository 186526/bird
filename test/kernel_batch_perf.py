#!/usr/bin/env python3
"""Diagnostic for kernel repair, separate from the official kernel_table load.

Pass scalar and batch-enabled binaries in the order 0, 16, 32, 64.
The 200,000 destinations and next hops come from the original generator.
"""
import argparse
import json
from pathlib import Path
import sys
import time

from kernel_batch import scan


def config(suite):
    routes = "\n".join(f"route {net} via {gateway};" for net, gateway in
                       zip(suite.networks(200_000), suite.gateways(200_000)))
    return suite.HEAD + f"""
debug protocols {{ events }};
protocol kernel repair {{
  persist;
  learn;
  scan time 3600;
  ipv4 {{ import none; export filter {{ krt_mtu = 1400; accept; }}; }};
}}
protocol static routes {{ ipv4; {routes} }}
"""


def measure(node, suite):
    node.ip("route", "flush", "proto", "bird")
    if suite.in_kernel(node, "proto", "bird"):
        raise RuntimeError(f"{node.name}: incomplete flush")
    time.sleep(0.5)
    process_clock = (~node.proc.pid << 3) | 2
    initial = time.clock_gettime(process_clock)
    scan(node)
    node.show("show protocols repair")
    elapsed = time.clock_gettime(process_clock) - initial
    count = suite.in_kernel(node, "proto", "bird")
    if count != 200_000 or "Incomplete installation batch" in node.log():
        raise RuntimeError(f"{node.name}: failed repair, {count} routes")
    return {"cpu": elapsed, "count": count}


def trial(lab, suite, widths):
    configuration = config(suite)
    nodes = {}
    for width in widths:
        node = nodes[width] = lab.node(f"repair{width}")
        suite.prepare(node)
        node.start(width, configuration)
        lab.wait(lambda: suite.in_kernel(node, "proto", "bird") == 200_000,
                 45, f"{node.name}: initial installation")

    for index in range(6):
        offset = index % len(widths)
        for width in widths[offset:] + widths[:offset]:
            result = measure(nodes[width], suite)
            print(json.dumps(dict(width=width, trial=index + 1, **result)), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust", type=Path, default=Path("../BIRD2-Rust"))
    parser.add_argument("binaries", type=Path, nargs=4)
    args = parser.parse_args()
    sys.path.insert(0, str(args.rust.resolve() / "tests" / "perf"))
    import kernel_table
    import netlab

    netlab.enter_namespace()
    widths = ["0", "16", "32", "64"]
    lab = netlab.Lab({key: str(path.resolve(strict=True)) for key, path in zip(widths, args.binaries)})
    try:
        trial(lab, kernel_table, widths)
    finally:
        lab.close()


if __name__ == "__main__":
    main()
