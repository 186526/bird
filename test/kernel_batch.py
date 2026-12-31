#!/usr/bin/env python3
"""Verify missing-route repair with and without -DBIRD_NETLINK_BATCH=16/32/64.

Run python3 -B test/kernel_batch.py --bird ./bird --rust ../BIRD2-Rust
Linux netlab creates private user, network and mount namespaces.
"""

import argparse
import json
from pathlib import Path
import sys


def config(family, prefixes):
    routes = "\n".join(f"route {prefix} blackhole;" for prefix in prefixes)
    return f"""
router id 192.0.2.1;
debug protocols {{ events }};
protocol device {{ scan time 3600; }}
protocol kernel repair {{
  learn;
  scan time 3600;
  metric 32;
  ipv{family} {{ import none; export filter {{
    krt_hoplimit = 49;
    krt_mtu = 1400;
    krt_congctl = "reno";
    accept;
  }}; }};
}}
protocol static models {{ ipv{family}; {routes} }}
"""


def scan(node):
    before = node.log().count("Pruning inherited routes")
    reply = node.cli("reload in repair")
    if any(code >= 8000 for code, _ in reply):
        raise RuntimeError(f"reload in repair failed: {reply}")
    node.lab.wait(lambda: node.log().count("Pruning inherited routes") > before,
                  5, "kernel scan after reload")


def installed(node, option):
    routes = json.loads(node.ip(option, "-j", "route", "show", "proto", "bird"))
    return {route["dst"] for route in routes if route["type"] == "blackhole"}


def check_metrics(node, option, prefix):
    routes = json.loads(node.ip(option, "-j", "route", "show", "exact", prefix, "proto", "bird"))
    if len(routes) != 1:
        raise RuntimeError(f"{prefix} expected one installed route: {routes}")
    metrics = routes[0].get("metrics", [])
    if isinstance(metrics, list):
        metrics = {key: value for entry in metrics for key, value in entry.items()}
    if metrics.get("mtu") != 1400 or metrics.get("hoplimit") != 49 or metrics.get("congestion") != "reno":
        raise RuntimeError(f"{prefix} unexpected installed metrics: {metrics}")


def check_scan(node, option, expected, failed):
    scan(node)
    actual = installed(node, option)
    if actual != expected:
        raise RuntimeError(f"{option} unexpected kernel destinations: {actual ^ expected}")
    errors = {net for net, lines in node.routes(f"table master{option[1]}").items()
              if " !" in lines[0]}
    if errors != failed:
        raise RuntimeError(f"{option} unexpected failed route IDs: {errors ^ failed}")


def validate(node, family, shared=False):
    option = f"-{family}"
    # Two full batches even at width 64, plus a partial final batch.
    prefixes = [f"10.42.{index}.0/24" if family == 4 else f"2001:db8:{index:x}::/64"
                for index in range(1, 136)]
    expected = set(prefixes)
    rules = config(family, prefixes).replace("static models {", "static models { disabled;")
    retained = set()
    if shared:
        existing = "192.0.2.0/24" if family == 4 else "2001:db8:ffff::/64"
        retained.add(existing)
        expected.add(existing)
        rules += f"protocol static prior {{ ipv{family}; route {existing} blackhole; }}\n"
    node.start("new", rules)
    node.lab.wait(lambda: "Pruning inherited routes" in node.log(), 10, "initial scan")
    node.lab.wait(lambda: installed(node, option) == retained, 5, "initial routes")
    # Conflicting foreign routes cause EEXIST for just part of the batch.
    failed = set(prefixes[::17])
    for prefix in failed:
        node.ip(option, "route", "add", "blackhole", prefix, "proto", "static", "metric", "32")
    node.cli("enable models")
    node.lab.wait(lambda: installed(node, option) == expected - failed, 10, "partial initial installation")
    check_metrics(node, option, prefixes[-1])
    errors = {net for net, lines in node.routes(f"table master{family}").items() if " !" in lines[0]}
    if errors != failed:
        raise RuntimeError(f"{option} unexpected initial errors: {errors ^ failed}")
    node.ip(option, "route", "flush", "proto", "bird")
    check_scan(node, option, expected - failed, failed)
    check_metrics(node, option, prefixes[-1])
    node.ip(option, "route", "flush", "proto", "static")
    check_scan(node, option, expected, set())
    check_scan(node, option, expected, set())
    node.cli("disable models")
    node.lab.wait(lambda: installed(node, option) == retained, 5, "withdrawal after repair")
    if shared:
        node.cli("enable models")
        node.lab.wait(lambda: installed(node, option) == expected, 5, "second installation")
        node.ip(option, "route", "del", "blackhole", prefixes[9], "proto", "bird")
        node.cli("disable models")
        node.lab.wait(lambda: installed(node, option) == retained, 5, "partly missing withdrawal")
        node.cli("enable models")
        node.lab.wait(lambda: installed(node, option) == expected, 5, "route ID reuse")
        check_scan(node, option, expected, set())
    node.stop()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bird", type=Path, default=Path("bird"))
    parser.add_argument("--rust", type=Path, default=Path("../BIRD2-Rust"))
    args = parser.parse_args()
    sys.path.insert(0, str(args.rust.resolve() / "tests" / "interop"))
    import netlab

    netlab.enter_namespace()
    lab = netlab.Lab({"new": str(args.bird.resolve(strict=True))})
    try:
        for family in (4, 6):
            validate(lab.node(f"repair{family}"), family)
            validate(lab.node(f"shared{family}"), family, shared=True)
    finally:
        lab.close()


if __name__ == "__main__":
    main()
