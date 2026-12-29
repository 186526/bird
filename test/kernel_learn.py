#!/usr/bin/env python3
"""Exercise BIRD kernel learning and scan repair in a Linux netlab namespace.

Run with python3 -B test/kernel_learn.py --bird ./bird --rust ../BIRD2-Rust
"""
import argparse
from pathlib import Path
import sys


PREFIX = "198.51.100.0/24"
EXPORTED = "203.0.113.0/24"
CONFIG = f"""
router id 192.0.2.1;
debug protocols {{ events, packets }};
protocol device {{ scan time 3600; }}
protocol kernel learned {{
  learn;
  scan time 3600;
  ipv4 {{ import all; export none; }};
}}
protocol static local_routes {{ ipv4; route {EXPORTED} blackhole; }}
"""


def rescan(node):
    previous = node.log().count("Pruning inherited routes")
    reply = node.cli("reload in learned")
    if any(code >= 8000 for code, _ in reply):
        raise RuntimeError(f"reload in learned failed: {reply}")
    node.lab.wait(lambda: node.log().count("Pruning inherited routes") > previous,
                  5, "kernel scan after reload")


def expect_route(node, gateway, condition):
    def matches():
        routes = node.routes(f"protocol learned where {condition}")
        return f"via {gateway} " in "\n".join(routes.get(PREFIX, []))

    node.lab.wait(matches, 5, f"{PREFIX} via {gateway} with {condition}")


def check_learning(node):
    node.ip("link", "add", "eth0", "type", "dummy")
    node.ip("addr", "add", "10.0.0.1/24", "dev", "eth0")
    node.ip("link", "set", "eth0", "up")
    node.ip("route", "add", PREFIX, "via", "10.0.0.2", "metric", "10", "proto", "static")
    node.ip("route", "add", PREFIX, "via", "10.0.0.3", "metric", "20", "proto", "static", "mtu", "1400")
    # A rejected prefix must remain in the inherited table. Reloading after a
    # soft change reuses the learned route, long after the dump has returned.
    node.start("new", CONFIG.replace("import all", "import none"))
    rescan(node)
    if PREFIX in node.routes():
        raise RuntimeError("learned route bypassed the import filter")
    node.reconfigure(CONFIG, "configure soft")
    rescan(node)
    expect_route(node, "10.0.0.2", "krt_metric = 10")
    rescan(node)
    expect_route(node, "10.0.0.2", "krt_metric = 10")
    if f"{PREFIX}: [alien] seen" not in node.log() or node.kernel_routes():
        raise RuntimeError(f"unexpected scan or export result: {node.log()}")

    # A soft filter change takes effect only when unchanged routes are imported again.
    updated = CONFIG.replace("import all", "import filter { preference = 151; accept; }")
    node.reconfigure(updated, "configure soft")
    rescan(node)
    expect_route(node, "10.0.0.2", "preference = 151")
    node.ip("route", "del", PREFIX, "metric", "10")
    expect_route(node, "10.0.0.3", "krt_metric = 20 && krt_mtu = 1400")
    node.reconfigure(CONFIG, "configure soft")
    rescan(node)
    expect_route(node, "10.0.0.3", "preference != 151 && krt_mtu = 1400")
    node.ip("route", "replace", PREFIX, "via", "10.0.0.4", "metric", "20", "proto", "static")
    expect_route(node, "10.0.0.4", "krt_metric = 20 && !defined(krt_mtu)")
    node.ip("route", "del", PREFIX, "metric", "20")
    node.lab.wait(lambda: PREFIX not in node.routes(), 5, "final withdrawal")
    if node.log().count(f"{PREFIX}: [alien async] removed") < 2:
        raise RuntimeError(f"missing withdrawal notifications: {node.log()}")
    rescan(node)
    if PREFIX in node.routes():
        raise RuntimeError("withdrawn route reappeared after scan")


def check_repair(node):
    node.reconfigure(CONFIG.replace("export none", "export all"))
    node.lab.wait(lambda: EXPORTED in node.kernel_routes(), 5, "first exported route")
    node.ip("route", "del", "blackhole", EXPORTED, "proto", "bird")
    rescan(node)
    node.lab.wait(lambda: EXPORTED in node.kernel_routes(), 5, "restoring a missing route")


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
        node = lab.node("kernel-test")
        check_learning(node)
        check_repair(node)
        node.stop()
    finally:
        lab.close()


if __name__ == "__main__":
    main()
