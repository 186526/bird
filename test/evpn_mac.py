#!/usr/bin/env python3
"""Exercise local EVPN MAC export and target changes in isolated namespaces.

Run python3 test/evpn_mac.py ./bird for correctness. For the paired CPU
diagnostic pass --base PATH --routes 200000. Timings include command handling
and a route count and are separate from the official vpn_table.py workload.
"""
import argparse
import json
from pathlib import Path
import sys
import time


def configuration(suite, routes):
    return (suite.HEAD + "eth table t1; eth table t2; evpn table v;\n"
            + suite.evpn_protocol(1, 1) + suite.evpn_protocol(2, 2)
            + suite.static("s1", "eth { table t1; };",
                           [f'route eth {mac} via "br1";' for mac in suite.macs(routes)]))


def expect(node, suite, routes):
    # IMET advertises a separate multicast destination.
    node.lab.wait(lambda: suite.count(node, "t2") == routes + 1, 30,
                  f"{node.name} to receive {routes} MAC routes")


def check_tunnel(node, suite, config, routes):
    mac = suite.macs(min(routes, 2))[-1]

    def translated(vni):
        route = node.show(f"show route table t2 eth {mac} all")
        return (f"via 192.0.2.1 on vx{vni} mpls 1" in route
                and f"mpls_label: {vni}" in route)

    for vni in (3, 2):
        node.reconfigure(config.replace('tunnel device "vx2"', f'tunnel device "vx{vni}"'))
        node.lab.wait(lambda: translated(vni), 30, f"MAC translation on vx{vni}")
        expect(node, suite, routes)


def check_reload(node, suite, config, routes):
    node.cli("enable s1")
    expect(node, suite, routes)
    active = config.replace("disabled;", "")
    node.reconfigure(active.replace(suite.evpn_protocol(1, 1), suite.evpn_protocol(1, 1, 2)))
    expect(node, suite, 0)
    node.reconfigure(active)
    expect(node, suite, routes)
    if routes:
        check_tunnel(node, suite, active, routes)
    node.cli("disable e1")
    node.lab.wait(lambda: suite.count(node, "t2") == 0, 30, "withdrawal including IMET")
    node.cli("enable e1")
    expect(node, suite, routes)
    node.cli("disable s1")
    expect(node, suite, 0)


def trial(lab, suite, routes):
    config = configuration(suite, routes)
    for name in lab.binaries:
        node = lab.node(name)
        suite.make_bridges(node, 3)
        node.start(name, config)
        lab.wait_up(node, "e1")
        lab.wait_up(node, "e2")
        expect(node, suite, 0)

    if "base" in lab.nodes:
        for index in range(6):
            names = list(lab.nodes)
            for name in reversed(names) if index % 2 else names:
                node = lab.nodes[name]
                clock = (~node.proc.pid << 3) | 2
                start = time.clock_gettime(clock)
                node.cli("enable s1")
                expect(node, suite, routes)
                elapsed = time.clock_gettime(clock) - start
                node.cli("disable s1")
                expect(node, suite, 0)
                print(json.dumps(dict(name=name, trial=index+1, cpu=elapsed, routes=routes)), flush=True)

    check_reload(lab.nodes["new"], suite, config, routes)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust", type=Path, default=Path("../BIRD2-Rust"))
    parser.add_argument("--routes", type=int, default=100)
    parser.add_argument("--base", type=Path)
    parser.add_argument("bird", type=Path)
    args = parser.parse_args()
    sys.path.insert(0, str(args.rust.resolve() / "tests" / "perf"))
    import vpn_table
    import netlab

    netlab.enter_namespace()
    binaries = {"new": str(args.bird.resolve(strict=True))}
    if args.base:
        binaries["base"] = str(args.base.resolve(strict=True))
    lab = netlab.Lab(binaries)
    try:
        trial(lab, vpn_table, args.routes)
    finally:
        lab.close()


if __name__ == "__main__":
    main()
