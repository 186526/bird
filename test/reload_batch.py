#!/usr/bin/env python3
"""Exercise BGP reload batches against the BIRD2-Rust network lab."""

import argparse
import os
from pathlib import Path
import re
import sys


def prefixes(peer):
    # Cross both event budgets (64 imports and 256 exports), with a short tail.
    return {f"10.{peer}.{index}.0/{length}"
            for index in range(93) for length in (24, 25, 26)}


def configuration(peer, plugin):
    other = 3 - peer
    routes = "\n".join(f"route {prefix} blackhole;" for prefix in sorted(prefixes(peer)))
    return f"""
router id 192.0.2.{peer};
filter compiler "{plugin}";
filter compiler mode sync;
filter incoming {{
  if bgp_path.len != 1 then reject;
  if bgp_path.last != 6500{other} then reject;
  if net.len = 24 then accept;
  reject;
}}
filter outgoing {{ if net.len < 26 then accept; reject; }}
protocol device {{}}
protocol static originate {{ ipv4; {routes} }}
protocol bgp session1 {{
  local 192.0.2.{peer} as 6500{peer};
  neighbor 192.0.2.{other} as 6500{other};
  connect delay time 1;
  connect retry time 2;
  ipv4 {{
    import table;
    export table;
    import filter incoming;
    export filter outgoing;
  }};
}}
"""


def batches(node):
    memory = node.show("show memory")
    counter = re.search(r"Filter calls: \d+, batches (\d+)", memory)
    if not counter:
        raise RuntimeError(memory)
    return int(counter.group(1))


def exercise(lab, plugin):
    left, right = lab.node("left"), lab.node("right")
    lab.link(left, right, ("192.0.2.1/24", "192.0.2.2/24"))
    left.start("new", configuration(1, plugin))
    right.start("new", configuration(2, plugin))
    lab.wait_up(left, "session1", "Established")
    sent = {prefix for prefix in prefixes(1) if not prefix.endswith("/26")}
    received = {prefix for prefix in prefixes(2) if prefix.endswith("/24")}

    def check_routes():
        return (set(left.routes("protocol session1")) == received and
                set(right.routes("import table session1.ipv4")) == sent)

    lab.wait(check_routes, 10, "initial routes")
    feeds = {"in": len(sent), "out": len(prefixes(1)) + len(received)}
    for direction, count in feeds.items():
        before = batches(left)
        left.cli(f"reload {direction} session1")
        expected = before + (count + 7) // 8
        lab.wait(lambda: batches(left) >= expected, 5, f"reload {direction} batches")
        lab.wait(check_routes, 5, f"routes after reload {direction}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--build", type=Path, default=Path.cwd())
    suite = Path(__file__).resolve().parents[2] / "BIRD2-Rust/tests/interop"
    parser.add_argument("--suite", type=Path, default=suite)
    parser.add_argument("--plugin", choices=("dummy", "llvm-aot"), default="llvm-aot")
    args = parser.parse_args()
    sys.path.insert(0, str(args.suite.resolve()))
    import netlab

    netlab.enter_namespace()
    build = args.build.resolve()
    lab = netlab.Lab({"new": build / "bird"})
    try:
        os.environ["BIRD_FC_DIR"] = str(build / "obj/plugins")
        os.environ["BIRD_FC_CACHE"] = str(Path(lab.dir) / "fc")
        exercise(lab, args.plugin)
    finally:
        lab.close()


if __name__ == "__main__":
    main()
