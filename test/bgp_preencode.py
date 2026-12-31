#!/usr/bin/env python3
"""Check both IPv4 NEXT_HOP and MP_REACH against real eBGP peers."""

import argparse
from ipaddress import IPv6Network
from pathlib import Path
import sys


def prefixes(family, size):
    if family == 4:
        return {f"10.{index // 256}.{index % 256}.0/24" for index in range(size)}
    return {str(IPv6Network(f"2001:db8:1:{index:x}::/64")) for index in range(size)}


def config(peer, family, count, size):
    other = 3 - peer
    addr = "192.0.2." if family == 4 else "2001:db8::"
    routes = "\n".join(f"route {prefix} blackhole;" for prefix in sorted(prefixes(family, size)))
    communities = "\n".join(f"bgp_community.add((64512, {value}));" for value in range(count))
    policy = f"""
    import filter {{
      if bgp_path.first != 65001 then reject;
      if bgp_community.len != {count} then reject;
      if (64512, {count - 1}) !~ bgp_community then reject;
      accept;
    }};
    export filter {{
      if source != RTS_STATIC then reject;
      {communities}
      accept;
    }};
""" if count else "import all; export none;"
    debug = "debug { packets };" if count else ""
    return f"""
router id 192.0.2.{peer};
filter compiler mode off;
protocol device {{}}
protocol static source_routes {{ ipv{family}; {routes if peer == 1 else ''} }}
protocol bgp session1 {{
  {debug}
  local {addr}{peer} as 6500{peer};
  neighbor {addr}{other} as 6500{other};
  connect delay time 1;
  connect retry time 2;
  ipv{family} {{ {policy} }};
}}
"""


def exercise(lab, family, count, args):
    sender = lab.node(f"tx{family}")
    receiver = lab.node(f"rx{family}")
    lab.link(sender, receiver, ("192.0.2.1/24", "192.0.2.2/24"),
             ("2001:db8::1/64", "2001:db8::2/64"))
    sender.start("new", config(1, family, count, args.routes))
    receiver.start("new", config(2, family, count, args.routes))
    lab.wait_up(sender, "session1", "Established")
    if not count:
        return check_rejected(sender, receiver, family, args.routes)
    expected = prefixes(family, args.routes)

    def routes():
        return set(receiver.routes(f"table master{family} protocol session1"))

    lab.wait(lambda: routes() == expected, 10, f"IPv{family} announcements")
    sender.cli("disable source_routes")
    lab.wait(lambda: not routes(), 10, f"IPv{family} withdrawals")
    sender.cli("enable source_routes")
    lab.wait(lambda: routes() == expected, 10, f"IPv{family} readvertisements")
    if count == 80 and not args.sync and "Cached pre-encoded UPDATE attributes" not in sender.log():
        raise RuntimeError(f"IPv{family} background encoder did not supply any UPDATE")


def check_rejected(sender, receiver, family, size):
    def filtered():
        reply = sender.cli("show protocols all session1")
        return any(line.split() == ["Export", "updates:", str(size), "0", str(size), "---", "0"]
                   for _, line in reply)

    sender.lab.wait(filtered, 10, f"IPv{family} export none accounting")
    if receiver.routes(f"table master{family} protocol session1"):
        raise RuntimeError(f"IPv{family} received routes despite export none")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--build", type=Path, default=Path.cwd())
    suite = Path(__file__).resolve().parents[2] / "BIRD2-Rust/tests/interop"
    parser.add_argument("--suite", type=Path, default=suite)
    parser.add_argument("--sync", action="store_true", help="test builds without workers")
    parser.add_argument("--routes", type=int, default=1024)
    args = parser.parse_args()
    if not 1024 <= args.routes <= 65536:
        parser.error("--routes must be between 1024 and 65536")
    sys.path.insert(0, str(args.suite.resolve()))
    import netlab

    netlab.enter_namespace()
    # Each family spans multiple UPDATEs with both small inline attributes
    # and attributes large enough to submit to the encoder worker.
    # Zero selects export none on a table large enough for ordered feeds.
    for count in (1, 80, 0):
        if not count:
            args.routes = max(4096, args.routes)
        lab = netlab.Lab({"new": args.build.resolve() / "bird"})
        try:
            for family in (4, 6):
                exercise(lab, family, count, args)
        finally:
            lab.close()


if __name__ == "__main__":
    main()
