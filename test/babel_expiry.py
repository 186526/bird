#!/usr/bin/env python3
"""A shorter interval on an unchanged Babel route must advance its deadlines."""
import argparse
from pathlib import Path
from struct import pack_into
import subprocess
import sys
from time import sleep


PREFIX = "2002:0:0:1::/64"
CONFIG = """
router id 10.255.0.1;
debug protocols { events, packets };
protocol device {}
protocol babel learned {
  ipv6 { import all; export none; };
  interface "l0" { type wired; hello interval 4 s; };
}
"""


def check_expiry(node, speaker):
    for seqno in range(8):
        speaker.keep_alive(seqno)
        sleep(0.1)

    def other_prefixes():
        learned = node.routes("protocol learned")
        return sum(f"2002:0:0:{number}::/64" in learned for number in (2, 3))

    speaker.announce([2, 3, 1], 100)
    node.lab.wait(lambda: other_prefixes() == 2, 3, "Initial Babel prefixes")
    speaker.announce([2, 3, 1], 90)
    speaker.announce([3, 2], speaker.fmt.infinity)
    speaker.announce([1], 100)
    node.lab.wait(lambda: PREFIX in node.routes("protocol learned"), 3, "Babel route")
    node.lab.wait(lambda: other_prefixes() == 0, 3, "Out-of-order Babel retractions")
    packet = bytearray(speaker.fmt.packets([1], 100, speaker.number)[0])
    # Skip packet header, Router-Id TLV and the first six bytes of the Update.
    pack_into("!H", packet, 4 + 12 + 6, 100)
    speaker.sk.sendto(packet, speaker.to)
    node.lab.wait(lambda: f"Sending route request for {PREFIX}" in node.log(),
                  5, "Babel route refresh")
    node.lab.wait(lambda: PREFIX not in node.routes("protocol learned"), 3, "Babel expiry")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bird", type=Path, default=Path("bird"))
    parser.add_argument("--rust", type=Path, default=Path("../BIRD2-Rust"))
    args = parser.parse_args()
    sys.path.insert(0, str(args.rust.resolve() / "tests" / "perf"))
    from distance_vector import Babel, Speaker
    import netlab

    netlab.enter_namespace()
    lab = netlab.Lab({"new": str(args.bird.resolve(strict=True))})
    try:
        node = lab.node("babel-test")
        subprocess.run(["ip", "link", "add", "l0", "type", "veth", "peer", "name", "l0",
                        "netns", node.ns], timeout=5, check=True)
        subprocess.run(["ip", "link", "set", "l0", "up"], timeout=5, check=True)
        node.ip("link", "set", "l0", "up")
        node.start("new", CONFIG)
        lab.wait_up(node, "learned")
        lab.wait(lambda: "inet6" in netlab.sh("ip", "-6", "addr", "show", "dev", "l0",
                                              "-tentative"), 5, "IPv6 link-local address")
        speaker = Speaker(Babel, 0, None)
        try:
            speaker.sk.settimeout(2)
            check_expiry(node, speaker)
        finally:
            speaker.sk.close()
    finally:
        lab.close()


if __name__ == "__main__":
    main()
