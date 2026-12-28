#!/usr/bin/env python3
"""Compare the complete per-prefix IPv4 BGP UPDATE carried by each BMP view."""
import argparse
import hashlib
import os
import sys
import tempfile
from contextlib import closing
from ipaddress import IPv4Network
from pathlib import Path

sys.dont_write_bytecode = True
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--ref", required=True, type=Path)
parser.add_argument("--new", type=Path, default=Path("bird"))
parser.add_argument("--tests", type=Path, required=True, help="BIRD2-Rust/tests directory")
args = parser.parse_args()
TESTS = args.tests.resolve()
sys.path.insert(0, str(TESTS / "perf"))
from bgp_table import link, sender
from netlab import Lab, check, enter_namespace

PREFIXES = ["0.0.0.0/0", "32.0.0.0/3", "80.1.128.0/18", "80.1.192.0/18",
            "91.1.2.0/23", "91.1.4.0/23", "190.2.4.248/29", "192.0.2.1/32"]
CONFIG = """
router id 192.0.2.2;
protocol device {}
protocol bgp source_bgp {
  local 10.0.1.2 as 65100; neighbor 10.0.1.1 as 65001;
  ipv4 { import table; import filter { bgp_local_pref = 200; accept; }; export none; };
}
protocol bmp monitor_bmp {
  disabled; station address ip 127.0.0.1 port 1790;
  monitoring rib in pre_policy; monitoring rib in post_policy;
}
"""
BINARIES = {"ref": args.ref.resolve(), "new": args.new.resolve()}


def parse(message):
    check(message[:16] == b"\xff" * 16 and message[18] == 2, "invalid BGP header")
    check(int.from_bytes(message[16:18], "big") == len(message), "invalid BGP length")
    withdrawn = int.from_bytes(message[19:21], "big")
    offset = 21 + withdrawn
    length = int.from_bytes(message[offset:offset+2], "big")
    announced = message[offset+2+length:]
    check(offset + 2 + length <= len(message), "short attributes")
    if not withdrawn and not announced:
        check(not length, "nonempty End-of-RIB")
        return "eor", ""
    check(not withdrawn or not (length or announced), "mixed UPDATE")
    data = message[21:offset] if withdrawn else announced
    check(len(data) == 1 + (data[0]+7)//8, "invalid prefix")
    network = IPv4Network((data[1:].ljust(4, b"\0"), data[0]))
    return "withdraw" if withdrawn else "announce", str(network)


def read_updates(path):
    events = []
    with path.open() as stream:
        for line in stream:
            if not line.endswith("\n"):
                break
            packet = bytes.fromhex(line)
            if packet[:2] != b"\x03\x00":
                continue
            view = "post" if packet[3] & 0x40 else "pre"
            message = packet[44:]
            kind, prefix = parse(message)
            events.append((view, kind, prefix, message))
    return events


def capture(lab, impl):
    receiver, neighbor = lab.node("receiver"), lab.node("neighbor")
    link(lab, neighbor, receiver, 1)
    station = Path(receiver.path("updates"))
    receiver.popen(sys.executable, "-B", TESTS / "interop/tools/bmp_collector.py", station, "--hex")
    lab.wait(lambda: ":1790" in receiver.run("ss", "-ltn"), 5, "BMP listener")
    neighbor.start("ref", sender(1, PREFIXES))
    receiver.start(impl, CONFIG)
    lab.wait_up(receiver, "source_bgp", "Established")
    neighbor.cli("enable s")
    lab.wait(lambda: set(receiver.routes()) == set(PREFIXES), 10, "initial routes")
    receiver.cli("enable monitor_bmp")
    lab.wait_up(receiver, "monitor_bmp", "Established")
    expected = {("pre", prefix) for prefix in PREFIXES} | {("post", prefix) for prefix in PREFIXES}
    for kind, total in (("announce", len(expected)), ("withdraw", len(expected))):
        if kind == "withdraw":
            neighbor.cli("disable s")
            lab.wait(lambda: not receiver.routes(), 10, "empty table")
        lab.wait(lambda: sum(event[1] == kind for event in read_updates(station)) >= total,
                 10, kind + " messages")
    receiver.cli("disable monitor_bmp")
    lab.wait(lambda: receiver.proto_state("monitor_bmp")[0] == "down", 10, "station closed")
    return read_updates(station)


def verify(events):
    updates = {}
    for view, kind, prefix, message in events:
        key = view, kind, prefix
        check(key not in updates, f"duplicate {key}")
        if kind == "withdraw":
            check((view, "announce", prefix) in updates, f"unexpected withdrawal {key}")
        updates[key] = message
    for view in ("pre", "post"):
        order = [kind for policy, kind, _, _ in events if policy == view]
        expected = ["announce"] * len(PREFIXES) + ["eor"] + ["withdraw"] * len(PREFIXES)
        check(order == expected, f"{view} invalid End-of-RIB boundary: {order}")
        for kind in ("announce", "withdraw"):
            actual = {prefix for policy, action, prefix in updates if (policy, action) == (view, kind)}
            check(actual == set(PREFIXES), f"{view} {kind} {actual}")
        print(view, "announcements", len(PREFIXES), "withdrawals", len(PREFIXES), "eor", 1)
    for prefix in PREFIXES:
        check(updates["pre", "announce", prefix] != updates["post", "announce", prefix],
              f"missing policy change for {prefix}")
    return updates


def run(impl):
    print(impl, "binary SHA-256", hashlib.sha256(BINARIES[impl].read_bytes()).hexdigest())
    os.environ["BIRD_FC_DIR"] = str(BINARIES[impl].parent / "obj/plugins")
    with tempfile.TemporaryDirectory(dir="/run") as cache:
        os.environ["BIRD_FC_CACHE"] = cache
        with closing(Lab(BINARIES)) as lab:
            events = capture(lab, impl)
    updates = verify(events)
    for key, message in sorted(updates.items()):
        print(impl, *key, message.hex())
    return updates


if __name__ == "__main__":
    enter_namespace()
    live, fast = map(run, BINARIES)
    check(live.keys() == fast.keys(), f"different keys: {live.keys() ^ fast.keys()}")
    for key in live:
        check(live[key] == fast[key], f"different inner UPDATE for {key}")
    print("PASS", len(live), "identical per-view inner UPDATEs including End-of-RIB")
