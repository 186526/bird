#!/usr/bin/env python3
"""Drop unused recursive next hops without losing the live dependency."""
from ipaddress import IPv4Address
from pathlib import Path
import re
import sys
import tempfile
import time

from compiler import check, start, stop, wait_ready


def configuration():
    routes = "\n".join(
        f"route {IPv4Address('10.0.0.0') + index}/32 recursive {IPv4Address('172.16.0.0') + index};"
        for index in range(1, 8193)
    )
    return """
router id 192.0.2.1;
ipv4 table underlay;
ipv4 table overlay { gc period 1 s; gc threshold 1; };
protocol device {}
protocol static resolver {
    ipv4 { table underlay; };
    route 172.16.0.0/16 blackhole;
}
protocol static retained {
    ipv4 { table overlay; };
    igp table underlay;
    route 203.0.113.0/24 recursive 172.16.0.1;
}
protocol static transient_routes {
    disabled;
    ipv4 { table overlay; };
    igp table underlay;
""" + routes + "\n}\n"


def table_bytes(command):
    memory = command("show memory")
    row = re.search(r"Routing tables:\s+([\d.]+)\s*([kMGT]?)B", memory)
    check(row, memory)
    return int(float(row[1]) * (1024 ** " kMGT".index(row[2])))


def expect(command, query, pattern):
    for _ in range(150):
        output = command(query)
        if re.search(pattern, output):
            return
        time.sleep(.02)
    raise RuntimeError((query, pattern, output))


def exercise(command):
    query = "show route table overlay 203.0.113.0/24"
    expect(command, query, "blackhole")
    base = table_bytes(command)
    command("enable transient_routes")
    expect(command, "show route table overlay count", r"\b8193 of 8193 routes")
    loaded = table_bytes(command)
    command("disable transient_routes")
    expect(command, "show route table overlay count", r"\b1 of 1 routes")

    # One 10s periodic sweep, plus time for the table GC and its timer jitter.
    for _ in range(140):
        retained = table_bytes(command)
        if retained < base + (loaded - base) // 6:
            break
        time.sleep(.1)
    else:
        raise RuntimeError(f"table bytes at rest {base}, loaded {loaded}, retained {retained}")
    print(f"table bytes at rest {base}, loaded {loaded}, retained {retained}")
    command("disable resolver")
    expect(command, query, "unreachable")
    command("enable resolver")
    expect(command, query, "blackhole")


def run(root, home):
    config = home / "bird.conf"
    config.write_text(configuration())
    proc, command = start(root, home, home / "cache", config)
    try:
        wait_ready(proc, home / "ctl")
        exercise(command)
    finally:
        stop(proc)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        run(Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve(), Path(directory))
