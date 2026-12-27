#!/usr/bin/env python3
"""Check recursive next hops and, with --neighbors, a direct BGP gateway."""
import argparse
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


def check_neighbors(lab):
    from bgp_preencode import config, prefixes

    sender, receiver = lab.node("sender"), lab.node("receiver")
    lab.link(sender, receiver, ("192.0.2.1/24", "192.0.2.2/24"))
    sender.start("new", config(1, 4).replace(
        "export filter {", "export filter { bgp_next_hop = 192.0.2.33;"))
    receiver.start("new", config(2, 4))
    lab.wait_up(receiver, "session1", "Established")
    expected = prefixes(4)

    def routes():
        return set(receiver.routes("table master4 protocol session1"))

    def neighbors(name):
        output = Path(receiver.path(name))
        receiver.cli(f'dump neighbors "{output}"')
        data = output.read_text()
        check(re.search(r"192\.0\.2\.1 .*STICKY", data), data)
        return data

    lab.wait(lambda: routes() == expected, 10, "BGP announcements")
    check("192.0.2.33" in neighbors("before"), "missing direct gateway probe")
    # The collector examines 16 of 256 buckets each second.
    time.sleep(17)
    check("192.0.2.33" not in neighbors("after"), "stale gateway probe")
    check(routes() == expected, "BGP routes changed during neighbor sweep")
    sender.cli("disable source_routes")
    lab.wait(lambda: not routes(), 5, "BGP withdrawals")
    sender.cli("enable source_routes")
    lab.wait(lambda: routes() == expected, 10, "BGP readvertisements")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", nargs="?", type=Path, default=Path.cwd())
    parser.add_argument("--neighbors", action="store_true")
    args = parser.parse_args()
    root = args.build.resolve()
    if args.neighbors:
        sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "BIRD2-Rust/tests/interop"))
        import netlab
        netlab.enter_namespace()
        lab = netlab.Lab({"new": root / "bird"})
        try:
            check_neighbors(lab)
        finally:
            lab.close()
    else:
        with tempfile.TemporaryDirectory() as directory:
            run(root, Path(directory))


if __name__ == "__main__":
    main()
