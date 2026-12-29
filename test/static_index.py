"""Keep independent attributes on interleaved duplicate static routes."""
from pathlib import Path
from tempfile import TemporaryDirectory

from cache_gc import expect
from compiler import check, start, stop, wait_ready


def configuration(values, ordered=False):
    config = "router id 192.0.2.1; protocol device {}\n"
    for family, prefix, other in [(4, "10.0.0.0/24", "10.0.1.0/24"),
                                  (6, "2001:db8::/64", "2001:db8:1::/64")]:
        config += f"protocol static paths{family} {{ ipv{family};\n"
        primary = [f"route {prefix} blackhole {{ bgp_med = {value}; }};\n" for value in values]
        secondary = f"route {other} unreachable;\n"
        if ordered:
            config += "".join(primary) + secondary * len(values)
        else:
            config += "".join(route + secondary for route in primary)
        config += "}\n"
    return config


def exercise(home):
    source = home / "bird.conf"
    source.write_text(configuration([10, 20, 30]))
    process, query = start(Path.cwd(), home, home / "cache", source)
    try:
        wait_ready(process, home / "ctl")
        for values, ordered in (([10, 20, 30], True), ([30, 40], True), ([50, 10, 40, 20], False)):
            source.write_text(configuration(values, ordered))
            check("Reconfigur" in query("configure"), "static reconfiguration failed")
            for family in (4, 6):
                for value in values:
                    expect(query, f"show route table master{family} where bgp_med = {value} count",
                           rf"\b1 of {2 * len(values)} routes for 2 networks")
    finally:
        stop(process)


def shared_table(home):
    source = home / "bird.conf"
    routes = "".join(f"route 10.{index // 256}.{index % 256}.0/24 blackhole;\n"
                     for index in range(5000))
    source.write_text(configuration([17]) + "protocol static bulk { disabled; ipv4;\n" + routes + "}\n")
    process, query = start(Path.cwd(), home, home / "cache", source)
    try:
        wait_ready(process, home / "ctl")
        query("enable bulk")
        expect(query, "show route table master4 where bgp_med = 17 count",
               r"\b1 of 5002 routes for 5000 networks")
        query("disable bulk")
        expect(query, "show route table master4 where bgp_med = 17 count",
               r"\b1 of 2 routes for 2 networks")
    finally:
        stop(process)


if __name__ == "__main__":
    with TemporaryDirectory() as tmp:
        exercise(Path(tmp))
    with TemporaryDirectory() as tmp:
        shared_table(Path(tmp))
