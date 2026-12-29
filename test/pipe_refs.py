"""Verify independent read-only and editing Pipe destinations and withdrawals."""
import argparse
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic, sleep

from compiler import check, start, stop, wait_ready


RULES = """
router id 192.0.2.1;
ipv4 table clean4;
ipv4 table changed4;
protocol device {}
protocol static origins {
 ipv4;
 route 10.0.0.0/24 blackhole { bgp_local_pref = 120; };
 route 10.0.1.0/24 blackhole { bgp_local_pref = 120; };
}
protocol pipe mirror { table master4; peer table clean4; import none; export all; }
protocol pipe rewrite {
 table master4; peer table changed4; import none;
 export filter { if net.len != 24 then reject; bgp_local_pref = 220; accept; };
}
"""


def expect(query, table, pref, count):
    deadline = monotonic() + 5
    while monotonic() < deadline:
        answer = query(f"show route table {table} where bgp_local_pref = {pref} count")
        if f"{count} of {count} routes" in answer:
            return
        sleep(.02)
    check(False, (table, answer))


def exercise(tmp):
    source = tmp / "bird.conf"
    source.write_text(RULES)
    proc, query = start(Path.cwd(), tmp, tmp / "cache", source)
    try:
        wait_ready(proc, tmp / "ctl")
        for command, count in [("", 2), ("disable origins", 0), ("enable origins", 2)]:
            if command:
                query(command)
            for table, pref in [("master4", 120), ("clean4", 120), ("changed4", 220)]:
                expect(query, table, pref, count)
    finally:
        stop(proc)


def exercise_full_feed(tmp, large):
    networks = 131074 if large else 4096

    def prefix(index):
        if large:
            return f"10.{index >> 16}.{(index >> 8) & 255}.{index & 255}/32"
        return f"10.{index // 256}.{index % 256}.0/24"

    routes = "\n".join(
        f"route {prefix(index)} blackhole {{ bgp_local_pref = 120; }};"
        for index in range(networks)
    )
    source = tmp / "bird.conf"
    source.write_text(f"""
router id 192.0.2.1;
ipv4 table changed4;
protocol device {{}}
protocol static origins {{ ipv4; {routes} }}
protocol static second {{ ipv4; route {prefix(0)} blackhole {{ bgp_local_pref = 120; }}; }}
""" + """
protocol pipe rewrite {
 disabled; table master4; peer table changed4; import none;
 export filter { bgp_local_pref = 220; accept; };
}
""")
    proc, query = start(Path.cwd(), tmp, tmp / "cache", source)
    try:
        wait_ready(proc, tmp / "ctl")
        total = networks + 1
        expect(query, "master4", 120, total)
        for command, count in [("enable rewrite", total), ("disable rewrite", 0), ("enable rewrite", total)]:
            query(command)
            expect(query, "changed4", 220, count)
        expect(query, "master4", 120, total)
    finally:
        stop(proc)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--large", action="store_true", help="cross the 128K source growth threshold")
    args = parser.parse_args()
    with TemporaryDirectory() as tmp:
        exercise(Path(tmp))
    with TemporaryDirectory() as tmp:
        exercise_full_feed(Path(tmp), args.large)
