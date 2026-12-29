"""Verify independent read-only and editing Pipe destinations and withdrawals."""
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


def exercise_full_feed(tmp):
    routes = "\n".join(
        f"route 10.{index // 256}.{index % 256}.0/24 blackhole {{ bgp_local_pref = 120; }};"
        for index in range(4096)
    )
    source = tmp / "bird.conf"
    source.write_text(f"""
router id 192.0.2.1;
ipv4 table changed4;
protocol device {{}}
protocol static origins {{ ipv4; {routes} }}
""" + """
protocol static second { ipv4; route 10.0.0.0/24 blackhole { bgp_local_pref = 120; }; }
protocol pipe rewrite {
 disabled; table master4; peer table changed4; import none;
 export filter { bgp_local_pref = 220; accept; };
}
""")
    proc, query = start(Path.cwd(), tmp, tmp / "cache", source)
    try:
        wait_ready(proc, tmp / "ctl")
        expect(query, "master4", 120, 4097)
        for command, count in [("enable rewrite", 4097), ("disable rewrite", 0), ("enable rewrite", 4097)]:
            query(command)
            expect(query, "changed4", 220, count)
        expect(query, "master4", 120, 4097)
    finally:
        stop(proc)


if __name__ == "__main__":
    with TemporaryDirectory() as tmp:
        exercise(Path(tmp))
    with TemporaryDirectory() as tmp:
        exercise_full_feed(Path(tmp))
