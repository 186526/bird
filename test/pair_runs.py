"""Exercise strided community intervals, holes, and replacing a live set."""
from pathlib import Path
from tempfile import TemporaryDirectory

from compiler import check, start, stop, wait_ready
from probes import routes


def rules(low):
    pairs = [(0, low), (0, low-1), (65535, low), (65535, low+1),
             (99, 95), (100, 95), (101, 0), (102, 0), (255, 9)]
    entries = [f"route 10.0.{pos}.0/24 blackhole {{ bgp_community.add(({asn},{value})); }};"
               for pos, (asn, value) in enumerate(pairs)]
    return """
router id 192.0.2.1;
filter compiler mode sync;
protocol device {}
protocol static origins { ipv4;
""" + "\n".join(entries) + """
}
define eligible = [(*,77), (100,90..100), (101,*), (200..255,7..9)];
filter selected { if bgp_community ~ eligible then accept; reject; }
"""


def exercise(tmp):
    source = tmp / "bird.conf"
    config = rules(77)
    source.write_text(config)
    proc, query = start(Path.cwd(), tmp, tmp / "cache", source)
    try:
        wait_ready(proc, tmp / "ctl")
        for suffix, expected in [("", [0, 2, 5, 6, 8]), ("reload", [1, 5, 6, 8])]:
            if suffix:
                source.write_text(config.replace("(*,77)", "(*,76)"))
                check("Reconfigured" in query("configure"), "failed to reload interval")
            matches = routes(query, "show route filter selected")
            check(matches == expected, matches)
            answer = query("show route filter selected count")
            check(f"{len(expected)} of 9 routes" in answer, answer)
    finally:
        stop(proc)


if __name__ == "__main__":
    with TemporaryDirectory() as tmp:
        exercise(Path(tmp))
