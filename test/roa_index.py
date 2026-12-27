#!/usr/bin/env python3
"""Compare live ROA decisions before and after changing individual sources."""
from pathlib import Path
from tempfile import TemporaryDirectory
import time

from compiler import check, start, stop, wait_ready


CONFIG = """
router id 192.0.2.1;
protocol device {}
roa4 table r4;
roa6 table r6;
protocol static parent4 { roa4 { table r4; };
  route 10.0.0.0/8 max 32 as 42;
  route 10.1.0.0/16 max 24 as 43;
  route 10.1.0.0/16 max 16 as 42;
}
protocol static duplicate4 { roa4 { table r4; }; route 10.0.0.0/8 max 32 as 42; }
protocol static child4 { roa4 { table r4; }; route 10.1.2.0/24 max 32 as 0; }
protocol static parent6 { roa6 { table r6; };
  route 2001:db8::/33 max 128 as 42;
  route 2001:db8:1:2::/64 max 64 as 43;
  route 2001:db8:1:2::1/128 max 128 as 44;
}
"""


def expect(command, prefix, asn, expected):
    table = "r6" if ":" in prefix else "r4"
    query = f"eval roa_check({table}, {prefix}, {asn}) = ROA_{expected}"
    for _ in range(100):
        reply = command(query)
        if reply.strip().endswith("TRUE"):
            return
        time.sleep(.02)
    raise RuntimeError((query, reply))


def exercise(command):
    expect(command, "10.1.2.0/24", 42, "VALID")
    expect(command, "10.1.2.0/24", 43, "VALID")
    expect(command, "10.1.2.0/25", 43, "INVALID")
    expect(command, "10.1.2.0/24", 0, "INVALID")
    expect(command, "11.0.0.0/8", 42, "UNKNOWN")
    expect(command, "2001:db8:1:2::1/128", 42, "VALID")
    expect(command, "2001:db8:1:2::1/128", 43, "INVALID")
    expect(command, "2001:db8:1:2::1/128", 44, "VALID")
    expect(command, "2001:db8:8000::/33", 42, "UNKNOWN")
    check("ROA index r6: 3 records" in command("show memory"), "inactive IPv6 index")
    command("disable parent4")
    expect(command, "10.1.2.0/24", 43, "INVALID")
    expect(command, "10.1.2.0/24", 42, "VALID")
    command("disable duplicate4")
    expect(command, "10.1.2.0/24", 42, "INVALID")
    command("disable child4")
    expect(command, "10.1.2.0/24", 42, "UNKNOWN")
    command("disable parent6")
    expect(command, "2001:db8:1:2::1/128", 44, "UNKNOWN")
    command("enable parent6")
    expect(command, "2001:db8:1:2::1/128", 44, "VALID")


if __name__ == "__main__":
    with TemporaryDirectory() as directory:
        tmp = Path(directory)
        config = tmp / "bird.conf"
        config.write_text(CONFIG)
        proc, command = start(Path.cwd(), tmp, tmp / "cache", config)
        try:
            wait_ready(proc, tmp / "ctl")
            exercise(command)
        finally:
            stop(proc)
