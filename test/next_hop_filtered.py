#!/usr/bin/env python3
"""Exercise recursive updates with no selectable route on a prefix."""
from pathlib import Path
import sys
import tempfile
import time

from compiler import start, stop, wait_ready


CONFIG = """
router id 192.0.2.1;
ipv4 table underlay;
protocol device {}
protocol static resolver {
    ipv4 { table underlay; };
    route 192.0.2.0/24 blackhole;
}
protocol static dependent {
    ipv4 { import keep filtered on; import none; };
    igp table underlay;
    route 203.0.113.0/24 recursive 192.0.2.2;
}
"""


def expect_route(command, destination):
    for _ in range(100):
        output = command("show route filtered table master4")
        if any("203.0.113.0/24" in line and destination in line for line in output.splitlines()):
            return
        time.sleep(.02)
    raise RuntimeError(f"expected {destination} in {output}")


def exercise(root, home):
    config = home / "bird.conf"
    config.write_text(CONFIG)
    proc, command = start(root, home, home / "cache", config)
    try:
        wait_ready(proc, home / "ctl")
        expect_route(command, "blackhole")
        command("disable resolver")
        expect_route(command, "unreachable")
        command("enable resolver")
        expect_route(command, "blackhole")
    finally:
        stop(proc)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        exercise(Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve(), Path(directory))
