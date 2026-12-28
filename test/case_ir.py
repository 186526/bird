#!/usr/bin/env python3
"""Exercise integer case dispatch through the daemon and both plugin ABIs."""
import argparse
from pathlib import Path
import re
from tempfile import TemporaryDirectory

from compiler import check, start, stop, wait_ready


CONFIG = """
router id 192.0.2.1;
protocol device {}
protocol static origins {
  ipv4;
  route 10.0.0.0/8 blackhole { bgp_path.prepend(70000); };
  route 10.0.0.0/16 blackhole;
  route 10.0.0.0/19 blackhole;
  route 10.0.0.0/23 blackhole { bgp_path.prepend(70000); };
  route 10.0.0.0/24 blackhole { bgp_path.prepend(100002); };
  route 10.0.0.0/25 blackhole { bgp_path.prepend(100003); };
  route 10.0.0.0/26 blackhole;
}
function classify() -> int {
  case net.len {
    8..15: return 0;
    16: return 1;
    17, 18, 19: return 2;
  }
  case bgp_path.last {
    70000..99999: return 3;
    100000, 100002, 100004, 100006, 100008: return 4;
    150000..199999: return 5;
    else: return 1;
  }
}
function dense() -> int {
  case net.len {
    16..19: return 2;
    20: return 1;
    23, 24, 25: return 3;
    else: return 0;
  }
}
filter picked { if classify() > 2 then accept; reject; }
filter combined { if dense() + classify() > 6 then accept; reject; }
filter outside { if dense() = 0 then accept; reject; }
"""


def lengths(command, name, expected):
    routes = command(f"show route filter {name}")
    actual = sorted(map(int, re.findall(r"10\.0\.0\.0/(\d+)", routes)))
    check(actual == expected, routes)


def run(build, tmp, plugin, mode):
    settings = f'filter compiler "{plugin}"; filter compiler mode {mode};\n'
    config = tmp / "bird.conf"
    config.write_text(settings + CONFIG)
    proc, command = start(build, tmp, tmp / "cache", config)
    try:
        wait_ready(proc, tmp / "ctl")
        lengths(command, "picked", [23, 24])
        lengths(command, "combined", [24])
        lengths(command, "outside", [8, 26])
        memory = command("show memory")
        compiled = 0 if mode == "off" else 3
        check(f"loaded {compiled}," in memory and "interpreted 0" in memory, memory)
        check("fallbacks 0," in memory, memory)
        config.write_text(settings + CONFIG.replace("return 4;", "return 1;"))
        reply = command("configure")
        check("Reconfigured" in reply, reply)
        lengths(command, "picked", [23])
        lengths(command, "combined", [])
        lengths(command, "outside", [8, 26])
        if plugin == "llvm-aot":
            memory = command("show memory")
            check(f"hits {compiled}, misses 0, failed 0" in memory, memory)
        check("Reconfigured" in command("configure undo"), "undo failed")
        lengths(command, "picked", [23, 24])
    finally:
        stop(proc)
    print(f"{plugin} {mode} integer case passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--build", type=Path, default=Path.cwd())
    args = parser.parse_args()
    for backend, schedule in (("dummy", "off"), ("dummy", "sync"), ("llvm-aot", "sync")):
        with TemporaryDirectory() as directory:
            run(args.build.resolve(), Path(directory), backend, schedule)
