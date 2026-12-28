#!/usr/bin/env python3
"""Exercise match reuse, joins and invalidation on a real daemon."""
import argparse
import os
from pathlib import Path
import re
from tempfile import TemporaryDirectory

from compiler import check, start, stop, wait_ready
from probes import routes


CONFIG = """
router id 192.0.2.1;
filter compiler "llvm-aot";
protocol device {}
protocol static origins {
  ipv4;
  route 10.0.0.0/24 blackhole { bgp_community.add((64512,19)); };
  route 10.0.1.0/24 blackhole;
}
define chosen = [10.0.0.0/24];
function early() -> bool {
  if net.len = 24 then return true;
  return (64512,19) ~ bgp_community;
}
filter joined {
  if early() && (64512,19) ~ bgp_community then accept;
  reject;
}
filter edited {
  if (64512,19) ~ bgp_community then reject;
  bgp_community.add((64512,19));
  if (64512,19) ~ bgp_community then accept;
  reject;
}
filter repeated {
  if (64512,19) ~ bgp_community && (64512,19) ~ bgp_community then accept;
  reject;
}
filter repeated_set { if net ~ chosen && net ~ chosen then accept; reject; }
"""


def steps(command, mode):
    memory = command("show memory")
    match = re.search(r"Filter instructions: native (\d+), optimized IR (\d+)", memory)
    check(match and "fallbacks 0," in memory, memory)
    return int(match[1 if mode == "sync" else 2])


def exercise(build, tmp, mode):
    config = tmp / "bird.conf"
    rules = f"filter compiler mode {mode};\n" + CONFIG
    config.write_text(rules)
    proc, command = start(build, tmp, tmp / "cache", config)
    try:
        wait_ready(proc, tmp / "ctl")
        check(routes(command, "show route filter joined") == [0], "skipped read reused")
        check(routes(command, "show route filter edited") == [1], "stale read after edit")
        for name in ("repeated", "repeated_set"):
            before = steps(command, mode)
            check(routes(command, f"show route 10.0.0.0/24 filter {name}") == [0], name)
            # One match, two conditional branches and the accept verdict.
            executed = steps(command, mode) - before
            check(executed == 4, (mode, name, executed))
        config.write_text(rules.replace("[10.0.0.0/24]", "[10.0.1.0/24]"))
        check("Reconfigured" in command("configure"), "reload failed")
        check(routes(command, "show route filter repeated_set") == [1], "stale prefix set")
    finally:
        stop(proc)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--build", type=Path, default=Path.cwd())
    args = parser.parse_args()
    os.environ["BIRD_FC_PROFILE"] = "1"
    for mode in ("off", "sync"):
        with TemporaryDirectory(dir=Path.cwd()) as tmp:
            exercise(args.build.resolve(), Path(tmp), mode)
    print("IR and LLVM match reuse passed")


if __name__ == "__main__":
    main()
