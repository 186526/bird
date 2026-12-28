#!/usr/bin/env python3
"""Compare conditional edits with the interpreter, including a partial branch."""
from pathlib import Path
from tempfile import TemporaryDirectory
import re

from compiler import check, start, stop, wait_ready
from protocol_edits import snapshot


RULES = """
router id 192.0.2.1;
protocol device {}
protocol static routes_in {
  ipv4;
  route 10.0.0.0/24 blackhole;
  route 10.0.1.0/24 blackhole { bgp_path.prepend(4); };
  route 10.0.2.0/24 blackhole { bgp_path.prepend(5); };
}
filter choices {
  if bgp_path.first = 0 then {
    bgp_path.prepend(1);
    bgp_community.add((65000, 1));
  } else if bgp_path.last = 4 then {
    bgp_path.prepend(2);
    bgp_community.add((65000, 2));
  } else {
    bgp_path.prepend(3);
    bgp_community.add((65000, 3));
  }
  if bgp_path.first = 1 || (65000, 2) ~ bgp_community then bgp_med = 44;
  accept;
}
filter incomplete {
  bgp_path.prepend(6);
  if bgp_path.last = 4 then {
    bgp_path.prepend(7);
    preference = 50;
  }
  accept;
}
"""


def run(directory, mode):
    config = directory / "bird.conf"
    rules = RULES if mode != "baseline" else re.sub(r"(filter \w+) \{", r"\1 int local_only; {", RULES)
    config.write_text(f'filter compiler "llvm-aot"; filter compiler mode {"off" if mode == "baseline" else mode};\n' + rules)
    proc, command = start(Path.cwd(), directory, directory / "cache", config)
    try:
        wait_ready(proc, directory / "ctl")
        choices = snapshot(command, "choices")
        check("fallbacks 0," in command("show memory"), "unexpected continuation")
        incomplete = snapshot(command, "incomplete")
        memory = command("show memory")
        if mode == "baseline":
            check("interpreted 2" in memory, memory)
        else:
            check("interpreted 0" in memory and "fallbacks 3," in memory, memory)
        return choices, incomplete
    finally:
        stop(proc)


if __name__ == "__main__":
    for backend in ("baseline", "off", "sync"):
        with TemporaryDirectory() as tmp:
            result = run(Path(tmp), backend)
        if backend == "baseline":
            expected = result
        check(result == expected, (backend, result, expected))
        print(backend, "conditional edits passed")
