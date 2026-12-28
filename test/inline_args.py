#!/usr/bin/env python3
"""Check argument snapshots, branch-local values and interpreter restarts."""
from pathlib import Path
from tempfile import TemporaryDirectory

from compiler import check, start, stop, wait_ready
from probes import routes


BASE = """
router id 192.0.2.1;
protocol device {}
protocol static origins {
  ipv4;
  route 10.0.0.0/24 blackhole;
  route 10.0.1.0/24 blackhole { bgp_path.prepend(8); };
  route 10.0.2.0/24 blackhole { bgp_path.prepend(4294967295); };
}
function adjust(int number; int factor) -> int
int previous;
{
  previous = number;
  number = number + 1;
  return (previous + number) * factor;
}
function classify(int number) -> int {
  int quotient = number / 2;
  if quotient > 10 then return adjust(quotient, 1);
  if quotient = 4 then return 0;
  return quotient + 2;
}
function allowed_length(int number; bool enabled) -> bool {
  if !enabled then return false;
  if number = 0 then return true;
  return number < 2;
}
function guarded_number(int number) -> int {
  if number = 8 then {
    number = number + 7;
    return number;
  }
  return number + 2;
}
function pair_sum(int number) -> int {
  return adjust(number, 1) + adjust(number, 2) + number;
}
filter arm { if guarded_number(bgp_path.first) = 2 then accept; reject; }
filter nested { if pair_sum(bgp_path.first) = 59 then accept; reject; }
filter wrapped { if adjust(bgp_path.first, 1) = 4294967295 then accept; reject; }
filter selected { if 8 + classify(bgp_path.first) = 8 then accept; reject; }
filter gate { if allowed_length(classify(bgp_path.first), net.len = 24) then accept; reject; }
filter inverted { if !allowed_length(bgp_path.first, true) && net.len = 24 then accept; reject; }
filter two_results { if classify(bgp_path.first) + classify(8) = 2 then accept; reject; }
"""

EXPECTED = {"arm": [0], "nested": [1], "wrapped": [2], "selected": [1],
            "gate": [1], "inverted": [1, 2], "two_results": [0]}


def deep_calls():
    lines = ["function level1(int arg) -> int { return arg + 1; }"]
    for depth in range(2, 10):
        lines.append(f"function level{depth}(int arg) -> int {{ return level{depth-1}(arg); }}")
    lines += [
        "filter depth8 { if level8(bgp_path.first) = 9 then accept; reject; }",
        """filter depth9 {
             if bgp_path.first = 0 then reject;
             if level9(bgp_path.first) = 9 then accept;
             reject;
           }""",
    ]
    return "\n".join(lines)


def exercise(directory, plugin, mode, options):
    config = directory / "bird.conf"
    config.write_text(f'filter compiler "{plugin}"{options}; filter compiler mode {mode};\n'
                      + BASE + deep_calls())
    proc, command = start(Path.cwd(), directory, directory / "cache", config)
    try:
        wait_ready(proc, directory / "ctl")
        for name, expected in {**EXPECTED, "depth8": [1]}.items():
            result = routes(command, "show route filter " + name)
            check(result == expected, (name, result))
        memory = command("show memory")
        check("interpreted 0" in memory and "fallbacks 0," in memory, memory)
        if mode == "sync":
            check(f"loaded {len(EXPECTED) + 2}," in memory, memory)
        check(routes(command, "show route filter depth9") == [1], "depth limit")
        memory = command("show memory")
        check("fallbacks 2," in memory, memory)
    finally:
        stop(proc)


if __name__ == "__main__":
    for backend, mode, options in (("dummy", "off", ""), ("dummy", "sync", ""),
                                   ("llvm-aot", "sync", ' options "opt-level=2"'),
                                   ("llvm-aot", "sync", "")):
        with TemporaryDirectory() as path:
            exercise(Path(path), backend, mode, options)
        print(backend, mode, options, "inlining passed")
