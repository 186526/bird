#!/usr/bin/env python3
"""Check local variables, empty iterators, nested calls and unsigned arithmetic."""
from pathlib import Path
from tempfile import TemporaryDirectory
from compiler import check, start, stop, wait_ready


CONFIG = """
router id 192.0.2.1;
protocol device {}
protocol static source1 {
  ipv4;
  route 10.0.0.0/24 blackhole;
  route 10.0.1.0/24 blackhole {
    bgp_path.prepend(4294967295);
    bgp_path.prepend(0);
    bgp_community.add((65000, 12));
    bgp_community.add((10, 1));
  };
}
function part(int number; int multiplier) -> int
int partial;
{
  partial = number - number / 100 * 100;
  if partial > 50 then partial = 100 - partial;
  return partial * multiplier;
}
function total(bgppath sequence) -> int
int accumulator; int factor;
{
  accumulator = 0;
  factor = 1;
  for int element in sequence do {
    accumulator = accumulator + part(element, factor);
    factor = factor + 1;
  }
  for pair item in bgp_community do
    if item.asn > 1000 then accumulator = accumulator + 10;
  return accumulator;
}
filter nonempty { if total(bgp_path) = 20 then accept; reject; }
filter empty_path { if total(bgp_path) = 0 then accept; reject; }
"""


def exercise(tmp, backend, mode):
    cfg = tmp / "bird.conf"
    cfg.write_text(f'filter compiler "{backend}"; filter compiler mode {mode};\n' + CONFIG)
    proc, command = start(Path.cwd(), tmp, tmp / "cache", cfg)
    try:
        wait_ready(proc, tmp / "ctl")
        for name, last in (("nonempty", 1), ("empty_path", 0)):
            answer = command("show route filter " + name)
            check(f"10.0.{last}.0/24" in answer and f"10.0.{1-last}.0/24" not in answer, answer)
        memory = command("show memory")
        check("interpreted 0" in memory and "fallbacks 0" in memory, memory)
        if mode == "sync":
            check("loaded 2," in memory, memory)
    finally:
        stop(proc)


if __name__ == "__main__":
    for backend, mode in (("dummy", "off"), ("dummy", "sync"), ("llvm-aot", "sync")):
        with TemporaryDirectory() as directory:
            exercise(Path(directory), backend, mode)
        print(backend, mode, "iteration passed")
