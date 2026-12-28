#!/usr/bin/env python3
"""Check a real pipe across set replacement, undo and immediate changes."""
import argparse
import json
from pathlib import Path
import re
import tempfile
import time

from compiler import check, start, stop, wait_ready


def configuration(size, generation, limit=24):
    prefix = generation % 2
    origin = (generation // 2) % 2
    prefixes = [f"10.{prefix}.0.0/16+"]
    prefixes.extend(f"172.{index // 256}.{index % 256}.0/24" for index in range(size))
    asns = [str(64512 + origin), str(4000000000 + generation)]
    asns.extend(str(70000 + 2 * index) for index in range(size))
    routes = [f"route 10.{network}.{path}.0/24 blackhole {{ bgp_path.prepend({64512+path}); }};"
              for network in range(2) for path in range(2)]
    return f"""
router id 192.0.2.1;
filter compiler "llvm-aot";
filter compiler mode sync;
define live_networks = [{','.join(prefixes)}];
define origins = [{','.join(asns)}];
filter live_policy {{
  if net.len > {limit} then reject;
  if net ~ live_networks && bgp_path.first ~ origins then accept;
  reject;
}}
ipv4 table raw;
protocol device {{}}
protocol static live_input {{ ipv4 {{ table raw; }}; {' '.join(routes)} }}
protocol pipe transfer {{ table master4; peer table raw; import filter live_policy; export none; }}
"""


def verify(command, generation, limit=24):
    expected = [f"10.{generation % 2}.{generation // 2 % 2}.0/24"] if limit == 24 else []
    for query in ("table raw filter live_policy", "table master4"):
        for attempt in range(50):
            result = command("show route " + query)
            if re.findall(r"10\.\d+\.\d+\.0/24", result) == expected:
                break
            time.sleep(.01)
        else:
            raise RuntimeError(f"{query} expected {expected}, got {result}")


def counters(command):
    memory = command("show memory")
    match = re.search(r"loaded 1, hits (\d+), misses (\d+), failed 0", memory)
    check(match, memory)
    return tuple(map(int, match.groups()))


def reload_policy(command, config, size, generation):
    config.write_text(configuration(size, generation))
    begin = time.perf_counter_ns()
    reply = command("configure")
    elapsed = (time.perf_counter_ns() - begin) / 1e6
    check("Reconfigured" in reply, reply)
    hits, misses = counters(command)
    verify(command, generation)
    return dict(generation=generation, ms=elapsed, hits=hits, misses=misses)


def exercise(build, tmp, args):
    config = tmp / "bird.conf"
    config.write_text(configuration(args.size, 0))
    proc, command = start(build.resolve(), tmp, tmp / "cache", config)
    samples = []
    try:
        wait_ready(proc, tmp / "ctl")
        verify(command, 0)
        check(counters(command) == (0, 1), "cold cache expected")
        for generation in range(1, args.rounds + 1):
            sample = reload_policy(command, config, args.size, generation)
            check(sample["hits"] == int(not args.baseline), sample)
            samples.append(sample)
        check("Reconfigured" in command("configure undo"), "undo failed")
        verify(command, args.rounds - 1)
        config.write_text(configuration(args.size, args.rounds - 1, 23))
        check("Reconfigured" in command("configure"), "scalar reload failed")
        check(counters(command) == (0, 1), "changed immediate must miss")
        verify(command, args.rounds - 1, 23)
    finally:
        stop(proc)
    return samples


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--build", type=Path, default=Path.cwd())
    parser.add_argument("--rounds", type=int, default=4)
    parser.add_argument("--size", type=int, default=4096)
    parser.add_argument("--baseline", action="store_true")
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    if args.rounds < 2 or not 0 <= args.size <= 65536:
        parser.error("use at least two rounds and at most 65536 entries")
    with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
        samples = exercise(args.build, Path(tmp), args)
    if args.out:
        args.out.write_text(json.dumps(samples, indent=2) + "\n")
    print(f"{len(samples)} set replacements, undo and scalar invalidation passed")


if __name__ == "__main__":
    main()
