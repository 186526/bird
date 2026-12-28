#!/usr/bin/env python3
"""Verify compiled attribute probes on scalar and batched route queries."""
import argparse
import ctypes
from pathlib import Path
import re
from tempfile import TemporaryDirectory

from compiler import check, start, stop, wait_ready


# Leave a partial final batch at either supported width.
ROUTES = 43
PREDICATES = {
    "probe_first": ("bgp_path.first = 4200000000", {1, 3}),
    "probe_missing": ("bgp_path.first = 0", {0, 2}),
    "probe_path": ("defined(bgp_path)", {1, 3}),
    "probe_repeated": ("bgp_path.len > 0 && bgp_path.first = 4200000000 && bgp_path.last = 64512", {1}),
    "probe_negative": ("!defined(bgp_path) && bgp_path.len = 0", {0, 2}),
    "probe_pair": ("(64512,19) ~ bgp_community", {1, 3}),
    "probe_large": ("(64512,1,19) ~ bgp_large_community", {1, 3}),
    "probe_collision": ("(64512,1,20) ~ bgp_large_community", set()),
    "probe_present": ("defined(bgp_community)", {1, 2, 3}),
    "probe_absent": ("!defined(bgp_ext_community)", {0, 1, 3}),
}


def attributes(kind):
    if kind == 0:
        return ""
    if kind == 3:
        return """{ bgp_path.prepend(4200000000);
                    bgp_community.add((64512,19));
                    bgp_large_community.add((64512,1,19)); }"""
    # Four or more attributes select the indexed EA representation, even
    # for kind 2 which has no path. Kind 3 has no shared list or Bloom mask.
    asn = 64512 if kind == 1 else 64513
    edits = ["bgp_med = 20;", "bgp_local_pref = 200;"]
    if kind == 1:
        edits.extend(["bgp_path.prepend(64512);", "bgp_path.prepend(4200000000);"])
    else:
        edits.append("bgp_ext_community.add((rt,64513,1));")
    for index in range(20):
        edits.append(f"bgp_community.add(({asn},{index}));")
        edits.append(f"bgp_large_community.add(({asn},1,{index}));")
    return "{ " + " ".join(edits) + " }"


def configuration(plugin, mode):
    lines = [f'filter compiler "{plugin}"; filter compiler mode {mode};',
             "router id 192.0.2.1; protocol device {}",
             "protocol static origins { ipv4;"]
    for index in range(ROUTES):
        lines.append(f"route 10.0.{index}.0/24 blackhole {attributes(index % 4)};")
    lines.append("}")
    for name, (test, _) in PREDICATES.items():
        lines.append(f"filter {name} {{ if {test} then accept; reject; }}")
    return "\n".join(lines)


def counters(command):
    state = command("show memory")
    usage = re.search(r"Filter calls: (\d+), batches (\d+), fallbacks (\d+)", state)
    check(usage and "failed 0, interpreted 0" in state, state)
    check(re.search(r"Bloom indexes: [1-9]\d* bytes", state), state)
    check(int(usage[3]) == 0, state)
    return int(usage[1]), int(usage[2])


def routes(command, query):
    output = command(query)
    return sorted(map(int, re.findall(r"(?m)^10\.0\.(\d+)\.0/24\b", output)))


def exercise(build, tmp, plugin, mode):
    config = tmp / "bird.conf"
    config.write_text(configuration(plugin, mode))
    proc, command = start(build, tmp, tmp / "cache", config)
    try:
        wait_ready(proc, tmp / "ctl")
        check(routes(command, "show route") == list(range(ROUTES)), "incomplete input table")
        results = {}
        for name, (_, kinds) in PREDICATES.items():
            before = counters(command)
            matches = routes(command, f"show route filter {name}")
            expected = [index for index in range(ROUTES) if index % 4 in kinds]
            check(matches == expected, (name, matches, expected))
            for index in range(4):
                scalar = routes(command, f"show route 10.0.{index}.0/24 filter {name}")
                check(scalar == ([index] if index in kinds else []), (name, index, scalar))
            after = counters(command)
            calls, batches = (end - start_count for start_count, end in zip(before, after))
            if mode == "sync":
                check(calls == 4 and 0 < batches < ROUTES, (name, calls, batches))
            else:
                check(calls == batches == 0, (name, calls, batches))
            results[name] = matches
        print(f"{plugin} {mode} attribute probes passed", flush=True)
        return results
    finally:
        stop(proc)


def batch_boundaries(build, tmp):
    config = tmp / "bird.conf"
    config.write_text("""router id 192.0.2.1;
        filter compiler "llvm-aot"; filter compiler mode sync;
        protocol device {}
        filter constant_verdict { accept; }
    """)
    cache = tmp / "cache"
    proc, command = start(build, tmp, cache, config)
    try:
        wait_ready(proc, tmp / "ctl")
        state = command("show memory")
        check("loaded 1," in state, state)
        artifact, = cache.glob("*.so")
        library = ctypes.CDLL(str(artifact))
        pointer = ctypes.c_void_p
        word = ctypes.c_uint32
        scalar = library.bird_eval_v1
        scalar.argtypes = [pointer] * 4
        scalar.restype = word
        verdict = scalar(None, None, None, None)
        batch = library.bird_batch_v1
        batch.argtypes = [pointer, word] + [pointer] * 5
        batch.restype = None
        # A constant verdict never calls the host or dereferences a context.
        batch(None, 0, None, None, None, None, None)
        contexts = (pointer * 16)()
        for count in (1, 16, 7, 1):
            output = (word * 17)(*([0xffffffff] * 17))
            batch(contexts, count, output, None, None, None, None)
            check(list(output) == [verdict] * count + [0xffffffff] * (17-count), list(output))
    finally:
        stop(proc)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--build", type=Path, default=Path.cwd())
    args = parser.parse_args()
    results = []
    for plugin, mode in (("dummy", "off"), ("dummy", "sync"), ("llvm-aot", "sync")):
        with TemporaryDirectory() as tmp:
            results.append(exercise(args.build.resolve(), Path(tmp), plugin, mode))
    check(results[0] == results[1] == results[2], results)
    with TemporaryDirectory(dir=Path.cwd()) as tmp:
        batch_boundaries(args.build.resolve(), Path(tmp))


if __name__ == "__main__":
    main()
