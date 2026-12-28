#!/usr/bin/env python3
"""Exercise the installed plugin ABI against a real daemon and its control socket."""
import argparse
from contextlib import ExitStack
import hashlib
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import time


def configuration(plugin, mode):
    routes = "\n".join(f"route 10.0.{pos}.0/{24 + pos % 2} blackhole;" for pos in range(136))
    return f"""
log stderr all;
router id 192.0.2.1;
filter compiler "{plugin}";
filter compiler mode {mode};
ipv4 table raw;
filter test_one {{ if net.len < 23 then reject; if net.len = 24 then accept; reject; }}
filter test_step {{ if net.len < 23 then reject; if net.len = 25 then reject; preference = 50; accept; }}
protocol device {{}}
protocol static source1 {{ ipv4 {{ table raw; }}; {routes} }}
protocol pipe p1 {{ table master4; peer table raw; import filter test_one; export none; }}
"""


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def wait_for_load(command, proc, hits=None):
    for _ in range(250):
        check(proc.poll() is None, "daemon exited during compilation")
        memory = command("show memory")
        if "loaded 2," in memory:
            if hits is not None:
                check(f"loaded 2, hits {hits}," in memory, memory)
            return
        time.sleep(.02)
    raise RuntimeError(memory)


def replace_artifact(path, data):
    # Do not modify pages already mapped by the running daemon.
    temporary = path.with_suffix(".new")
    temporary.write_bytes(data)
    temporary.chmod(0o500)
    temporary.replace(path)


def check_repair(command, proc, cache):
    entries = sorted(cache.glob("*.so"))
    check(len(entries) == 2, entries)
    first, second = entries
    original = first.read_bytes()
    for data in (original[:-1], second.read_bytes()):
        replace_artifact(first, data)
        response = command("configure")
        check("Reconfigured" in response, response)
        wait_for_load(command, proc, hits=1)
        restored = first.read_bytes()
        digest = hashlib.sha256(first.stem.encode() + restored[:-32]).digest()
        check(digest == restored[-32:], "incorrect cache checksum after recompile")
        check(command("show route table raw filter test_one").count("blackhole") == 68,
              "cache recovery changed routing decisions")


def cold_reloads(command, proc, config):
    original = configuration("llvm-aot", "async")
    changed = original.replace("net.len = 24", "net.len = 25")
    config.write_text(changed)
    check("Reconfigured" in command("configure"), "failed to start cold reload")
    result = command("show route table raw filter test_one")
    check(result.count("blackhole") == 68 and "/24" not in result, result)
    check("Reconfigured" in command("configure undo"), "failed to undo cold reload")
    result = command("show route table raw filter test_one")
    check(result.count("blackhole") == 68 and "/25" not in result, result)
    for length in range(16, 20):
        config.write_text(original.replace("net.len = 24", f"net.len = {length}"))
        check("Reconfigured" in command("configure"), "cold reload failed")
        check(proc.poll() is None, "daemon exited during cold reload")


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)
        raise
    check(proc.returncode == 0, f"daemon exited with status {proc.returncode}")


def start(root, tmp, cache, config, *, scalar_only=False):
    # Absolute names of isolated builds can exceed sockaddr_un.sun_path.
    control = os.path.relpath(tmp / "ctl") if tmp.is_relative_to(Path.cwd()) else tmp / "ctl"
    env = dict(os.environ, BIRD_FC_DIR=str(root / "obj/plugins"), BIRD_FC_CACHE=str(cache))
    if scalar_only:
        env["BIRD_FC_NO_BATCH"] = "1"
    daemon = [root / "bird", "-fc", config, "-s", control, "-P", tmp / "pid"]

    def command(query):
        return subprocess.check_output([root / "birdc", "-s", control, query],
                                       timeout=5, text=True, env=env)

    proc = subprocess.Popen(daemon, env=env)
    return proc, command


def wait_ready(proc, control):
    for _ in range(250):
        check(proc.poll() is None, "daemon exited before startup")
        if control.is_socket():
            return
        time.sleep(.02)
    raise RuntimeError(f"daemon did not create {control}")


def shared_cache(root, tmp):
    cache = tmp / "fc"
    config = tmp / "bird.conf"
    config.write_text(configuration("llvm-aot", "async"))
    with ExitStack() as stack:
        sessions = []
        for name in ("left", "right"):
            home = tmp / name
            home.mkdir()
            proc, command = start(root, home, cache, config)
            stack.callback(stop, proc)
            sessions.append((proc, command, home))
        for proc, command, home in sessions:
            wait_ready(proc, home / "ctl")
            wait_for_load(command, proc)
        for proc, command, _ in sessions:
            check("Reconfigured" in command("configure"), "shared cache reload failed")
            wait_for_load(command, proc, hits=2)
    check(len(list(cache.iterdir())) == 2, "duplicate or temporary cache entries")
    print("shared cache reload passed", flush=True)


def check_driver(root, tmp):
    driver = root / "obj/plugins/bird-llvm-compile"
    source = tmp / "input"
    obj = tmp / "output.o"
    # FC_IMM without a terminator, FC_BRANCH to itself and FC_SUB on unset slots.
    for payload in (b"", b"123", struct.pack("=4I", 0, 0, 0, 1),
                    struct.pack("=4I", 10, 0, 0, 0), struct.pack("=4I", 3, 0, 0, 1)):
        source.write_bytes(payload)
        proc = subprocess.run([driver, "default<O2>", "invalid", source, obj], timeout=5)
        check(proc.returncode == 2 and not obj.exists(), "invalid IR passed the driver")


def exercise(root, tmp, plugin, mode, reloads):
    config = tmp / "bird.conf"
    config.write_text(configuration(plugin, mode))
    proc, command = start(root, tmp, tmp / "fc", config)
    try:
        wait_ready(proc, tmp / "ctl")
        if plugin != "missing":
            wait_for_load(command, proc)
        if plugin == "llvm-aot":
            check_repair(command, proc, tmp / "fc")
        for query in ("table master4", "table raw filter test_one", "table raw filter test_step",
                      "table raw where net.len = 24"):
            result = command("show route " + query)
            check(result.count("blackhole") == 68 and "/25" not in result, query + result)
            if "test_step" in query:
                check(result.count("(50)") == 68, result)
        memory = command("show memory")
        if plugin != "missing":
            counters = re.search(r"Filter calls: (\d+), batches (\d+), fallbacks (\d+)", memory)
            check(counters and all(map(int, counters.groups())), memory)
            check(int(counters.group(3)) == 68, memory)
        for _ in range(reloads):
            response = command("configure")
            check("Reconfigured" in response, response)
            if plugin == "llvm-aot":
                memory = command("show memory")
                check("loaded 2, hits 2" in memory, memory)
        if plugin == "llvm-aot" and mode == "async":
            cold_reloads(command, proc, config)
    finally:
        stop(proc)
    check(not list((tmp / "fc").glob("*.so.*")), "temporary compiler files left behind")
    print(f"{plugin} {mode} passed, {reloads} warm reloads", flush=True)


PREDICATES = """
router id 192.0.2.1;
protocol device {}
protocol static input_routes {
  ipv4;
  route 10.0.0.0/23 blackhole;
  route 10.0.2.0/24 blackhole {
    bgp_path.prepend(64512);
    bgp_path.prepend(4200000000);
    bgp_community.add((64512,5));
  };
  route 10.0.3.0/25 blackhole {
    bgp_path.prepend(64513);
    bgp_large_community.add((64512,1,3));
    bgp_ext_community.add((rt,64512,4));
  };
  route 10.0.4.0/26 blackhole;
}
function early() -> bool {
  if (64512,5) ~ bgp_community then return true;
  if bgp_path.last ~ [64513..64519] then return false;
  return net.len < 25;
}
function modify_pref() -> bool {
  preference = 70;
  return true;
}
filter nested {
  if !((net.len = 23 || preference = 0) && net.len < 25) then reject;
  if preference > 0 then accept;
  reject;
}
filter prefixes {
  if net ~ [10.0.2.0/24] || (net ~ [10.0.0.0/8+] && net !~ [10.0.0.0/22+]) then accept;
  reject;
}
filter endpoints {
  if bgp_path ~ [64512..64513] && bgp_path.first ~ [4200000000] then accept;
  reject;
}
filter path_masks {
  if bgp_path ~ [= * [64513..64519] =] || bgp_path ~ [= 4200000000 ? =] then accept;
  reject;
}
filter guarded {
  if early() || (net.len = 26 && !defined(bgp_community)) then accept;
  reject;
}
filter lists {
  if bgp_community ~ [(64512,1..10)] ||
    (bgp_large_community ~ [(64512,1,*)] && bgp_ext_community ~ [(rt,64512,4)]) then accept;
  reject;
}
filter members {
  if (64512,1,3) ~ bgp_large_community && (rt,64512,4) ~ bgp_ext_community then accept;
  reject;
}
filter sizes {
  if bgp_community.len + bgp_large_community.len + bgp_ext_community.len = 2 then accept;
  reject;
}
filter resumed {
  if net.len < 24 then reject;
  if net.len = 24 || modify_pref() then accept;
  reject;
}
"""


def predicates(root, tmp, plugin, mode):
    config = tmp / "bird.conf"
    settings = f'filter compiler "{plugin}"; filter compiler mode {mode};\n'
    # Exceed the instruction budget after a legal interpreter checkpoint.
    tests = " || ".join(f"net.len = {length}" for length in range(27))
    limit = f"filter bounded {{ if net.len = 23 then reject; if {tests} then accept; reject; }}"
    config.write_text(settings + PREDICATES + limit)
    proc, command = start(root, tmp, tmp / "fc", config)
    try:
        wait_ready(proc, tmp / "ctl")
        expected = {"nested": [23], "prefixes": [24, 26], "endpoints": [24],
                    "path_masks": [24, 25], "guarded": [23, 24, 26], "lists": [24, 25],
                    "members": [25], "sizes": [25], "resumed": [24, 25, 26],
                    "bounded": [24, 25, 26]}
        for name, lengths in expected.items():
            result = command(f"show route filter {name}")
            actual = sorted(map(int, re.findall(r"10\.0\.\d+\.0/(\d+)", result)))
            check(actual == lengths, name + result)
            if name == "resumed":
                check(result.count("(70)") == 2, result)
        memory = command("show memory")
        compiled = len(expected) if mode != "off" else 0
        check(f"loaded {compiled}," in memory and "interpreted 0" in memory, memory)
        check("fallbacks 6," in memory, memory)
        if plugin == "llvm-aot":
            config.write_text(config.read_text().replace("[4200000000]", "[64513]"))
            check("Reconfigured" in command("configure"), "set reload failed")
            memory = command("show memory")
            check(f"hits {compiled}, misses 0," in memory, memory)
            result = command("show route filter endpoints")
            check("/25" in result and "/24" not in result, result)
    finally:
        stop(proc)
    print(f"{plugin} {mode} predicates passed", flush=True)


def saturation(root, tmp):
    config = tmp / "bird.conf"
    settings = 'router id 192.0.2.1; protocol device {} filter compiler "dummy"; filter compiler mode async;'
    filters = [f'filter queued{number} {{ if preference = {number} then accept; reject; }}'
               for number in range(80)]
    config.write_text("\n".join([settings, *filters]))
    proc, command = start(root, tmp, tmp / "fc", config)
    try:
        wait_ready(proc, tmp / "ctl")
        for _ in range(3):
            check("Reconfigured" in command("configure"), "saturated reload failed")
        for _ in range(250):
            memory = command("show memory")
            if "loaded 80," in memory:
                check("misses 80, failed 0" in memory, memory)
                usage = re.search(r"Filter IR metadata: (\d+) bytes, peak (\d+), budget (\d+), declined 0", memory)
                check(usage and 0 < int(usage[1]) <= int(usage[2]) <= int(usage[3]), memory)
                return
            time.sleep(.02)
        raise RuntimeError(memory)
    finally:
        stop(proc)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--build", type=Path, default=Path.cwd())
    parser.add_argument("--reloads", type=int, default=100)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        saturation(args.build.resolve(), Path(tmp))
    for plugin, mode in (("dummy", "off"), ("dummy", "sync"), ("llvm-aot", "sync")):
        with tempfile.TemporaryDirectory() as tmp:
            predicates(args.build.resolve(), Path(tmp), plugin, mode)
    with tempfile.TemporaryDirectory() as tmp:
        check_driver(args.build.resolve(), Path(tmp))
        shared_cache(args.build.resolve(), Path(tmp))
    for plugin, mode in (("dummy", "sync"), ("llvm-aot", "sync"),
                         ("llvm-aot", "async"), ("missing", "async")):
        with tempfile.TemporaryDirectory() as tmp:
            exercise(args.build.resolve(), Path(tmp), plugin, mode,
                     args.reloads if mode == "async" and plugin == "llvm-aot" else 1)


if __name__ == "__main__":
    main()
