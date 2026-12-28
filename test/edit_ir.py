#!/usr/bin/env python3
"""Verify compiled edits against stored routes and interpreter continuation."""
import argparse
import re
from pathlib import Path
from tempfile import TemporaryDirectory

from compiler import check, start, stop, wait_ready


CONFIG = """
router id 192.0.2.1;
protocol device {}
protocol static origins {
  ipv4;
  route 10.0.1.0/24 blackhole {
    bgp_community.add((65000, 99));
    bgp_community.add((65535, 666));
    bgp_path.prepend(4200000000);
  };
  route 10.0.2.0/24 blackhole;
}
function edit_route() -> bool {
  bgp_community.delete([ (65000, *), (10000..20000, *) ]);
  bgp_community.add((65100, 1));
  bgp_large_community.add((65100, 1, bgp_path.last));
  bgp_large_community.add((65100, 2, 3));
  bgp_ext_community.add((rt, 65100, 7));
  bgp_local_pref = 200;
  bgp_med = 50;
  bgp_path.prepend(65100);
  bgp_path.prepend(65100);
  return bgp_community.len + bgp_large_community.len > 2;
}
filter edited { if edit_route() then accept; reject; }
filter resumed {
  if !edit_route() then reject;
  preference = 77;
  accept;
}
filter guarded {
  if bgp_path.len = 0 || edit_route() then accept;
  reject;
}
function edit_pairs() -> bool {
  bgp_community.add((65101, 10));
  bgp_community.add((65101, 20));
  bgp_community.add((65101, 10));
  bgp_community.add((65101, 30));
  bgp_community.delete((65101, 20));
  bgp_community.filter([(65101, *)]);
  bgp_community.add((65101, 20));
  bgp_community.delete([(65101, 30)]);
  return bgp_community.len = 2;
}
function edit_large() -> bool {
  bgp_large_community.add((65102, 2, 9));
  bgp_large_community.add((65102, 2, 1));
  bgp_large_community.add((65102, 2, 9));
  bgp_large_community.delete((65102, 2, 1));
  bgp_large_community.add((65102, 2, 2));
  bgp_large_community.add((65102, 3, 1));
  bgp_large_community.filter([(65102, 2, *)]);
  bgp_large_community.delete([(65102, 2, 9)]);
  return bgp_large_community.len = 1;
}
function edit_extended() -> bool {
  bgp_ext_community.add((rt, 65103, 1));
  bgp_ext_community.add((rt, 65103, 2));
  bgp_ext_community.add((rt, 65103, 1));
  bgp_ext_community.delete((rt, 65103, 1));
  bgp_ext_community.add((rt, 65103, 3));
  bgp_ext_community.add((ro, 65103, 3));
  bgp_ext_community.filter([(rt, 65103, *)]);
  bgp_ext_community.delete([(rt, 65103, 2)]);
  bgp_community.add((65101, 40));
  return bgp_ext_community.len = 1;
}
filter consecutive {
  if !edit_pairs() then reject;
  if !edit_large() then reject;
  if !edit_extended() then reject;
  accept;
}
"""


def query(command, name):
    response = command(f"show route all filter {name}")
    routes = re.split(r"(?m)^10\.0\.([12])\.0/24", response)
    check(len(routes) == 5, response)
    return dict(zip(routes[1::2], routes[2::2]))


def verify(routes, med):
    check("65100 65100 4200000000" in routes["1"], routes)
    check("65100 65100 65100" not in routes["1"], routes)
    check("65100, 1, 4200000000" in routes["1"], routes)
    check("65100, 1, 0" in routes["2"], routes)
    check("(65535,666)" in routes["1"] and "(65000,99)" not in routes["1"], routes)
    for route in routes.values():
        for expected in ("(65100,1)", "65100, 2, 3", "(rt, 65100, 7)", f"BGP.med: {med}", "BGP.local_pref: 200"):
            check(expected in route, route)


def exercise(build, tmp, plugin, mode):
    settings = f'filter compiler "{plugin}"; filter compiler mode {mode};\n'
    config = tmp / "bird.conf"
    config.write_text(settings + CONFIG)
    proc, command = start(build, tmp, tmp / "ctl-cache", config)
    try:
        wait_ready(proc, tmp / "ctl")
        verify(query(command, "edited"), 50)
        resumed = query(command, "resumed")
        verify(resumed, 50)
        check(all("(77)" in route for route in resumed.values()), resumed)
        guarded = query(command, "guarded")
        check("65100" not in guarded["2"] and "65100" in guarded["1"], guarded)
        for route in query(command, "consecutive").values():
            check("(65101,10) (65101,20) (65101,40)" in route, route)
            check("(65102, 2, 2)" in route and "(rt, 65103, 3)" in route, route)
            check("(65000,99)" not in route and "(65535,666)" not in route, route)
        original = command("show route all")
        check("(65000,99)" in original and "(65535,666)" in original, original)
        for marker in ("(6510", "(rt, 65103,", "(rt, 65100,", "65100 65100"):
            check(marker not in original, original)
        memory = command("show memory")
        compiled = 0 if mode == "off" else 4
        check(f"loaded {compiled}," in memory and "interpreted 0" in memory, memory)
        check("fallbacks 2," in memory, memory)
        config.write_text(settings + CONFIG.replace("bgp_med = 50", "bgp_med = 60"))
        reply = command("configure")
        check("Reconfigured" in reply, reply)
        verify(query(command, "edited"), 60)
        if plugin == "llvm-aot":
            memory = command("show memory")
            check(f"hits {compiled}, misses 0, failed 0" in memory, memory)
        check("Reconfigured" in command("configure undo"), "undo failed")
        verify(query(command, "edited"), 50)
    finally:
        stop(proc)
    print(f"{plugin} {mode} attribute edits passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--build", type=Path, default=Path.cwd())
    args = parser.parse_args()
    for backend, schedule in (("dummy", "off"), ("dummy", "sync"), ("llvm-aot", "sync")):
        with TemporaryDirectory() as directory:
            exercise(args.build.resolve(), Path(directory), backend, schedule)
