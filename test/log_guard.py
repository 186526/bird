#!/usr/bin/env python3
"""Check log side effects and continuation checkpoints in actual compiled filters."""
from pathlib import Path
from tempfile import TemporaryDirectory

from compiler import check, start, stop, wait_ready
from probes import routes

RULES = """
router id 192.0.2.1;
protocol device {}
protocol static origins {
  ipv4;
  route 10.0.0.0/24 blackhole { bgp_path.prepend(3); };
  route 10.0.1.0/24 blackhole { bgp_path.prepend(4); };
  route 10.0.2.0/24 blackhole { bgp_path.prepend(5); };
}
filter check_log {
  bgp_path.prepend(7);
  if bgp_path.last = 3 then reject "dropped first ", bgp_path;
  if bgp_path.last = 4 then reject "dropped second ", bgp_path;
  preference = 88;
  accept;
}
function change_route() -> bool {
  bgp_path.prepend(9);
  return true;
}
filter check_edit {
  if net.len < 20 then reject;
  if change_route() then accept "marked ", bgp_path;
  reject;
}
"""


def exercise(directory, plugin, mode):
    config = directory / "bird.conf"
    log = directory / "route.log"
    config.write_text(f'log "{log}" all; filter compiler "{plugin}"; filter compiler mode {mode};\n' + RULES)
    proc, command = start(Path.cwd(), directory, directory / "cache", config)
    try:
        wait_ready(proc, directory / "ctl")
        check(routes(command, "show route filter check_log") == [2], "lost prefix or duplicated edit")
        check(routes(command, "show route filter check_edit") == [0, 1, 2], "missing accept")
        memory = command("show memory")
        check("interpreted 0" in memory and "fallbacks 6," in memory, memory)
        contents = log.read_text()
        for expected in ("dropped first (path 7 3)", "dropped second (path 7 4)", "marked (path 9 3)", "marked (path 9 4)", "marked (path 9 5)"):
            check(contents.count(expected) == 1, contents)
    finally:
        stop(proc)


if __name__ == "__main__":
    for backend, mode in (("dummy", "off"), ("dummy", "sync"), ("llvm-aot", "sync")):
        with TemporaryDirectory() as tmp:
            exercise(Path(tmp), backend, mode)
        print(backend, mode, "log continuation passed")
