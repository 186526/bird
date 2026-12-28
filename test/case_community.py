#!/usr/bin/env python3
"""Use live case constants in generated large community edits after reload."""
from pathlib import Path
from tempfile import TemporaryDirectory

from compiler import check, start, stop, wait_ready
from protocol_edits import snapshot


RULES = """
router id 192.0.2.1;
protocol device {}
protocol static routes_in {
  ipv4;
  route 10.0.0.0/24 blackhole;
  route 10.0.1.0/24 blackhole { bgp_path.prepend(4); };
  route 10.0.2.0/25 blackhole;
}
function grade() -> int {
  case net.len { 25: return 3; }
  case bgp_path.last { 4: return 8; else: return 10; }
}
filter classified {
  bgp_large_community.add((65000, grade(), 19));
  accept;
}
"""


def exercise(directory, plugin, mode):
    config = directory / "bird.conf"
    config.write_text(f'filter compiler "{plugin}"; filter compiler mode {mode};\n' + RULES)
    proc, command = start(Path.cwd(), directory, directory / "cache", config)
    try:
        wait_ready(proc, directory / "ctl")
        for number in (8, 11):
            if number == 11:
                config.write_text(config.read_text().replace("return 8;", "return 11;"))
                check("Reconfigured" in command("configure"), "configuration failed")
            answer = str(snapshot(command, "classified"))
            for expected in (3, 10, number):
                check(answer.count(f"(65000, {expected}, 19)") == 1, answer)
            memory = command("show memory")
            check("interpreted 0" in memory and "fallbacks 0," in memory, memory)
            if plugin == "llvm-aot" and number == 11:
                check("hits 1," in memory, memory)
    finally:
        stop(proc)


if __name__ == "__main__":
    for backend, mode in (("dummy", "off"), ("dummy", "sync"), ("llvm-aot", "sync")):
        with TemporaryDirectory() as tmp:
            exercise(Path(tmp), backend, mode)
        print(backend, mode, "case community passed")
