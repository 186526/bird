#!/usr/bin/env python3
"""Compare protocol edits with the same filter on the uncompiled daemon."""
import argparse
from pathlib import Path
import re
import tempfile

from compiler import check, start, stop, wait_ready

CONFIG = """
router id 192.0.2.1;
protocol device {}
protocol static routes_in {
  ipv4;
  route 10.0.0.0/24 blackhole { bgp_community.add((65101,65002)); };
  route 10.0.1.0/24 blackhole {
    bgp_path.prepend(65030);
    bgp_community.add((65101,65002));
    bgp_community.add((65200,42));
  };
  route 10.0.2.0/25 blackhole { bgp_community.add((0,65100)); };
}
filter peer_export {
  if (0,65002) ~ bgp_community || (0,65100) ~ bgp_community then reject;
  if (65101,65002) ~ bgp_community then bgp_path.prepend(bgp_path.first);
  bgp_community.delete([(0,*), (65101,*)]);
  accept;
}
filter inbound {
  if net.len > 24 then reject;
  bgp_local_pref = 100 + (bgp_path.first - 65000);
  bgp_community.add((65100,1));
  bgp_large_community.add((65101,2,3));
  bgp_community.add((65100,2));
  accept;
}
filter partial_edit {
  bgp_path.prepend(64501);
  bgp_med = bgp_path.first + 7;
  preference = 75;
  accept;
}
filter updated_path {
  bgp_path.prepend(64502);
  bgp_med = bgp_path.first - 3;
  if bgp_path.first = 64502 then accept;
  reject;
}
"""


def snapshot(command, name):
    result = command(f"show route filter {name} all")
    attributes = [line for line in result.splitlines() if "BGP." in line or line.startswith("10.")]
    return [re.sub(r"\[routes_in [^]]+\]", "", line.strip()) for line in attributes]


def run(root, tmp, mode):
    config = tmp / "bird.conf"
    # A declared local prevents lowering even when the IR interpreter is enabled.
    rules = CONFIG if mode == "sync" else re.sub(r"(filter \w+) \{", r"\1 int force_interpreter; {", CONFIG)
    config.write_text(f'filter compiler "llvm-aot"; filter compiler mode {mode};\n' + rules)
    proc, command = start(root, tmp, tmp / "cache", config)
    try:
        wait_ready(proc, tmp / "ctl")
        original = command("show route all")
        inbound = snapshot(command, "inbound")
        updated = snapshot(command, "updated_path")
        exported = snapshot(command, "peer_export")
        check("65030 65030" in str(exported) and "10.0.0.0" in str(exported), exported)
        check("10.0.2.0" not in str(exported) and "65101" not in str(exported), exported)
        check("65200" in str(exported), exported)
        check("fallbacks 0," in command("show memory"), "unexpected fallback")
        partial = snapshot(command, "partial_edit")
        memory = command("show memory")
        if mode == "sync":
            check("loaded 4," in memory and "Filter calls: 12," in memory, memory)
            check("fallbacks 3," in memory, memory)
        else:
            check("interpreted 4" in memory, memory)
        check("64501 64501" not in str(partial), partial)
        check(str(partial).count("64508") == 3, partial)
        check(str(updated).count("64499") == 3, updated)
        check("4294902396" in str(inbound) and "130" in str(inbound), inbound)
        check("10.0.2.0" not in str(inbound) and "65101" in str(inbound), inbound)
        check(re.findall("BGP.*", original) == re.findall("BGP.*", command("show route all")),
              "filter mutated source table")
        return inbound, partial, updated, exported
    finally:
        stop(proc)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--build", type=Path, default=Path.cwd())
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
        root = args.build.resolve()
        reference = run(root, Path(tmp), "off")
        compiled = run(root, Path(tmp), "sync")
        check(reference == compiled, (reference, compiled))
    print("protocol edits and interpreter continuation passed")


if __name__ == "__main__":
    main()
