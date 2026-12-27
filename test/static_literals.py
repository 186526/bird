#!/usr/bin/env python3
"""Exercise equal and distinct adjacent static attribute bodies across reloads."""
from pathlib import Path
from tempfile import TemporaryDirectory

from compiler import check, start, stop, wait_ready


def write_config(config, changed):
    routes = []
    for index in range(1024):
        number = 64512 + index // 8 + (changed and index == 511)
        routes.append(f"route 10.0.{index // 256}.{index % 256}/32 blackhole {{ "
                      f"bgp_path.prepend({number}); bgp_community.add(({number}, 7)); }};")
    config.write_text("""router id 192.0.2.1; protocol device {}
template static origins {
  ipv4;
  route 192.0.2.0/24 blackhole;
  route 198.51.100.0/24 recursive 192.0.2.1;
  route 203.0.113.0/24 via 192.0.2.2 via 192.0.2.3;
}
protocol static inherited from origins {}
protocol static input1 { ipv4;
""" +
                      "\n".join(routes) + "\n}")


def verify(command, changed):
    template = command("show static inherited")
    for text in ("192.0.2.0/24", "recursive 192.0.2.1", "via 192.0.2.2", "via 192.0.2.3"):
        check(text in template, template)
    for index in (0, 7, 8, 510, 511, 512, 1023):
        response = command(f"show route 10.0.{index // 256}.{index % 256}/32 all")
        number = 64512 + index // 8 + (changed and index == 511)
        check(f"BGP.as_path: {number}" in response and f"({number},7)" in response, response)


if __name__ == "__main__":
    with TemporaryDirectory() as directory:
        tmp = Path(directory)
        config = tmp / "bird.conf"
        write_config(config, False)
        proc, command = start(Path.cwd(), tmp, tmp / "cache", config)
        try:
            wait_ready(proc, tmp / "ctl")
            verify(command, False)
            write_config(config, True)
            check("Reconfigured" in command("configure"), "reload failed")
            verify(command, True)
        finally:
            stop(proc)
