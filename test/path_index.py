#!/usr/bin/env python3
"""Exercise both thresholds of the sorted path index with real protocols."""
import re
from pathlib import Path
from tempfile import TemporaryDirectory
import time

from compiler import check, start, stop, wait_ready


def config_text(count, generation):
    text = ["router id 192.0.2.1;", "ipv4 table paths sorted;", "protocol device {}"]
    for slot in range(count):
        preference = 1 + (slot * 73 + generation) % 256
        text.append(f"""protocol static source{slot} {{
            ipv4 {{ table paths; preference {preference}; }};
            route 203.0.113.0/24 blackhole;
        }}""")
    return "\n".join(text)


def verify(command, count, generation):
    expected = sorted(range(count), key=lambda slot: (slot * 73 + generation) % 256, reverse=True)
    for _ in range(150):
        response = command("show route table paths")
        order = [int(value) for value in re.findall(r"\[source(\d+) ", response)]
        if order == expected:
            return
        time.sleep(.02)
    raise RuntimeError((order, expected, response[:180]))


def main(tmp):
    config = tmp / "bird.conf"
    config.write_text(config_text(256, 0))
    proc, command = start(Path.cwd(), tmp, tmp / "cache", config)
    try:
        wait_ready(proc, tmp / "ctl")
        verify(command, 256, 0)
        for generation, count in enumerate((190, 63, 129, 256, 1), 1):
            config.write_text(config_text(count, generation))
            response = command("configure")
            check("Reconfigur" in response, response)
            verify(command, count, generation)
    finally:
        stop(proc)


if __name__ == "__main__":
    with TemporaryDirectory() as directory:
        main(Path(directory))
