#!/usr/bin/env python3
"""Exercise both thresholds of the sorted path index with real protocols."""
import re
from pathlib import Path
from socket import MSG_PEEK
from tempfile import TemporaryDirectory
import time

from compiler import check, start, stop, wait_ready
from cli_scheduling import connect, read_greeting, read_reply, run_command


def config_text(count, generation):
    text = ["router id 192.0.2.1;", "ipv4 table paths sorted;", "protocol device {}"]
    # One page of verbose output should fill the control socket before the next page.
    attrs = "".join(f"bgp_community.add((64512,{index}));" for index in range(150))
    text.append("filter large_attr { " + attrs + " accept; }")
    for slot in range(count):
        preference = 1 + (slot * 73 + generation) % 1024
        text.append(f"""protocol static source{slot} {{
            ipv4 {{ table paths; import filter large_attr; preference {preference}; }};
            route 203.0.113.0/24 blackhole;
        }}""")
    return "\n".join(text)


def verify(command, count, generation):
    expected = sorted(range(count), key=lambda slot: (slot * 73 + generation) % 1024, reverse=True)
    for _ in range(150):
        response = command("show route table paths")
        order = [int(value) for value in re.findall(r"\[source(\d+) ", response)]
        if order == expected:
            return order
        time.sleep(.02)
    raise RuntimeError((order, expected, response[:180]))


def verify_exact(control, command, expected):
    for target in ("203.0.113.0/24", "for 203.0.113.42"):
        query = f"show route {target} table paths".encode()
        response = run_command(control, query + b"\n")
        order = [int(value) for value in re.findall(rb"\[source(\d+) ", response)]
        check(order == expected, (query, order[:10], len(order)))
        check(response.count(b"203.0.113.0/24") == 1, "duplicate prefix at page break")
        check(response.endswith(b"0000 \n"), response[-100:])
        primary = run_command(control, query + b" primary\n")
        check(primary.count(b"blackhole") == 1, primary[:100])

        with connect(control) as reader:
            read_greeting(reader)
            reader.sendall(query + b" all\n")
            check(reader.recv(1, MSG_PEEK), "no output before reload")
            check("Reconfigured" in command("configure"), "reload during query failed")
            partial = read_reply(reader)
            check(partial.endswith(b"8004 Stopped due to reconfiguration\n"), partial[-100:])
            check(0 < partial.count(b"blackhole") <= 256, "single-prefix step exceeded 256 paths")
    for target in ("192.0.2.0/24", "for 192.0.2.1"):
        query = f"show route {target} table paths\n".encode()
        response = run_command(control, query)
        check(response == b"8001 Network not found\n", response)


def main(tmp):
    config = tmp / "bird.conf"
    config.write_text(config_text(600, 0))
    proc, command = start(Path.cwd(), tmp, tmp / "cache", config)
    try:
        wait_ready(proc, tmp / "ctl")
        verify_exact(str(tmp / "ctl"), command, verify(command, 600, 0))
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
