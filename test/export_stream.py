#!/usr/bin/env python3
"""Exercise MRT dump continuation across multipath, empty and blocked steps."""
import argparse
from collections import Counter
import os
from pathlib import Path
from select import select
import struct
import subprocess
import tempfile
import time

from compiler import check, start, stop, wait_ready


def configuration():
    paths = "\n".join(
        f"protocol static path{index} {{ ipv4; route 10.0.0.0/24 blackhole; }}"
        for index in range(600))
    routes = "\n".join(
        f"route 10.1.{index // 256}.{index % 256}/32 blackhole;"
        for index in range(5000))
    return f"""
router id 192.0.2.1;
protocol device {{}}
{paths}
protocol static source1 {{ ipv4; {routes} }}
protocol static source6 {{
  ipv6;
  route ::/0 blackhole;
  route 2001:db8:abcd:9000::/53 blackhole;
  route 2001:db8::1234/128 blackhole;
}}
"""


def records(payload, rib_type=2):
    pos = 0
    sequence = 0
    result = Counter()
    while pos < len(payload):
        _, kind, subtype, length = struct.unpack_from("!IHHI", payload, pos)
        end = pos + 12 + length
        check(kind == 13 and end <= len(payload), "invalid MRT record")
        if not pos:
            check(subtype == 1, "missing peer index")
        else:
            check(subtype == rib_type, f"unexpected subtype {subtype}")
            number, plen = struct.unpack_from("!IB", payload, pos + 12)
            check(number == sequence, "RIB records reordered")
            sequence += 1
            offset = pos + 17 + (plen + 7) // 8
            count, = struct.unpack_from("!H", payload, offset)
            check(count and end == offset + 2 + 8 * count, "truncated route")
            result[payload[pos + 17:offset]] += count
        pos = end
    return result


def slow_reader(build, directory, command):
    fifo = directory / "slow"
    os.mkfifo(fifo)
    descriptor = os.open(fifo, os.O_RDONLY | os.O_NONBLOCK)
    args = [build / "birdc", "-s", directory / "ctl", f'mrt dump table master4 to "{fifo}"']
    client = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        check(select([descriptor], [], [], 5)[0], "empty pipe")
        time.sleep(.15)
        check(client.poll() is None, "dump stopped while the reader was paused")
        check("Router ID" in command("show status"), "CLI stalled")
        result = bytearray()
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            check(select([descriptor], [], [], 2)[0], "no pipe progress")
            data = os.read(descriptor, 65536)
            if not data:
                break
            result.extend(data)
        reply, _ = client.communicate(timeout=3)
        check(client.returncode == 0, reply)
        return bytes(result)
    finally:
        os.close(descriptor)
        if client.poll() is None:
            client.kill()
            client.wait(timeout=3)


def exercise(build, directory):
    config = directory / "bird.conf"
    config.write_text(configuration())
    proc, command = start(build, directory, directory / "cache", config)
    try:
        wait_ready(proc, directory / "ctl")
        for _ in range(100):
            if "5600" in command("show route count"):
                break
            time.sleep(.02)
        complete = directory / "all"
        command(f'mrt dump table master4 to "{complete}"')
        routes = records(complete.read_bytes())
        check(routes[bytes([10, 0, 0])] == 600, "incorrect path count")
        check(len(routes) == 5001 and sum(routes.values()) == 5600, "incorrect route count")
        filtered = directory / "filtered"
        command(f'mrt dump table master4 to "{filtered}" where net.len = 24')
        check(records(filtered.read_bytes()) == {bytes([10, 0, 0]): 600}, "filtered dump")
        check(records(slow_reader(build, directory, command)) == routes, "short write lost data")
        ipv6 = directory / "ipv6"
        command(f'mrt dump table master6 to "{ipv6}"')
        expected = {b"": 1, bytes.fromhex("20010db8abcd90"): 1,
                    bytes.fromhex("20010db8000000000000000000001234"): 1}
        check(records(ipv6.read_bytes(), 4) == expected, "IPv6 prefix encoding")
    finally:
        stop(proc)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--build", type=Path, default=Path.cwd())
    with tempfile.TemporaryDirectory() as tmp:
        exercise(parser.parse_args().build.resolve(), Path(tmp))
    print("MRT streamed export passed")
