#!/usr/bin/env python3
"""Exercise RTR prefix validation and ordered completion over loopback TCP."""

import argparse
from pathlib import Path
import re
import socket
import struct
import subprocess
import tempfile
import time

from cli_scheduling import check, run_command, wait_ready


SESSION = 17


def packet(kind, field=SESSION, body=b""):
    return struct.pack("!BBHI", 1, kind, field, len(body) + 8) + body


def records(count, add=True):
    for index in range(count):
        yield packet(4, 0, struct.pack("!BBBBII", add, 24, 28, 0, 0x0A000000 + index * 256, 65001))
        yield packet(6, 0, struct.pack("!BBBBIIIII", add, 64, 96, 0,
                                       0x20010DB8, index, 0, 0, 65002))


def end(serial):
    return packet(7, SESSION, struct.pack("!IIII", serial, 3600, 60, 7200))


def read_exact(connection, count):
    data = bytearray()
    while len(data) < count:
        chunk = connection.recv(count - len(data))
        check(chunk, f"connection closed after {len(data)} of {count} bytes")
        data.extend(chunk)
    return data


def expect(connection, expected):
    data = read_exact(connection, len(expected))
    check(data == expected, f"expected {expected.hex()}, received {data.hex()}")


def count_routes(control, table):
    reply = run_command(control, f"show route count table {table}\n".encode())
    match = re.search(rb"(\d+) of \d+ routes for", reply)
    check(match, repr(reply))
    return int(match[1])


def wait_serial(control, serial, count):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        state = run_command(control, b"show protocols all cache\n")
        if re.search(rb"Serial number:\s+%d\b" % serial, state) and b"Established" in state:
            counts = [count_routes(control, table) for table in ("r4", "r6")]
            check(counts == [count, count], f"serial {serial}, received {counts}")
            return
        time.sleep(0.02)
    raise RuntimeError(f"serial {serial} not received: {state!r}")


def accept_cache(server):
    connection, _ = server.accept()
    connection.settimeout(5)
    return connection


def exercise(server, control):
    with accept_cache(server) as connection:
        expect(connection, packet(2, 0))
        # Split a prefix across receives, then fit End of Data behind a full batch.
        feed = packet(3) + b"".join(records(2048)) + end(1)
        connection.sendall(feed[:19])
        time.sleep(0.02)
        connection.sendall(feed[19:])
        wait_serial(control, 1, 2048)
        connection.sendall(packet(0, SESSION, struct.pack("!I", 2)))
        expect(connection, packet(1, SESSION, struct.pack("!I", 1)))
        changes = b"".join(records(512, False)) + b"".join(records(256))
        connection.sendall(packet(3) + changes + end(2))
        wait_serial(control, 2, 1792)

        connection.sendall(packet(0, SESSION, struct.pack("!I", 3)))
        expect(connection, packet(1, SESSION, struct.pack("!I", 2)))
        connection.sendall(packet(3) + b"".join(records(1024, False)))
        run_command(control, b"restart cache\n")

    with accept_cache(server) as connection:
        expect(connection, packet(2, 0))
        connection.sendall(packet(3) + b"".join(records(64)) + end(4))
        wait_serial(control, 4, 64)
        connection.sendall(packet(0, SESSION, struct.pack("!I", 5)))
        expect(connection, packet(1, SESSION, struct.pack("!I", 4)))
        bad = packet(4, 0, struct.pack("!BBBBII", 1, 24, 23, 0, 0xC0000200, 65001))
        connection.sendall(packet(3) + b"".join(records(64, False)) + bad + b"".join(records(8)) + end(5))
        error = read_exact(connection, 32)
        check(error[:4] == b"\x01\x0a\x00\x00" and error[12:] == bad, repr(error))


def run(build, folder, server):
    config = folder / "rtr.conf"
    control = str(folder / "ctl")
    config.write_text(f"""
log stderr all;
router id 192.0.2.1;
roa4 table r4;
roa6 table r6;
protocol rpki cache {{
  debug {{ events }};
  roa4 {{ table r4; }};
  roa6 {{ table r6; }};
  remote 127.0.0.1 port {server.getsockname()[1]};
  max version 1;
}}
""")
    with (folder / "stderr").open("wb") as log:
        daemon = subprocess.Popen([build / "bird", "-fc", config, "-s", control,
                                   "-P", folder / "pid"], stderr=log)
        try:
            wait_ready(daemon, control)
            exercise(server, control)
        finally:
            daemon.terminate()
            try:
                daemon.wait(timeout=5)
            except subprocess.TimeoutExpired:
                daemon.kill()
                daemon.wait(timeout=5)
                raise
    check(daemon.returncode == 0, f"daemon exited with {daemon.returncode}")
    flags = (build / "obj/sysdep/autoconf.h").read_text()
    workers = "#define CONFIG_AUX_WORKERS 1" in flags
    queued = "prefixes for validation" in (folder / "stderr").read_text()
    check(queued == workers, f"expected workers={workers}, queued={queued}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--build", type=Path, default=Path.cwd())
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="bird-rtr-") as directory, socket.socket() as server:
        server.settimeout(5)
        server.bind(("127.0.0.1", 0))
        server.listen()
        run(args.build.resolve(), Path(directory), server)
    print("RTR validation passed")


if __name__ == "__main__":
    main()
