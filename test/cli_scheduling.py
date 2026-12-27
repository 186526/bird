#!/usr/bin/env python3
"""Exercise CLI scheduling over a real UNIX control socket.

The test starts a real daemon and checks:
- a burst of simultaneous connections is accepted in bounded loop time;
- a half-closed client still gets every complete command answered;
- a command longer than the receive buffer is discarded up to the newline,
  reported once in total, and the session stays usable;
- a client that stops reading is disconnected after the write timeout while
  the daemon keeps serving other sessions.
"""
import argparse
import os
from pathlib import Path
import re
import select
import socket
import subprocess
import tempfile
import time

BURST = 96
WRITE_TIMEOUT = 10
ROUTE_COUNT = 20000
GREETING = b"BIRD "
COMMAND_TIMEOUT = 5


def configuration():
    routes = "\n".join(f"route 10.{pos >> 8}.{pos & 255}.0/24 blackhole;"
                       for pos in range(ROUTE_COUNT))
    return f"""
log stderr all;
router id 192.0.2.1;
protocol device {{}}
protocol static source1 {{ ipv4; {routes} }}
"""


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def connect(control):
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(COMMAND_TIMEOUT)
    sock.connect(control)
    return sock


def receive(sock):
    ready, _, _ = select.select([sock], [], [], COMMAND_TIMEOUT)
    check(ready, "reply timed out")
    block = sock.recv(65536)
    check(block, "unexpected EOF")
    return block


def read_greeting(sock):
    data = b""
    while b"\n" not in data:
        data += receive(sock)
    check(GREETING in data, data.decode(errors="replace"))


def read_reply(sock):
    data = b""
    while not re.search(rb"(?m)^\d{4} [^\n]*\n\Z", data):
        data += receive(sock)
    return data


def run_command(control, command):
    with connect(control) as sock:
        read_greeting(sock)
        sock.sendall(command)
        return read_reply(sock)


def read_reply_has_status(sock):
    data = read_reply(sock)
    check(b"Daemon is up and running" in data, data.decode(errors="replace"))
    return data


def wait_ready(proc, control):
    for _ in range(500):
        check(proc.poll() is None, "daemon exited before startup")
        if Path(control).is_socket():
            try:
                check(b"Daemon is up and running" in run_command(control, b"show status\n"), "status failed")
                return
            except OSError:
                pass
        time.sleep(.02)
    raise RuntimeError("daemon did not start")


def close_burst(control):
    socks = [connect(control) for _ in range(BURST)]
    try:
        for sock in socks:
            read_greeting(sock)
    finally:
        for sock in socks:
            sock.close()
    check(b"Daemon is up and running" in run_command(control, b"show status\n"), "status failed")


def half_close(control):
    with connect(control) as sock:
        read_greeting(sock)
        sock.sendall(b"show status\n")
        sock.shutdown(socket.SHUT_WR)
        read_reply_has_status(sock)
        check(sock.recv(1) == b"", "finished session was not closed")


def oversized(control):
    line = b"show " + b"status " * 600
    check(len(line) > 4096, "oversized line is too short")
    with connect(control) as sock:
        read_greeting(sock)
        sock.sendall(line + b"\n")
        reply = read_reply(sock)
        check(b"Command too long" in reply, reply.decode(errors="replace"))
        sock.sendall(b"show status\n")
        data = read_reply_has_status(sock)
        check(b"Command too long" not in data, data.decode(errors="replace"))


def stalled_reader(control):
    with connect(control) as sock:
        read_greeting(sock)
        sock.sendall(b"show route table master4 all\n")
        poller = select.poll()
        poller.register(sock, select.POLLHUP)
        check(not poller.poll((WRITE_TIMEOUT - 1) * 1000), "premature timeout")
        check(b"Daemon is up" in run_command(control, b"show status\n"), "daemon stalled")
        check(poller.poll(4000), "write timeout did not close stalled client")


def start_daemon(root, tmp):
    config = tmp / "bird.conf"
    config.write_text(configuration())
    control = str(tmp / "ctl")
    proc = subprocess.Popen([root / "bird", "-fc", config, "-s", control,
                             "-P", tmp / "pid"], env=dict(os.environ))
    return proc, control


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--build", type=Path, default=Path.cwd())
    args = parser.parse_args()
    root = args.build.resolve()
    with tempfile.TemporaryDirectory(prefix="bird-cli-") as tmp:
        proc, control = start_daemon(root, Path(tmp))
        try:
            wait_ready(proc, control)
            close_burst(control)
            half_close(control)
            oversized(control)
            stalled_reader(control)
            print("cli scheduling passed", flush=True)
        finally:
            if proc.poll() is None:
                proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
                raise


if __name__ == "__main__":
    main()
