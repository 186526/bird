"""Verify route headers across output blocks, command continuations and sessions."""
from pathlib import Path
from tempfile import TemporaryDirectory
from time import sleep

from cache_gc import expect
from cli_scheduling import connect, read_greeting, read_reply
from compiler import check, start, stop, wait_ready


NETWORKS = [f"10.{index // 256}.{index % 256}.0/24" for index in range(513)]


def configuration():
    routes = "\n".join(f"route {network} blackhole" +
                       (" { igp_metric = 42; };" if index % 17 == 0 else ";")
                       for index, network in enumerate(NETWORKS))
    return f"""
router id 192.0.2.1;
timeformat route "configured";
protocol device {{}}
protocol static origins {{ ipv4; {routes} }}
protocol static newer {{ disabled; ipv4; route 192.0.2.0/24 unreachable; }}
protocol static v6best {{ ipv6; route 2001:db8:ffff:1234:abcd::/80 unreachable; }}
protocol static v6backup {{
    ipv6 {{ preference 100; }};
    route 2001:db8:ffff:1234:abcd::/80 blackhole;
}}
"""


def exchange(sock, command):
    sock.sendall(command + b"\n")
    reply = read_reply(sock)
    check(reply.endswith(b"0000 \n"), reply[-128:])
    return reply[:-6]


def verify_rows(sock, timestamp):
    header, *rows = exchange(sock, b"show route table master4").splitlines()
    check(header == b"1007-Table master4:", header)
    expected = [f" {network:<20} blackhole [origins {timestamp}] * (200{'/42' if index % 17 == 0 else ''})".encode()
                for index, network in enumerate(NETWORKS)]
    check(sorted(rows) == sorted(expected), (len(rows), rows[:2]))
    ipv6 = exchange(sock, b"show route table master6")
    expected = (f"1007-Table master6:\n"
                f" 2001:db8:ffff:1234:abcd::/80 unreachable [v6best {timestamp}] * (200)\n"
                f" {'':<20} blackhole [v6backup {timestamp}] (100)\n")
    check(ipv6 == expected.encode(), ipv6)


def exercise(home):
    config = home / "bird.conf"
    config.write_text(configuration())
    process, query = start(Path.cwd(), home, home / "cache", config)
    try:
        control = home / "ctl"
        wait_ready(process, control)
        expect(query, "show route table master4 count", r"\b513 of 513 routes")
        with connect(str(control)) as sock:
            read_greeting(sock)
            verify_rows(sock, "configured")
            exchange(sock, b'timeformat "session"')
            verify_rows(sock, "session")
        with connect(str(control)) as sock:
            read_greeting(sock)
            verify_rows(sock, "configured")
            sleep(1.1)
            query("enable newer")
            expect(query, "show route table master4 count", r"\b514 of 514 routes")
            exchange(sock, b'timeformat "recent" 1 "earlier"')
            reply = exchange(sock, b"show route table master4")
            check(reply.count(b"[origins earlier]") == len(NETWORKS), reply[:100])
            check(reply.count(b"[newer recent]") == 1, reply[:100])
    finally:
        stop(process)


if __name__ == "__main__":
    with TemporaryDirectory() as folder:
        exercise(Path(folder))
