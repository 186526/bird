#!/usr/bin/env python3
"""Verify bgp_sessions with active BGP peers. Run separately from timed samples.

--out saves per-peer UPDATE counts, time of last UPDATE relative to each
command and a digest over (NLRI, complete attributes), independent of grouping.
Use --compare with an original BIRD report to check all attributes across runs.
"""
import argparse
from contextlib import ExitStack
from hashlib import sha256
import json
import re
from pathlib import Path
import selectors
import socket
import struct
import subprocess
import sys
import time

import differential as wire


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def arguments():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suite", type=Path, default=wire.DEFAULT_REPLAY)
    parser.add_argument("--new", type=Path, required=True)
    parser.add_argument("--bird3", action="store_true")
    parser.add_argument("--sessions", type=int, default=300)
    parser.add_argument("--routes", type=int, default=5000)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    if not 1 <= args.sessions < 63750 or args.routes < 1:
        parser.error("expected 1..63749 sessions and a positive route count")
    return args


class ClientAddresses:
    """Give the replay lab the active clients' addresses from bgp_sessions."""
    ipv6 = False

    def __init__(self, suite, sessions, server):
        self.server = server
        self.suite = suite
        self.sessions = sessions

    def address(self, index):
        return self.suite.client(index - 1) if index else "10.0.0.1"


def customer(index):
    return f"101.{index >> 8}.{index & 255}.0/24"


def open_session(peer, index, replay):
    asn = index + 1
    caps = bytes.fromhex("01040001000102004600") + struct.pack("!BBI", 65, 4, asn)
    body = struct.pack("!BHHIBBB", 4, asn, 240, 0x0a000100, len(caps) + 2, 2, len(caps))
    peer.sendall(replay.message(wire.OPEN, body + caps) + replay.message(wire.KEEPALIVE))


def announce_customer(peer, index, replay):
    asn = index + 1
    attrs = replay.attribute(1, 0x40, b"\0") + replay.attribute(2, 0x40, struct.pack("!BBI", 2, 1, asn))
    hop = socket.inet_aton(peer.getsockname()[0])
    peer.sendall(replay.Family(False).announce(attrs, hop, replay.nlri(customer(index))))


def link_neighbors(clients, server):
    """Both veth ends exist only inside the network namespaces of this lab."""
    interface = json.loads(subprocess.check_output(
        ["ip", "-j", "link", "show", "dev", "clients"], timeout=5))[0]
    target = json.loads(server.ip("-j", "link", "show", "dev", "server"))[0]
    # A route server sees hundreds of addresses on one veth. Don't make
    # TCP connection setup depend on kernel ARP cache pressure.
    subprocess.run(["ip", "neigh", "replace", clients.address(0), "lladdr",
                    target["address"], "nud", "permanent", "dev", "clients"],
                   check=True, timeout=5)
    lines = (f'neigh replace {clients.address(index)} lladdr {interface["address"]} '
             'nud permanent dev server\n' for index in range(1, clients.sessions + 1))
    subprocess.run(["ip", "-n", server.ns, "-batch", "-"], input="".join(lines),
                   text=True, check=True, timeout=15)


def connect_peer(source, server):
    target = ("10.0.0.1", 179)
    try:
        return socket.create_connection(target, 10, (source, 0))
    except TimeoutError:
        if server.proc.poll() is not None:
            raise
        print(f"{source}: TCP connect timed out before OPEN, retrying once", file=sys.stderr)
    try:
        return socket.create_connection(target, 10, (source, 0))
    except TimeoutError as error:
        neighbor = server.ip("neigh", "show", source, "dev", "server")
        raise TimeoutError(f"TCP connect from {source} failed, neighbor={neighbor}") from error


def connect_all(stack, selector, clients, replay):
    server = clients.server
    for index in range(clients.sessions):
        source = clients.address(index + 1)
        peer = stack.enter_context(connect_peer(source, server))
        open_session(peer, index, replay)
        selector.register(peer, selectors.EVENT_READ, index)
        # Stay below the reference daemon's eight pending accepts. The
        # connection setup is outside all measured UPDATE intervals.
        if (index + 1) % 6 == 0 or index + 1 == clients.sessions:
            server.lab.wait(lambda: server.show("show protocols").count("Established") == index + 1,
                            15, f"establish through peer {index}")


def receive(selector, begin):
    """Drain all peers before decoding so Python parsing doesn't slow the wire."""
    chunks = [[] for _ in selector.get_map()]
    deadline = begin + 90
    idle = time.monotonic()
    while time.monotonic() < deadline:
        for key, _ in selector.select(0.1):
            data = key.fileobj.recv(262144)
            idle = time.monotonic()
            require(data, f"peer {key.data} disconnected")
            chunks[key.data].append((idle - begin, data))
        if time.monotonic() - idle > 0.75 and all(chunks):
            return chunks
    raise TimeoutError(f"missing traffic or no idle interval for {len(chunks)} peers")


def prefixes(data):
    """The suite uses IPv4 unicast, no ADD-PATH, canonical wire prefixes."""
    pos = 0
    while pos < len(data):
        bits = data[pos]
        end = pos + 1 + (bits + 7) // 8
        require(bits <= 32 and end <= len(data), "invalid IPv4 prefix")
        yield data[pos:end]
        pos = end


def unpack_update(body, withdraw):
    require(len(body) >= 4, "incomplete UPDATE")
    split = 2 + int.from_bytes(body[:2], "big")
    end = split + 2 + int.from_bytes(body[split:split+2], "big")
    require(end <= len(body), "incomplete attributes")
    if withdraw:
        require(end == len(body) and end == split + 2, "unexpected advertisement")
        return prefixes(body[2:split]), b""
    require(split == 2, "unexpected withdrawal")
    attrs = body[split+2:end]
    if end < len(body):
        codes = {code for _, code, _ in wire.attributes(attrs, "session_check")}
        require({1, 2, 3} <= codes and not {14, 15} & codes, "missing or unexpected attributes")
    return prefixes(body[end:]), attrs


def decode(chunks, phase):
    data = b"".join(chunk for _, chunk in chunks)
    received = iter(chunks)
    elapsed, chunk = next(received, (None, b""))
    boundary = len(chunk)
    updates = pos = 0
    routes, markers = {}, []
    last = None
    while pos < len(data):
        require(data[pos:pos+16] == b"\xff" * 16 and pos + 19 <= len(data), "invalid header")
        size, kind = struct.unpack_from("!HB", data, pos + 16)
        require(19 <= size <= 4096 and pos + size <= len(data), "invalid frame length")
        body = data[pos+19:pos+size]
        pos += size
        while pos > boundary:
            elapsed, chunk = next(received, (None, b""))
            boundary += len(chunk)
        if kind == wire.UPDATE:
            updates += 1
            last = elapsed
            nets, attrs = unpack_update(body, phase == "withdraw")
            for net in nets:
                if net in routes:
                    raise ValueError(f"duplicate prefix {net.hex()}")
                routes[net] = attrs
        elif kind == 5:
            require(len(body) == 4 and body[:2] == b"\0\1" and body[3] == 1, "invalid refresh")
            markers.append((body[2], updates))
        elif kind != wire.KEEPALIVE and not (phase == "start" and kind == wire.OPEN):
            raise ValueError(f"unexpected BGP type {kind}, body={body.hex()[:80]}")
    expected = [(1, 0), (2, updates)] if phase == "refresh" else []
    require(markers == expected, f"invalid markers {markers}")
    require(updates == 0 or routes or phase == "start", "empty phase")
    return routes, dict(updates=updates, prefixes=len(routes), last_update_s=last,
                        bytes_received=len(data), refresh_markers=markers)


def digest(routes):
    checksum = sha256()
    for net, attrs in sorted(routes.items()):
        checksum.update(net)
        checksum.update(len(attrs).to_bytes(2, "big"))
        checksum.update(attrs)
    return checksum.hexdigest()


class Checker:
    def __init__(self, replay, args, nets):
        self.static = set(map(replay.nlri, nets))
        self.clients = [replay.nlri(customer(index)) for index in range(args.sessions)]
        require(self.static.isdisjoint(self.clients), "overlap of static and client prefixes")
        self.start = []
        self.sent = []
        self.reference = None
        if args.compare:
            reference = json.loads(args.compare.read_text())
            require((reference["sessions"], reference["routes"]) == (args.sessions, args.routes),
                    "session or route count differs from reference")
            self.reference = reference["phases"]

    def peer(self, index, phase, chunks):
        routes, stats = decode(chunks, phase)
        if phase == "start":
            require(routes.keys() == set(self.clients) - {self.clients[index]}, "client routes differ")
            self.start.append(routes)
        elif phase == "refresh":
            static = {net: attrs for net, attrs in routes.items() if net in self.static}
            rest = {net: attrs for net, attrs in routes.items() if net not in self.static}
            require(rest == self.start[index], "client routes or attributes changed")
            require(digest(static) == self.sent[index], "static routes or attributes changed")
        else:
            require(routes.keys() == self.static, "wrong static prefixes")
            if phase == "announce":
                self.sent.append(digest(routes))
                require(self.sent[index] == self.sent[0], "static export differs across peers")
        stats["sha256"] = self.sent[index] if phase == "announce" else digest(routes)
        if self.reference is not None:
            expected = self.reference[phase][index]
            require(stats["sha256"] == expected["sha256"], "attributes or prefixes differ from reference")
        return dict(peer=index, **stats)

    def phase(self, phase, chunks):
        rows = []
        for index, peer in enumerate(chunks):
            try:
                rows.append(self.peer(index, phase, peer))
            except (ValueError, wire.Difference) as error:
                raise ValueError(f"{phase}, peer {index}: {error}") from error
        return rows


def exercise(args, server, suite, replay):
    nets = suite.networks(args.routes)
    checker = Checker(replay, args, nets)
    clients = ClientAddresses(suite, args.sessions, server)
    replay.lab_link(server, clients, args.sessions)
    link_neighbors(clients, server)
    server.start("new", suite.server_config(args.sessions, nets))

    def ready():
        status = server.show("show protocols")
        return status.count("Passive") + status.count("Active") == args.sessions

    server.lab.wait(ready, 20, "passive sessions")
    refresh = "reload filters out all" if args.bird3 else "reload out all"
    commands = {"announce": "enable own", "refresh": refresh, "withdraw": "disable own"}
    with ExitStack() as stack:
        selector = stack.enter_context(selectors.DefaultSelector())
        connect_all(stack, selector, clients, replay)
        begin = time.monotonic()
        # Let each peer finish its initial table feed before any customer
        # announcement. Otherwise a concurrent feed may repeat advertisements.
        for handshake in receive(selector, begin):
            routes, _ = decode(handshake, "start")
            require(not routes, "unexpected customer route before announcements")
        begin = time.monotonic()
        for key in selector.get_map().values():
            announce_customer(key.fileobj, key.data, replay)
        customer_updates = receive(selector, begin) if args.sessions > 1 else [[]]
        phases = {"start": checker.phase("start", customer_updates)}
        for phase, command in commands.items():
            begin = time.monotonic()
            reply = server.cli(command)
            require(reply and max(code for code, _ in reply) < 8000, f"{command}: {reply[:4]}")
            phases[phase] = checker.phase(phase, receive(selector, begin))
        require(server.show("show protocols").count("Established") == args.sessions, "lost sessions")
        info = server.show("show protocols all")
        matches = re.findall(r"Export reuse:\s+(\d+)/(\d+) hits, (\d+) bytes", info)
        reuse = [dict(hits=int(hits), lookups=int(total), bytes=int(size))
                 for hits, total, size in matches]
    return phases, reuse


def check_stderr(stderr):
    if not stderr.exists():
        return
    diagnostics = stderr.read_text(errors="replace")
    issue = re.search(r"(?:Address|Leak|Memory|Thread|UndefinedBehavior)Sanitizer|runtime error:", diagnostics)
    if issue:
        start = diagnostics.rfind("\n", 0, issue.start()) + 1
        raise RuntimeError(f"daemon sanitizer report:\n{diagnostics[start:start + 4096]}")


def main():
    args = arguments()
    sys.path.insert(0, str(args.suite.resolve()))
    import bgp_sessions
    import bgp_replay
    import netlab

    netlab.enter_namespace()
    with ExitStack() as cleanup:
        lab = netlab.Lab({"new": str(args.new.resolve())})
        server = lab.node("dut")
        cleanup.callback(check_stderr, Path(server.path("stderr")))
        cleanup.callback(lab.close)
        phases, reuse = exercise(args, server, bgp_sessions, bgp_replay)
    report = dict(binary=str(args.new), sessions=args.sessions, routes=args.routes, phases=phases, reuse=reuse)
    args.out.parent.mkdir(exist_ok=True, parents=True)
    args.out.write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
