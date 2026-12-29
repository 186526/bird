#!/usr/bin/env python3
"""Replay the upstream BGP corpus, comparing UPDATE bytes or per-path events."""

import argparse
import hashlib
import importlib
import ipaddress
import json
import os
import re
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEFAULT_REPLAY = (HERE / "../../../BIRD2-Rust/tests/perf").resolve()
IPV4, IPV6 = (1, 1), (2, 1)
SUITES = {"ip4": IPV4, "ip6": IPV6}
SENDERS, RECEIVERS = 2, 1
PEERS = SENDERS + RECEIVERS
PHASES = ("feed", "change", "switch", "withdraw-1", "withdraw-2")
EXT_LEN = 0x10
OPEN, UPDATE, NOTIFICATION, KEEPALIVE = 1, 2, 3, 4
ADD_PATH = 69
META = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?(?: +[A-Z][A-Za-z0-9_]*){0,2} ")
CLOCK = re.compile(r"\b\d{1,2}:\d{2}:\d{2}(?:\.\d+)?\b")
STATUS = re.compile(r"^(\d{4})([- ])(.*)$")
START = 10
UP = 30
QUIET = 60
CLI = 120
STOP = 10


class Difference(Exception):
    """The outputs of the two programs are not the same."""

    def __init__(self, what, suite=None):
        super().__init__(what)
        self.suite = suite


def check(cond, what, **where):
    if not cond:
        raise Difference(what, **where)


def import_replay(replay):
    """`bgp_replay` and `netlab`, which find their neighbors next to themselves."""
    sys.path[:0] = [str(replay), str(replay.parent / "interop")]
    try:
        modules = importlib.import_module("bgp_replay"), importlib.import_module("netlab")
    finally:
        del sys.path[:2]
    return modules


def bounded(argv, timeout, **kw):
    """A subprocess which is killed when it exceeds its timeout."""
    kw.setdefault("stdin", subprocess.DEVNULL)
    return subprocess.run([str(a) for a in argv], timeout=timeout, **kw)


def identity(binary, timeout=STOP):
    """Version and digest of a program for the report; they are not compared."""
    try:
        r = bounded([binary, "--version"], timeout, capture_output=True, text=True, check=False)
        lines = (r.stdout + r.stderr).strip().splitlines()
    except (OSError, subprocess.TimeoutExpired):
        lines = []
    return {"version": lines[0] if lines else "", "sha256": hashlib.sha256(Path(binary).read_bytes()).hexdigest()}


# ---------------------------------------------------------------------------
# CLI output


class Reply:
    """Lines of one CLI reply, and the sections of a multipart one."""

    @staticmethod
    def read(reader):
        """(code, text) of every line until the final status line. A final status line
        keeps its code, so `show route all` cannot end in a line that looks like a route."""
        lines = []
        while True:
            raw = reader.readline()
            check(raw, "control connection closed")
            text = raw.decode(errors="replace").rstrip("\n")
            match = STATUS.match(text)
            if match:
                lines.append((int(match[1]), match[3]))
                if match[2] == " ":
                    return lines
            elif text:
                lines.append((None, text))

    @staticmethod
    def run(sock_path, command, timeout=CLI):
        """Every line of a reply, and its last section."""
        with socket.socket(socket.AF_UNIX) as client:
            client.settimeout(timeout)
            client.connect(str(sock_path))
            reader = client.makefile("rb")
            try:
                Reply.read(reader)
                client.sendall(command.encode() + b"\n")
                lines = Reply.read(reader)
            finally:
                reader.close()
        return lines, Reply.last_section(lines)

    @staticmethod
    def last_section(lines):
        """Lines of the last section of a reply; it ends with a final status line."""
        finished = [i for i, (code, _) in enumerate(lines) if code == 0]
        if len(finished) > 1:
            return lines[finished[-2] + 1:finished[-1] + 1]
        return lines


def route_key(text):
    """The network of a row of `show route all`, without the table and the source."""
    return text.split(" [", 1)[0].strip()


def split_routes(lines):
    """Networks of `show route all` in the order shown, each with its lines.

    The row of a network is followed by details in lines which start with tabs or with
    `via`, and by more rows of other paths of the same network. A new table, a blank
    line or a status line ends the network.
    """
    order, routes, current = [], {}, None
    for text in lines:
        key = route_key(text)
        if text == "" or text.startswith("Table "):
            current = None
        elif not text.startswith(("\t", "via ")) and " [" in text and " " in key:
            current = key
            if key not in routes:
                order.append(key)
            routes.setdefault(key, []).append(text)
        elif current is not None:
            routes[current].append(text)
    return {"order": order, "routes": routes}


# ---------------------------------------------------------------------------
# Captures


class Capture:
    """Files of one run, in memory and on disk."""

    def __init__(self, root, impl):
        self.root = root / impl
        self.root.mkdir(parents=True, exist_ok=True)
        self.files = {}

    def put(self, name, data):
        data = data.encode() if isinstance(data, str) else data
        self.files[name] = data
        target = self.root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)

    def read(self, name):
        check(name in self.files, f"{self.root / name}: not captured")
        return self.files[name]

    def hash(self, name):
        return hashlib.sha256(self.read(name)).hexdigest()

    def take(self, phase, conn):
        """A fixed point: the daemon is stopped after its last table change, the answer
        of `show route all` is read, then the messages which have arrived in the sockets
        of the neighbors, the socket states, the contents of its control connection and
        its log; the daemon is continued afterwards."""
        conn.freeze()
        try:
            routes = conn.show_all()
            self.put(f"show-route-all/{phase}.txt", "".join(
                self.answer(row) for row in routes if row[0] != 0))
            self.put(f"messages/{phase}.json", json.dumps({"reply": [[code, text] for code, text in routes]}))
            for member, neighbor in enumerate(conn.neighbors):
                self.put(f"received/{phase}/peer-{member}.bin", b"".join(neighbor.received))
            self.put(f"streams/{phase}.txt", conn.streams())
            self.put(f"control/{phase}.bin", conn.control_bytes(routes))
            self.put(f"logs/{phase}.log", conn.log())
        finally:
            conn.resume()

    @staticmethod
    def answer(line):
        code, text = line
        return (f"{code:04d} " if code == 0 else "") + text + "\n"


# ---------------------------------------------------------------------------
# UPDATE decoding


def prefix_text(family, data, pxlen):
    """IPv4 or IPv6 text of a prefix as `ipaddress` prints it; unused bits of the last
    octet are dropped."""
    width = 32 if family == IPV4 else 128
    check(pxlen <= width, f"prefix length {pxlen} for AFI {family[0]}")
    check(len(data) == (pxlen + 7) // 8, f"prefix of {pxlen} bits has {len(data)} octets")
    # The wire representation pads the low bits of the final octet.
    padding = len(data) * 8 - pxlen
    number = (int.from_bytes(data, "big") >> padding) << (width - pxlen)
    address = ipaddress.IPv4Address if family == IPV4 else ipaddress.IPv6Address
    return f"{address(number)}/{pxlen}"



def nlri(family, data, add_path, where):
    """(path id or None, network) of every prefix, in the order of the field."""
    entries, pos = [], 0
    while pos < len(data):
        path = None
        if add_path:
            check(pos + 4 <= len(data), f"{where}: short path id")
            path, pos = struct.unpack_from("!I", data, pos)[0], pos + 4
        check(pos < len(data), f"{where}: short NLRI")
        pxlen, pos = data[pos], pos + 1
        need = (pxlen + 7) // 8
        check(pos + need <= len(data), f"{where}: short prefix of {pxlen} bits")
        entries.append((path, f"{family[0]}/{family[1]} {prefix_text(family, data[pos:pos + need], pxlen)}"))
        pos += need
    return entries


def attributes(data, where):
    """(flags, code, data) of every attribute, in order."""
    out, pos = [], 0
    while pos < len(data):
        check(pos + 3 <= len(data), f"{where}: short attribute header")
        flags, code = data[pos], data[pos + 1]
        head = 4 if flags & EXT_LEN else 3
        check(pos + head <= len(data), f"{where}: short attribute {code}")
        size = int.from_bytes(data[pos + 2:pos + head], "big")
        check(pos + head + size <= len(data), f"{where}: truncated attribute {code}")
        out.append((flags, code, data[pos + head:pos + head + size]))
        pos += head + size
    return out


def family_of(part, where):
    """AFI and SAFI of the session which an MP attribute names."""
    check(len(part) >= 3, f"{where}: short MP attribute")
    return (struct.unpack_from("!H", part)[0], part[2])


def mp_part(code, data, add_path, family, where):
    """MP next hop and NLRI of MP_REACH (14) or MP_UNREACH (15)."""
    check(family_of(data, where) == family, f"{where}: MP attribute {code} of another AFI/SAFI")
    if code == 14:
        hop = data[3]
        check(len(data) >= 5 + hop, f"{where}: short MP_REACH next hop")
        return {"family": list(family), "next_hop": data[4:4 + hop].hex(),
                "nlri": nlri(family, data[5 + hop:], add_path, where)}
    return {"family": list(family), "next_hop": None, "nlri": nlri(family, data[3:], add_path, where)}


def update(body, add_path, family, where):
    """IPv4 and MP announcements and withdrawals of one UPDATE, and other attributes."""
    check(len(body) >= 4, f"{where}: short UPDATE")
    gone = struct.unpack_from("!H", body)[0]
    check(2 + gone + 2 <= len(body), f"{where}: {gone} withdrawn octets")
    size = struct.unpack_from("!H", body, 2 + gone)[0]
    start = 4 + gone
    check(start + size <= len(body), f"{where}: {size} attribute octets")
    rest = attributes(body[start:start + size], where)
    out = {"ipv4": {"announce": nlri(IPV4, body[start + size:], add_path, where),
                    "withdraw": nlri(IPV4, body[2:2 + gone], add_path, where)},
           "mp": {}, "attrs": [[flags, code, data.hex()] for flags, code, data in rest]}
    for flags, code, data in rest:
        direction = {14: "announce", 15: "withdraw"}.get(code)
        if direction:
            check(direction not in out["mp"], f"{where}: another MP attribute {code}")
            out["mp"][direction] = mp_part(code, data, add_path, family, where)
    return out


def messages(data, add_path, family, where):
    """(decoded messages, octets after the last complete message)."""
    updates, others, pos = [], [], 0
    while pos + 19 <= len(data):
        size, kind = struct.unpack_from("!HB", data, pos + 16)
        check(19 <= size and pos + size <= len(data), f"{where}: message of {size} octets at {pos}/{len(data)}")
        if kind == UPDATE:
            updates.append(update(data[pos + 19:pos + size], add_path, family, f"{where} UPDATE {len(updates)}"))
        else:
            check(kind in (OPEN, NOTIFICATION, KEEPALIVE), f"{where}: message type {kind}")
            others.append([kind, size])
        pos += size
    return {"updates": updates, "others": others}, len(data) - pos


def decodable(data, suite, add_path):
    """The decoded messages, when the stream ends at a message boundary."""
    try:
        out, rest = messages(data, add_path, SUITES[suite], suite)
    except (Difference, struct.error, IndexError):
        return None
    return out if rest == 0 else None


def read_updates(capture, suite, phase, peer):
    """Decoded messages of one peer and whether their NLRI has path ids. The layout
    decides; a stream which reads both ways is reported as ambiguous."""
    data = capture.read(f"received/{phase}/peer-{peer}.bin")
    plain, with_path = decodable(data, suite, False), decodable(data, suite, True)
    check(plain is not None or with_path is not None, f"peer {peer} in {phase}: received bytes decode as no BGP message")
    check(plain is None or with_path is None or plain["updates"] == with_path["updates"],
          f"peer {peer} in {phase}: path ids are ambiguous")
    return (plain, False) if plain is not None else (with_path, True)


def fold(field):
    """One row per network, with its last path ID, in the order of first appearance."""
    order, last = [], {}
    for path, network in field:
        if network not in last:
            order.append(network)
        last[network] = path
    return [{"network": n, "path": last[n]} for n in order]


def canonical(kind):
    updates = []
    for update in kind["updates"]:
        ip = {key: fold(value) for key, value in update["ipv4"].items()}
        mp = {key: {**value, "nlri": fold(value["nlri"])} for key, value in update["mp"].items()}
        updates.append({"attrs": update["attrs"], "ipv4": ip, "mp": mp})
    return {"updates": updates, "others": kind["others"]}


def path_events(kind):
    """Keep every event of each path, independent of grouping into messages."""
    paths = {}
    for update in kind["updates"]:
        attrs = [item for item in update["attrs"] if item[1] not in (14, 15)]
        for direction in ("withdraw", "announce"):
            mp = update["mp"].get(direction, {})
            for path in update["ipv4"][direction] + mp.get("nlri", []):
                paths.setdefault(path, []).append((direction, mp.get("next_hop"),
                                                  attrs if direction == "announce" else []))
    return paths


def lines_without_meta(text):
    return [CLOCK.sub("<time>", META.sub("", line)) for line in text.splitlines() if line.strip()]


# ---------------------------------------------------------------------------
# Runs


class Connection:
    def __init__(self, bgp_replay, netlab, binary, impl, family, config):
        self.bgp_replay, self.impl = bgp_replay, impl
        self.lab = netlab.Lab({impl: str(Path(binary).resolve())})
        self.neighbors = []
        try:
            self.dut = self.lab.node("dut")
            self.socket_path = self.dut.path("ctl")
            bgp_replay.lab_link(self.dut, family, PEERS)
            for number in range(1, PEERS + 1):
                self.neighbors.append(bgp_replay.Neighbor(family, number))
            self.dut.start(impl, config)
            for number in range(1, PEERS + 1):
                self.lab.wait_up(self.dut, f"n{number}", "Established", timeout=UP)
        except BaseException:
            self.close()
            raise

    def log(self):
        return Path(self.dut.path("bird.log")).read_bytes()

    def streams(self):
        return bounded(["ss", "-nt"], STOP, capture_output=True, check=True).stdout

    def show_all(self):
        return self.snapshot

    def freeze(self):
        deadline = time.monotonic() + QUIET
        previous = None
        while time.monotonic() < deadline:
            time.sleep(.25)
            reply = Reply.run(self.socket_path, "show route count")[1]
            sample = (reply, [peer.last for peer in self.neighbors])
            if previous == sample:
                break
            previous = sample
        else:
            raise Difference("route count or peer streams did not settle")
        self.snapshot = Reply.run(self.socket_path, "show route all")[1]
        check(self.snapshot and self.snapshot[-1][0] == 0, "incomplete route snapshot")
        self.dut.proc.send_signal(signal.SIGSTOP)

    def resume(self):
        self.dut.proc.send_signal(signal.SIGCONT)

    def control_bytes(self, routes):
        return b"show route all\n" + b"".join(Capture.answer(row).encode() for row in routes)

    def close(self):
        for neighbor in self.neighbors:
            neighbor.stop()
        self.lab.close()
        self.bgp_replay.remove_link()


def replay(bgp_replay, netlab, suite, binary, impl, out, load, config):
    """All phases of one suite with one program, recorded under `out/impl`."""
    family = bgp_replay.Family(suite == "ip6")
    capture = Capture(out, impl)
    capture.put("config/bird.conf", config)
    conn = Connection(bgp_replay, netlab, binary, impl, family, config)
    try:
        traffic(conn, load, capture)
        capture.put("logs/close.log", conn.log())
        capture.put("logs/stderr.txt", Path(conn.dut.path("stderr")).read_bytes())
    finally:
        conn.close()
    return capture


def traffic(conn, load, capture):
    """Send the fixed input in phases, capturing after each one."""
    senders = conn.neighbors[:SENDERS]
    for sender, table in zip(senders, load.tables):
        sender.send(table)
        time.sleep(.25)
    steps = (("feed", None), ("change", lambda: senders[-1].send_slowly(load.changes)),
             ("switch", lambda: senders[0].send_slowly(load.other_changes)),
             ("withdraw-1", lambda: senders[0].send(load.withdrawal)),
             ("withdraw-2", lambda: senders[1].send(load.withdrawal)))
    for phase, action in steps:
        if action:
            action()
        capture.take(phase, conn)


def config_of(bgp_replay, routes, suite, policy="import"):
    """The configuration which bgp_replay itself uses for the same input."""
    args = argparse.Namespace(routes=routes, group=5, ipv6=suite == "ip6", senders=SENDERS,
                              receivers=RECEIVERS, filter=policy, tables="")
    return bgp_replay.config(args, bgp_replay.Family(args.ipv6))


def capabilities(body):
    """(code, data) of the capabilities of an OPEN message. `bgp_replay.Neighbor` leaves
    out the optional-parameter length which the message itself has in front."""
    out, pos, body = [], 0, strip_optional_length(body)
    while pos + 2 <= len(body):
        check(pos + 2 + body[pos + 1] <= len(body), "truncated capability")
        out.append((body[pos], body[pos + 2:pos + 2 + body[pos + 1]]))
        pos += 2 + body[pos + 1]
    return out


def strip_optional_length(body):
    """`bgp_replay.Neighbor` writes the capabilities with one parameter length before
    the first capability; the message which it sends has that length in front."""
    if len(body) >= 3 and body[0] == 2 and body[1] == len(body) - 2:
        return body[2:]
    return body[1:] if body and body[0] == len(body) - 1 else body


def offered(params, bit):
    """Whether an ADD-PATH capability of an OPEN offers a direction of one AFI/SAFI."""
    for number, data in capabilities(params):
        if number == ADD_PATH:
            check(len(data) % 4 == 0, "ADD-PATH capability of an odd length")
            if any(data[i + 3] & bit for i in range(0, len(data), 4)):
                return True
    return False


def same_strict(left, right, name, phase):
    check(left.hash(name) == right.hash(name),
          f"{name} of {phase}: files differ ({len(left.read(name))} and {len(right.read(name))} bytes)")


def update_bytes(data):
    frames = []
    while data:
        check(len(data) >= 19, "incomplete BGP header")
        size, kind = struct.unpack_from("!HB", data, 16)
        check(19 <= size <= len(data), "incomplete BGP message")
        if kind == UPDATE:
            frames.append(data[:size])
        data = data[size:]
    return frames


def compare_strict(left, right, suite):
    for phase in PHASES:
        name = f"show-route-all/{phase}.txt"
        check(lines_without_meta(left.read(name).decode()) == lines_without_meta(right.read(name).decode()),
              f"{name} differs")
        for peer in range(PEERS):
            name = f"received/{phase}/peer-{peer}.bin"
            check(update_bytes(left.read(name)) == update_bytes(right.read(name)), f"{name} differs")


def compare_optimized(left, right, suite):
    for phase in PHASES:
        name = f"show-route-all/{phase}.txt"
        check(lines_without_meta(left.read(name).decode()) == lines_without_meta(right.read(name).decode()),
              f"show route all of {phase}: differs")
        for peer in range(PEERS):
            (a, ids), (b, other_ids) = (read_updates(left, suite, phase, peer), read_updates(right, suite, phase, peer))
            check(ids == other_ids, f"peer {peer} in {phase}: path ids differ")
            check(path_events(a) == path_events(b), f"messages of peer {peer} in {phase}: decoded UPDATEs differ")
        check(lines_without_meta(left.read(f"logs/{phase}.log").decode(errors="replace")) ==
              lines_without_meta(right.read(f"logs/{phase}.log").decode(errors="replace")),
              f"logs of {phase}: differ")
    check(lines_without_meta(left.read("logs/close.log").decode(errors="replace")) ==
          lines_without_meta(right.read("logs/close.log").decode(errors="replace")), "logs after close: differ")


def compare(captures, mode, suite):
    (left, right) = captures
    (compare_strict if mode == "strict" else compare_optimized)(left, right, suite)


def run_suite(args, suite, out, bgp_replay, netlab):
    """Run both programs on the same input of one suite and compare them."""
    try:
        load = bgp_replay.Load(argparse.Namespace(routes=args.routes, group=5, ipv6=suite == "ip6",
                                                  senders=SENDERS, receivers=RECEIVERS))
        config = config_of(bgp_replay, args.routes, suite, args.policy)
        captures = [replay(bgp_replay, netlab, suite, binary, impl, out, load, config)
                    for impl, binary in (("ref", args.ref), ("new", args.new))]
        compare(captures, args.mode, suite)
    except Difference as error:
        error.suite = error.suite or suite
        raise


def report(args, out, suites):
    return {"mode": args.mode, "output": str(out), "routes": args.routes, "suites": suites}


def parse(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--ref", required=True, help="the original program")
    parser.add_argument("--new", required=True, help="the program of this repository")
    parser.add_argument("--suite", nargs="+", choices=sorted(SUITES), default=["ip4"])
    parser.add_argument("--out", help="directory of the captures")
    parser.add_argument("--mode", choices=["strict", "optimized"], default="strict")
    parser.add_argument("--policy", choices=["import", "clients"], default="import")
    parser.add_argument("--routes", type=int, default=20000, help="networks of the replay")
    parser.add_argument("--replay", default=str(DEFAULT_REPLAY), help="directory of bgp_replay.py")
    return parser.parse_args(argv)


def main(argv=None):
    args = parse(argv)
    check(args.routes > 1, "--routes needs at least two networks")
    for name in ("ref", "new"):
        check(Path(getattr(args, name)).is_file(), f"{getattr(args, name)}: no such program")
    check(Path(args.replay, "bgp_replay.py").is_file(), f"{args.replay}: no bgp_replay.py")
    bgp_replay, netlab = import_replay(Path(args.replay))
    netlab.enter_namespace()
    out = Path(args.out) if args.out else Path(tempfile.mkdtemp(prefix="bird-differential-"))
    out.mkdir(parents=True, exist_ok=True)
    suites = {}
    try:
        for suite in args.suite:
            suites[suite] = {impl: identity(binary) for impl, binary in (("ref", args.ref), ("new", args.new))}
            run_suite(args, suite, out / suite, bgp_replay, netlab)
            suites[suite]["result"] = "same"
    except Difference as error:
        suites.setdefault(error.suite, {})["result"] = str(error)
        Path(out / "report.json").write_text(json.dumps(report(args, out, suites), indent=2) + "\n")
        print(f"{args.mode}: different in {error.suite}: {error}", file=sys.stderr)
        print(f"captures: {out}", file=sys.stderr)
        return 1
    except (RuntimeError, OSError, subprocess.TimeoutExpired, ValueError) as error:
        suites.setdefault(args.suite[-1], {})["error"] = str(error)
        Path(out / "report.json").write_text(json.dumps(report(args, out, suites), indent=2) + "\n")
        print(f"run failed: {error}", file=sys.stderr)
        print(f"captures: {out}", file=sys.stderr)
        return 2
    Path(out / "report.json").write_text(json.dumps(report(args, out, suites), indent=2) + "\n")
    print(f"{args.mode}: same, captures: {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
