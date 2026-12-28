"""Regression tests of differential.py, made with the real bgp_replay messages.

    python3 -B test/perf/test_differential.py

The network namespaces of the replayer are not started: these tests decode and compare
the bytes which `bgp_replay.Family` and `bgp_replay.Load` build, so they need no network.
"""

import argparse
import json
import os
import socket
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import differential

REPLAY = differential.DEFAULT_REPLAY
if not (REPLAY / "bgp_replay.py").is_file():
    REPLAY = Path.home() / "project/BIRD2-Rust/tests/perf"
BGP, _ = differential.import_replay(REPLAY)


def ipv4_update(withdraw, announce, attributes=b""):
    """An IPv4 UPDATE with plain NLRI."""
    return BGP.message(BGP.UPDATE, struct.pack("!H", len(withdraw)) + withdraw +
                       struct.pack("!H", len(attributes)) + attributes + announce)


def decode(data, suite, add_path=False):
    out, rest = differential.messages(data, add_path, differential.SUITES[suite], suite)
    if rest:
        raise AssertionError(f"{rest} octets after the last message")
    return differential.canonical(out)


class Capture:
    """Captures of one run in memory; the keys are the files which the tool reads."""

    def __init__(self, **files):
        self.files = {name: value.encode() if isinstance(value, str) else value for name, value in files.items()}

    def read(self, name):
        return self.files[name]

    def hash(self, name):
        import hashlib
        return hashlib.sha256(self.read(name)).hexdigest()


def full_capture(log="2026-12-27 10:00:00", **received):
    """Files of every phase; peers without a given stream receive nothing."""
    files = {}
    for phase in differential.PHASES:
        files[f"show-route-all/{phase}.txt"] = b"10.0.0.0/24  unicast [n1] * 10.0.0.2\n"
        files[f"messages-{phase}.json"] = json.dumps({"reply": []})
        files[f"logs/{phase}.log"] = f"{log}.000 <INFO> same line\n"
        for peer in range(differential.PEERS):
            data = received.get((phase, peer), b"")
            files[f"received/{phase}/peer-{peer}.bin"] = data
    files["logs/close.log"] = f"{log}.500 <INFO> closed\n"
    return Capture(**files)


def replay_capture(tmp, impl, streams):
    """Files which a run writes for the streams of every phase."""
    capture = differential.Capture(Path(tmp), impl)
    for phase, data in streams.items():
        capture.put(f"show-route-all/{phase}.txt", b"")
        capture.put(f"messages-{phase}.json", b'{"reply": []}')
        capture.put(f"logs/{phase}.log", b"")
        for peer in range(differential.PEERS):
            capture.put(f"received/{phase}/peer-{peer}.bin", data)
    capture.put("logs/close.log", b"")
    return capture


class TakeTest(unittest.TestCase):
    def test_take_keeps_routes_messages_and_frozen_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            conn = Frozen()
            capture = differential.Capture(Path(tmp), "ref")
            capture.take("feed", conn)
            self.assertEqual(capture.read("show-route-all/feed.txt"), b"row\n")
            self.assertEqual(capture.read("received/feed/peer-0.bin"), b"openupdate")
            self.assertEqual(capture.read("logs/feed.log"), b"log\n")
            self.assertEqual((conn.frozen, conn.resumed), (1, 1))


class Frozen:
    """The parts of a connection which `Capture.take` reads."""

    neighbors = [type("Peer", (), {"received": [b"open", b"update"]})()]
    socket_path, count = "/no/socket", [b"1"]

    def freeze(self):
        self.frozen = getattr(self, "frozen", 0) + 1

    def resume(self):
        self.resumed = getattr(self, "resumed", 0) + 1

    def show_all(self):
        return [(1007, "row"), (0, "")]

    def streams(self):
        return b""

    def control_bytes(self, routes):
        return b""

    def log(self):
        return b"log\n"


class DecodingTest(unittest.TestCase):
    def test_padded_prefixes(self):
        cases = [(4, "0.0.0.0/0"), (4, "11.0.0.0/18"), (4, "15.0.0.0/18"),
                 (4, "192.0.128.0/18"), (4, "203.0.112.0/23"), (6, "::/0"),
                 (6, "2001:db8::/29"), (6, "2001:db8:f000::/36"),
                 (6, "2001:db8:abc0::/44")]
        for version, network in cases:
            with self.subTest(network=network):
                family = differential.IPV4 if version == 4 else differential.IPV6
                length, *prefix = BGP.nlri(network)
                if length % 8:
                    prefix[-1] |= (1 << (8 - length % 8)) - 1
                self.assertEqual(differential.prefix_text(family, bytes(prefix), length), network)

    def test_mp_add_path_padding(self):
        family = BGP.Family(True)
        prefix = "2001:db8:abc0::/44"
        paths = b"".join(struct.pack("!I", path) + BGP.nlri(prefix) for path in (42, 7))
        wire = family.announce(b"", family.next_hop(1), paths) + family.withdraw(paths)
        messages, tail = differential.messages(wire, True, differential.IPV6, "MP")
        self.assertEqual(tail, 0)
        events = differential.path_events(messages)
        self.assertEqual(set(events), {(42, "2/1 " + prefix), (7, "2/1 " + prefix)})
        for changes in events.values():
            self.assertEqual([item[0] for item in changes], ["announce", "withdraw"])

    def test_ipv4_announce_and_withdraw(self):
        nlri = BGP.nlri("10.1.0.0/16")
        found = decode(ipv4_update(nlri, nlri), "ip4")
        self.assertEqual(found["updates"][0]["ipv4"]["announce"], [{"network": "1/1 10.1.0.0/16", "path": None}])
        self.assertEqual(found["updates"][0]["ipv4"]["withdraw"], [{"network": "1/1 10.1.0.0/16", "path": None}])

    def test_add_path_id(self):
        nlri = b"\x00\x00\x00\x2a" + BGP.nlri("192.0.2.0/24")
        found = decode(ipv4_update(b"", nlri), "ip4", add_path=True)
        self.assertEqual(found["updates"][0]["ipv4"]["announce"], [{"network": "1/1 192.0.2.0/24", "path": 42}])

    def test_ipv6_mp_reach_and_unreach(self):
        family = BGP.Family(True)
        nets = b"".join(BGP.nlri(n) for n in ("2001:db8::/32", "fd00::/48"))
        stream = family.announce(BGP.attribute(1, 0x40, b"\0"), family.next_hop(1), nets) + family.withdraw(nets)
        found = decode(stream, "ip6")
        reach = found["updates"][0]["mp"]["announce"]
        self.assertEqual(reach["family"], [2, 1])
        self.assertEqual(reach["next_hop"], family.next_hop(1).hex())
        self.assertEqual([row["network"] for row in reach["nlri"]], ["2/1 2001:db8::/32", "2/1 fd00::/48"])
        self.assertEqual([row["network"] for row in found["updates"][1]["mp"]["withdraw"]["nlri"]],
                         ["2/1 2001:db8::/32", "2/1 fd00::/48"])

    def test_other_family_in_mp_is_rejected(self):
        family = BGP.Family(True)
        stream = family.announce(BGP.attribute(1, 0x40, b"\0"), family.next_hop(1), BGP.nlri("2001:db8::/32"))
        with self.assertRaises(differential.Difference):
            differential.messages(stream, False, differential.IPV4, "ip4")

    def test_truncated_prefix_is_rejected(self):
        with self.assertRaises(differential.Difference):
            differential.messages(ipv4_update(b"", b"\x18\x0a\x01"), False, differential.IPV4, "ip4")

    def test_unused_bits_of_last_octet_are_dropped(self):
        self.assertEqual(differential.prefix_text(differential.IPV4, b"\x0a\x01\x2f", 24), "10.1.47.0/24")
        with self.assertRaises(differential.Difference):
            differential.prefix_text(differential.IPV4, b"\x0a\x01\x2f", 16)
        self.assertEqual(differential.prefix_text(differential.IPV6, b"\x20\x01\x0d\xb8\x00", 40), "2001:db8::/40")


class FoldTest(unittest.TestCase):
    def test_announce_then_withdraw_of_one_network_folds(self):
        field = [(1, "1/1 10.0.0.0/24"), (None, "1/1 10.0.0.0/24"), (7, "1/1 10.0.0.0/24")]
        self.assertEqual(differential.fold(field), [{"network": "1/1 10.0.0.0/24", "path": 7}])

    def test_fold_keeps_first_order(self):
        field = [(None, "a"), (None, "b"), (None, "a")]
        self.assertEqual([row["network"] for row in differential.fold(field)], ["a", "b"])

    def test_one_update_repeating_a_network(self):
        net = BGP.nlri("10.8.0.0/16")
        found = decode(ipv4_update(net, net), "ip4")["updates"][0]
        self.assertEqual(differential.fold(found["ipv4"]["announce"]), differential.fold(found["ipv4"]["withdraw"]))


class RoutesTest(unittest.TestCase):
    def test_networks_and_their_paths(self):
        text = ("Table master4:\n"
                "10.0.0.0/24  unicast [n1 10:00] * 10.0.0.2\n\tvia 10.0.0.2 on eth0\n"
                "10.0.0.0/24  unicast [n2 10:00] 10.0.0.3\n\tvia 10.0.0.3 on eth0\n\n"
                "10.0.1.0/24  unicast [n1 10:00] * 10.0.0.2\n\tvia 10.0.0.2 on eth0")
        found = differential.split_routes(text.splitlines())
        self.assertEqual(found["order"], ["10.0.0.0/24  unicast", "10.0.1.0/24  unicast"])
        self.assertEqual(len(found["routes"]["10.0.0.0/24  unicast"]), 4)

    def test_final_status_line_is_not_a_network(self):
        lines = [(1007, "10.0.0.0/24  unicast [n1] * 10.0.0.2"), (1007, "\tvia 10.0.0.2"), (0, "BIRD 2.20.1 ready.")]
        section = differential.Reply.last_section(lines)
        self.assertEqual(section[-1], (0, "BIRD 2.20.1 ready."))
        self.assertEqual(differential.split_routes([text for code, text in section if code != 0])["order"],
                         ["10.0.0.0/24  unicast"])

    def test_one_line_of_show_route_all_is_not_a_network(self):
        lines = [(1007, "Table master4:"), (1007, "10.0.0.0/24  unicast [n1] * 10.0.0.2"), (0, "")]
        self.assertEqual(differential.split_routes([text for code, text in lines if code != 0])["order"],
                         ["10.0.0.0/24  unicast"])


class ComparisonTest(unittest.TestCase):
    def test_strict_finds_a_byte_of_difference(self):
        family = BGP.Family(False)
        data = family.announce(b"", family.next_hop(1), BGP.nlri("10.2.0.0/16"))
        left, right = full_capture(), full_capture()
        left.files["received/feed/peer-0.bin"] = data
        right.files["received/feed/peer-0.bin"] = data[:-1] + bytes([data[-1] ^ 1])
        with self.assertRaisesRegex(differential.Difference, "received/feed/peer-0.bin"):
            differential.compare_strict(left, right, "ip4")

    def test_optimized_ignores_log_time_only(self):
        left, right = full_capture("2026-12-27 10:00:00"), full_capture("2026-12-27 11:22:33")
        differential.compare_optimized(left, right, "ip4")
        right.files["logs/feed.log"] = b"2026-12-27 11:22:33.000 <INFO> another line\n"
        with self.assertRaisesRegex(differential.Difference, "logs of feed"):
            differential.compare_optimized(left, right, "ip4")

    def test_optimized_compares_decoded_updates(self):
        family = BGP.Family(True)
        left, right = full_capture(), full_capture()
        left.files["received/feed/peer-1.bin"] = family.announce(b"", family.next_hop(1), BGP.nlri("2001:db8::/32"))
        right.files["received/feed/peer-1.bin"] = family.announce(b"", family.next_hop(1), BGP.nlri("2001:db8::/32"))
        differential.compare_optimized(left, right, "ip6")
        right.files["received/feed/peer-1.bin"] = family.announce(b"", family.next_hop(1), BGP.nlri("2001:db8::/48"))
        with self.assertRaisesRegex(differential.Difference, "peer 1 in feed"):
            differential.compare_optimized(left, right, "ip6")


class OpenTest(unittest.TestCase):
    def test_add_path_capability_is_read_from_the_offer(self):
        rx = bytes([69, 4, 1, 1, 1, 1])
        tx = bytes([69, 4, 1, 1, 1, 2])
        self.assertTrue(differential.offered(rx, 1))
        self.assertTrue(differential.offered(bytes([len(rx)]) + rx, 1))
        self.assertFalse(differential.offered(rx, 2))
        self.assertFalse(differential.offered(tx, 1))


class ReplayInputTest(unittest.TestCase):
    """The input which bgp_replay itself builds, decoded phase by phase."""

    def test_ipv4_phases_of_the_replay(self):
        load = BGP.Load(argparse.Namespace(routes=64, group=5, ipv6=False, senders=differential.SENDERS,
                                           receivers=differential.RECEIVERS))
        streams = {"feed": load.tables[0] + load.tables[1], "change": b"".join(load.changes),
                   "switch": b"", "withdraw-1": load.withdrawal, "withdraw-2": load.withdrawal}
        with tempfile.TemporaryDirectory() as tmp:
            captures = [replay_capture(tmp, impl, streams) for impl in ("ref", "new")]
            differential.compare(captures, "strict", "ip4")
            differential.compare(captures, "optimized", "ip4")
        found, ids = differential.read_updates(captures[0], "ip4", "feed", 0)
        self.assertEqual(len(found["updates"]), 25)
        self.assertFalse(ids)


if __name__ == "__main__":
    unittest.main()
