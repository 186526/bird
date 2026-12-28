"""Offline tests of the active BGP clients used with bgp_sessions."""
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
import unittest

from session_check import check_stderr, decode, digest


def frame(kind, body):
    return b"\xff" * 16 + struct.pack("!HB", 19 + len(body), kind) + body


def announce(networks):
    attrs = bytes.fromhex("40010100 400200 4003040a000001")
    return frame(2, struct.pack("!HH", 0, len(attrs)) + attrs + networks)


FIRST = bytes.fromhex("12 0b0000")
SECOND = bytes.fromhex("12 0f0000")
BEGIN = frame(5, bytes.fromhex("0001 01 01"))
END = frame(5, bytes.fromhex("0001 02 01"))


class SessionCheckTest(unittest.TestCase):
    def test_sanitizer_diagnostics_survive_daemon_shutdown(self):
        with TemporaryDirectory(prefix="receiver-") as folder:
            stderr = Path(folder) / "stderr"
            stderr.write_text("Daemon stopped normally.\n")
            check_stderr(stderr)
            for marker in ("AddressSanitizer", "LeakSanitizer", "runtime error:", "ThreadSanitizer"):
                with self.subTest(marker=marker):
                    stderr.write_text(f"test.c:7: {marker} diagnostic\n")
                    with self.assertRaisesRegex(RuntimeError, "test.c:7"):
                        check_stderr(stderr)

    def test_timestamp_follows_last_complete_update(self):
        message = announce(FIRST + SECOND)
        chunks = [(0.1, BEGIN + message[:-2]), (0.2, message[-2:]), (0.3, END)]
        routes, stats = decode(chunks, "refresh")
        self.assertEqual(set(routes), {FIRST, SECOND})
        self.assertEqual(stats["last_update_s"], 0.2)
        self.assertEqual(stats["refresh_markers"], [(1, 0), (2, 1)])

    def test_digest_ignores_packet_grouping_but_detects_attributes(self):
        original, _ = decode([(0, announce(FIRST + SECOND))], "announce")
        other, _ = decode([(0, announce(SECOND) + announce(FIRST))], "announce")
        self.assertEqual(digest(original), digest(other))
        other[SECOND] = other[SECOND][:-1] + b"\x02"
        self.assertNotEqual(digest(original), digest(other))

    def test_duplicate_or_truncated_update(self):
        for message in (announce(FIRST + FIRST), announce(FIRST)[:-1]):
            with self.assertRaises(ValueError):
                decode([(0, message)], "announce")

    def test_refresh_must_be_complete(self):
        for message in (announce(FIRST), BEGIN + announce(FIRST), BEGIN + END + announce(FIRST)):
            with self.assertRaises(ValueError):
                decode([(0, message)], "refresh")

    def test_withdraw_has_no_attributes(self):
        withdrawal = frame(2, struct.pack("!H", len(FIRST)) + FIRST + b"\0\0")
        self.assertEqual(decode([(0, withdrawal)], "withdraw")[0], {FIRST: b""})
        with self.assertRaises(ValueError):
            decode([(0, announce(FIRST))], "withdraw")


if __name__ == "__main__":
    unittest.main()
