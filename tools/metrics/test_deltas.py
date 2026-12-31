"""Checks for the synthetic history experiment. Run with python3 -I -B."""

from pathlib import Path
import runpy
from types import SimpleNamespace
import unittest


delta = SimpleNamespace(**runpy.run_path(str(Path(__file__).with_name("deltas.py"))))
BASE = b"abcdefghi"
# Source length 9, window length 14, COPY 4 from 0, ADD 'X', COPY 4 from 5.
PATCH = bytes.fromhex("d6c3c40000 01 09 00 0e 09 00 01 06 02 58 1304 0101 1304 0005")


class DeltaTests(unittest.TestCase):
    def test_wire_bytes_and_edits(self):
        self.assertEqual(delta.vcdiff(BASE, b"abcdXfghi"), PATCH)
        self.assertEqual(delta.apply_vcdiff(BASE, PATCH), b"abcdXfghi")
        for target in (BASE, b"abc", b"abcdghi", b"uvwxyz", b"!abc", b"abXcdefghi",
                       b"Z" * 16384 + BASE):
            self.assertEqual(delta.apply_vcdiff(BASE, delta.vcdiff(BASE, target)), target)
        self.assertEqual(delta.integer(123456789), bytes.fromhex("ba ef 9a 15"))

    def test_malformed_streams(self):
        for end in range(len(PATCH)):
            self.assertRaises(ValueError, delta.apply_vcdiff, BASE, PATCH[:end])
        for position, value in ((0, 0), (4, 1), (5, 2), (6, 8), (7, 1), (8, 15), (9, 10),
                                (10, 1), (11, 0), (12, 8), (13, 1), (15, 35), (16, 0),
                                (18, 2), (20, 5), (21, 9), (22, 6)):
            invalid = PATCH[:position] + bytes([value]) + PATCH[position + 1:]
            self.assertRaises(ValueError, delta.apply_vcdiff, BASE, invalid)
        for invalid in (PATCH + PATCH, PATCH[:6] + b"\x80" + PATCH[6:],
                        PATCH[:6] + b"\xff" * 4 + PATCH[6:],
                        PATCH[:8] + b"\x11" + delta.integer(delta.MAX_FRAME) + PATCH[10:],
                        PATCH[:8] + bytes.fromhex("0b 02 00 02 04 00 4142 0101 0101")):
            self.assertRaises(ValueError, delta.apply_vcdiff, BASE, invalid)

    def test_substitution_even_outside_copied_bytes(self):
        bodies = [b"r" * 64 + char + b"s" * 64 for char in (b"x", b"y", b"z")]
        history = delta.encode_history(bodies[:2])
        patch = history.packets[1][17:]
        self.assertEqual(delta.apply_vcdiff(bodies[2], patch), bodies[1])
        for replacement in (delta.encode_history([bodies[2]]),
                            delta.encode_history([bodies[0]], versions=[b"a" * 16])):
            history.packets[0] = replacement.packets[0]
            history.manifest[0] = replacement.manifest[0]
            self.assertRaises(ValueError, delta.restore, history, 1)

    def test_missing_and_changed_packets(self):
        history = delta.encode_history([b"1" * 96, b"1" * 95 + b"2"])
        for i, packet in enumerate(history.packets):
            for invalid in (None, b"", packet[:-1], packet + b"x", b"\x02" + packet[1:],
                            packet[:-1] + bytes([packet[-1] ^ 1])):
                history.packets[i] = invalid
                self.assertRaises(ValueError, delta.restore, history, 1)
            history.packets[i] = packet
        history.packets.pop()
        self.assertRaises(ValueError, delta.restore, history, 1)
        with self.assertRaises(ValueError):
            list(delta.restore_all(history))

    def test_checkpoint_and_history_limits(self):
        bodies = [b"r" * 100 + i.to_bytes(2, "big") for i in range(320)]
        history = delta.encode_history(bodies)
        self.assertEqual(list(delta.restore_all(history)), bodies)
        for i in (0, 15, 16, 255, 256, 319):
            self.assertEqual(delta.restore(history, i), bodies[i])
        history.packets[240] = None
        self.assertRaises(ValueError, delta.restore, history, 255)
        self.assertEqual(delta.restore(history, 256), bodies[256])
        unbounded = delta.encode_history(bodies, stride=32)._replace(stride=16)
        self.assertRaises(ValueError, delta.restore, unbounded, 31)
        self.assertRaises(ValueError, delta.encode_history, bodies, stride=65)
        self.assertRaises(ValueError, delta.encode_history, [b"x"] * 65536)
        self.assertRaises(ValueError, delta.encode_history, [b"x" * delta.MAX_FRAME])
        self.assertRaises(ValueError, delta.encode_history, bodies, versions=[b"x" * 16] * 320)

    def test_storage_and_break_even(self):
        for size, expected in ((33, 0), (34, 1)):
            result = delta.measure([b"x" * size] * 2, rounds=1)
            self.assertEqual(result["deltas"], expected)
            self.assertEqual(result["full_bytes"], 2 * (size + 40 + 36))
            self.assertEqual(result["candidate_bytes"], size + 1 + 34 + 2 * (40 + 36))


if __name__ == "__main__":
    unittest.main()
