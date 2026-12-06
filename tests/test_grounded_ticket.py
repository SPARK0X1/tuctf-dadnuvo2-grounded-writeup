import unittest

from tools.ticket_lab import (
    grounded_v2_checksum,
    make_demo_ticket,
    parse_ticket,
    rewrite_local_ticket,
)
from tools.grounded_relay import grounded_v2_checksum as relay_checksum
from tools.grounded_relay import rewrite_ticket


class GroundedTicketTests(unittest.TestCase):
    def test_disassembly_golden_vector(self):
        body = bytes.fromhex("444e022a0000000000780000")
        self.assertEqual(grounded_v2_checksum(body), 0x6AE77EAC)

    def test_lab_and_relay_checksum_agree(self):
        for byte3 in range(256):
            body = bytes([0x44, 0x4E, 0x02, byte3]) + bytes(range(8))
            self.assertEqual(grounded_v2_checksum(body), relay_checksum(body))

    def test_synthetic_ticket_and_rewrite(self):
        original = parse_ticket(make_demo_ticket())
        self.assertTrue(original.checksum_valid)
        changed = rewrite_local_ticket(
            original.raw, timestamp=1_790_147_600, duration=90
        )
        result = parse_ticket(changed)
        self.assertTrue(result.checksum_valid)
        self.assertEqual(result.timestamp, 1_790_147_600)
        self.assertEqual(result.duration, 90)
        self.assertEqual(result.raw[3], original.raw[3])
        self.assertEqual(result.raw[10:12], original.raw[10:12])

    def test_corruption_is_detected(self):
        raw = bytearray(make_demo_ticket())
        raw[6] ^= 0x01
        self.assertFalse(parse_ticket(bytes(raw)).checksum_valid)
        with self.assertRaises(ValueError):
            rewrite_local_ticket(bytes(raw), duration=60)

    def test_relay_rewrites_embedded_ticket_without_network(self):
        raw = make_demo_ticket()
        packet = b"prefix" + raw + b"suffix"
        rewritten_packet, count = rewrite_ticket(
            packet, duration=120, refresh_timestamp=False
        )
        self.assertEqual(count, 1)
        rewritten_raw = rewritten_packet[6:22]
        ticket = parse_ticket(rewritten_raw)
        self.assertTrue(ticket.checksum_valid)
        self.assertEqual(ticket.timestamp, 1_790_147_519)
        self.assertEqual(ticket.duration, 120)

    def test_relay_leaves_bad_checksum_unchanged(self):
        raw = bytearray(make_demo_ticket())
        raw[7] ^= 0x20
        packet = b"x" + bytes(raw)
        rewritten_packet, count = rewrite_ticket(
            packet, duration=120, refresh_timestamp=True
        )
        self.assertEqual(count, 0)
        self.assertEqual(rewritten_packet, packet)


if __name__ == "__main__":
    unittest.main()
