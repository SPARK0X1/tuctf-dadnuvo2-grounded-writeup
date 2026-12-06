#!/usr/bin/env python3
"""Offline parser for the Dadnuvo 2 Grounded ticket format.

This module does not open sockets. It implements the checksum routine
recovered from the supplied Grounded client and is intended for local
inspection and reproducible tests.
"""

from __future__ import annotations

import argparse
import sys
from dataclasses import dataclass

MAGIC = b"DN"
VERSION = 0x02
TICKET_SIZE = 16
BODY_SIZE = 12
POLY = 0x82F63B78


def make_table() -> tuple[int, ...]:
    table: list[int] = []
    for initial in range(256):
        value = initial
        for _ in range(8):
            value = (value >> 1) ^ (POLY if value & 1 else 0)
        table.append(value & 0xFFFFFFFF)
    return tuple(table)


TABLE = make_table()


def grounded_v2_checksum(body: bytes) -> int:
    """Return the custom Grounded v2 ticket checksum for a 12-byte body.

    Important: this uses the CRC-32C/Castagnoli lookup-table polynomial,
    but its seed and first-byte conditioning are challenge-specific. It is
    not equivalent to zlib.crc32(), nor to the usual CRC32C(data) call over
    all 12 bytes with the standard 0xFFFFFFFF initial state.
    """
    if len(body) != BODY_SIZE:
        raise ValueError(f"checksum body must be {BODY_SIZE} bytes; got {len(body)}")

    state = 0x002CD75C ^ TABLE[body[3] ^ 0x3F]
    for value in body[4:12]:
        state = (state >> 8) ^ TABLE[(state ^ value) & 0xFF]
    return state ^ 0xFFFFFFFF


@dataclass(frozen=True)
class Ticket:
    raw: bytes
    timestamp: int
    duration: int
    byte3: int
    extra: bytes
    stored_checksum: int
    calculated_checksum: int

    @property
    def checksum_valid(self) -> bool:
        return self.stored_checksum == self.calculated_checksum


def parse_ticket(raw: bytes) -> Ticket:
    if len(raw) != TICKET_SIZE:
        raise ValueError(f"ticket must be exactly {TICKET_SIZE} bytes; got {len(raw)}")
    if raw[:2] != MAGIC:
        raise ValueError(f"unexpected magic bytes {raw[:2].hex()} (expected 444e)")
    if raw[2] != VERSION:
        raise ValueError(f"unexpected version 0x{raw[2]:02x} (expected 0x02)")

    return Ticket(
        raw=raw,
        timestamp=int.from_bytes(raw[4:8], "little"),
        duration=int.from_bytes(raw[8:10], "little"),
        byte3=raw[3],
        extra=raw[10:12],
        stored_checksum=int.from_bytes(raw[12:16], "little"),
        calculated_checksum=grounded_v2_checksum(raw[:BODY_SIZE]),
    )


def rewrite_local_ticket(
    raw: bytes,
    *,
    timestamp: int | None = None,
    duration: int | None = None,
) -> bytes:
    """Rewrite a local sample only, preserving the unknown bytes 10..11."""
    ticket = parse_ticket(raw)
    if not ticket.checksum_valid:
        raise ValueError("the supplied ticket checksum does not validate")

    new_timestamp = ticket.timestamp if timestamp is None else timestamp
    new_duration = ticket.duration if duration is None else duration
    if not 0 <= new_timestamp <= 0xFFFFFFFF:
        raise ValueError("timestamp must fit in an unsigned 32-bit field")
    if not 1 <= new_duration <= 0xFFFF:
        raise ValueError("duration must fit in an unsigned 16-bit field")

    body = bytearray(raw[:BODY_SIZE])
    body[4:8] = new_timestamp.to_bytes(4, "little")
    body[8:10] = new_duration.to_bytes(2, "little")
    checksum = grounded_v2_checksum(bytes(body))
    return bytes(body) + checksum.to_bytes(4, "little")


def make_demo_ticket() -> bytes:
    """Create a synthetic 16-byte ticket; it is not a server-issued ticket."""
    body = bytearray(TICKET_SIZE)
    body[0:2] = MAGIC
    body[2] = VERSION
    body[3] = 0x2A
    body[4:8] = (1_790_147_519).to_bytes(4, "little")
    body[8:10] = (120).to_bytes(2, "little")
    body[10:12] = b"\x00\x00"
    body[12:16] = grounded_v2_checksum(bytes(body[:BODY_SIZE])).to_bytes(4, "little")
    return bytes(body)


def self_test() -> None:
    # Golden value generated from the exact Grounded v2 formula in the
    # disassembly for body 444e022a0000000000780000.
    golden_body = bytes.fromhex("444e022a0000000000780000")
    assert grounded_v2_checksum(golden_body) == 0x6AE77EAC

    demo = make_demo_ticket()
    original = parse_ticket(demo)
    assert original.checksum_valid
    assert original.timestamp == 1_790_147_519
    assert original.duration == 120

    changed = rewrite_local_ticket(demo, timestamp=1_790_147_600, duration=90)
    rewritten = parse_ticket(changed)
    assert rewritten.checksum_valid
    assert rewritten.timestamp == 1_790_147_600
    assert rewritten.duration == 90
    assert rewritten.byte3 == original.byte3
    assert rewritten.extra == original.extra

    damaged = bytearray(demo)
    damaged[6] ^= 1
    assert not parse_ticket(bytes(damaged)).checksum_valid

    print("[+] Grounded v2 checksum golden-vector test passed")
    print("[+] Synthetic ticket parsing test passed")
    print("[+] Local rewrite and checksum regeneration test passed")
    print("[+] Tamper-detection test passed")
    print("[i] Offline only: no network connection was opened")


def main() -> int:
    parser = argparse.ArgumentParser(description="Offline Dadnuvo 2 Grounded ticket inspector")
    parser.add_argument("--hex", dest="ticket_hex", help="16-byte ticket as 32 hexadecimal characters")
    parser.add_argument("--self-test", action="store_true", help="run offline checks")
    parser.add_argument("--set-timestamp", type=int, help="rewrite local sample timestamp")
    parser.add_argument("--set-duration", type=int, help="rewrite local sample duration")
    args = parser.parse_args()

    if args.self_test:
        self_test()
        return 0
    if not args.ticket_hex:
        parser.error("provide --hex TICKET or --self-test")

    try:
        raw = bytes.fromhex(args.ticket_hex)
        ticket = parse_ticket(raw)
        print(f"Magic:              {raw[:2]!r}")
        print(f"Version:            {raw[2]}")
        print(f"Byte 3:             0x{ticket.byte3:02x}")
        print(f"Timestamp:          {ticket.timestamp}")
        print(f"Duration:           {ticket.duration}")
        print(f"Extra bytes:        {ticket.extra.hex()}")
        print(f"Stored checksum:    {ticket.stored_checksum:08x}")
        print(f"Calculated checksum:{ticket.calculated_checksum:08x}")
        print(f"Checksum valid:     {ticket.checksum_valid}")

        if args.set_timestamp is not None or args.set_duration is not None:
            rewritten = rewrite_local_ticket(
                raw,
                timestamp=args.set_timestamp,
                duration=args.set_duration,
            )
            print(f"Rewritten ticket:   {rewritten.hex()}")
        return 0 if ticket.checksum_valid else 1
    except ValueError as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
