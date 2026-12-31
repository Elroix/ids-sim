"""Write the two synthetic captures used by scenarios/live/live-check.yaml.

They hold only DNS lookups for reserved example names between private
addresses. The long names are digests of a counter, so they carry no data.
Output is the same on every run. Nothing is ever sent.

    python tools/make_test_captures.py scenarios/pcaps
"""

from __future__ import annotations

import hashlib
import ipaddress
import struct
import sys
from pathlib import Path

START = 1767607200  # 2026-01-05 10:00:00 UTC
CLIENT, RESOLVER = "192.168.56.20", "192.168.56.1"
# Locally administered hardware addresses, which belong to no vendor.
MACS = {CLIENT: bytes.fromhex("020000000020"), RESOLVER: bytes.fromhex("020000000001")}
TYPES = {"A": 1, "MX": 15, "TXT": 16}

# (seconds after the start, query name, record type)
ORDINARY = [
    (1.0, "www.example.com", "A"),
    (12.5, "mail.example.com", "MX"),
    (31.0, "example.com", "TXT"),
    (140.0, "docs.example.com", "A"),
]
LONG = [
    (
        60.0 + 4 * i,
        f"{hashlib.sha256(b'synthetic %d' % i).hexdigest()[:56]}.tunnel.example.test",
        "TXT",
    )
    for i in range(12)
]


def checksum(data: bytes) -> int:
    data += b"\0" * (len(data) % 2)
    total = sum(struct.unpack(f">{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def dns_message(number: int, name: str, kind: str, reply: bool) -> bytes:
    # Replies say "no such name", so no answer data has to be invented.
    flags = 0x8183 if reply else 0x0100
    labels = b"".join(bytes([len(part)]) + part.encode("ascii") for part in name.split("."))
    question = labels + b"\0" + struct.pack(">HH", TYPES[kind], 1)
    return struct.pack(">6H", number, flags, 1, 0, 0, 0) + question


def frame(number: int, source: str, target: str, ports: tuple[int, int], payload: bytes) -> bytes:
    addresses = ipaddress.ip_address(source).packed + ipaddress.ip_address(target).packed
    length = 8 + len(payload)
    udp = struct.pack(">4H", *ports, length, 0) + payload
    # A computed 0 is sent as 0xFFFF, because 0 means "no checksum" in UDP.
    udp_sum = checksum(addresses + struct.pack(">HH", 17, length) + udp) or 0xFFFF
    udp = udp[:6] + struct.pack(">H", udp_sum) + udp[8:]

    ip = struct.pack(">BBHHHBBH", 0x45, 0, 20 + length, number, 0, 64, 17, 0) + addresses
    ip = ip[:10] + struct.pack(">H", checksum(ip)) + ip[12:]
    return MACS[target] + MACS[source] + b"\x08\x00" + ip + udp


def capture(lookups: list[tuple[float, str, str]]) -> bytes:
    # Classic little-endian pcap with microsecond times. Link type 1 is Ethernet.
    parts = [struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)]
    for number, (offset, name, kind) in enumerate(sorted(lookups), 1):
        port = 50000 + number
        for reply in (False, True):
            ends = (RESOLVER, CLIENT) if reply else (CLIENT, RESOLVER)
            ports = (53, port) if reply else (port, 53)
            data = frame(number, *ends, ports, dns_message(number, name, kind, reply))
            micros = round(offset * 1_000_000) + (20_000 if reply else 0)
            seconds, micros = divmod(micros, 1_000_000)
            parts.append(struct.pack("<4I", START + seconds, micros, len(data), len(data)) + data)
    return b"".join(parts)


def build() -> dict[str, bytes]:
    return {"live-baseline.pcap": capture(ORDINARY), "live-check.pcap": capture(ORDINARY + LONG)}


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: python tools/make_test_captures.py FOLDER", file=sys.stderr)
        return 1
    folder = Path(sys.argv[1])
    folder.mkdir(parents=True, exist_ok=True)
    for name, data in build().items():
        (folder / name).write_bytes(data)
        print(f"wrote {folder / name} ({len(data)} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
