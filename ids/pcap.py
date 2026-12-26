"""Reads and writes capture files: classic pcap in both byte orders and precisions, and the common parts of pcapng."""
from __future__ import annotations

import struct
from pathlib import Path
from typing import Iterator

ETHERNET, RAW_IP, LINUX_COOKED, LOOPBACK = 1, 101, 113, 0
MAX_PACKET = 262144


class CaptureError(ValueError):
    pass


def read(data: bytes) -> Iterator[tuple[float, bytes, int]]:
    """Yields (time, packet bytes, link type)."""
    if len(data) < 24:
        raise CaptureError("The file is too short to be a capture.")
    magic = data[:4]
    kinds = {b"\xd4\xc3\xb2\xa1": ("<", 1e6), b"\xa1\xb2\xc3\xd4": (">", 1e6), b"\x4d\x3c\xb2\xa1": ("<", 1e9), b"\xa1\xb2\x3c\x4d": (">", 1e9)}
    if magic in kinds:
        yield from classic(data, *kinds[magic])
    elif magic == b"\x0a\x0d\x0d\x0a":
        yield from pcapng(data)
    else:
        raise CaptureError("This is not a pcap or pcapng file.")


def classic(data, order, precision):
    link, at = struct.unpack(order + "I", data[20:24])[0] & 0xFFFF, 24
    while at + 16 <= len(data):
        sec, part, size, _ = struct.unpack(order + "IIII", data[at:at + 16])
        at += 16
        if size > MAX_PACKET:
            raise CaptureError(f"Packet record at byte {at - 16} is damaged.")
        if at + size > len(data):
            return  # a capture that was cut off while being written
        yield sec + part / precision, data[at:at + size], link
        at += size


def pcapng(data):
    at, order, links = 0, "<", []
    while at + 12 <= len(data):
        if data[at:at + 4] == b"\x0a\x0d\x0d\x0a":
            order, links = ("<" if data[at + 8:at + 12] == b"\x4d\x3c\x2b\x1a" else ">"), []
        kind, size = struct.unpack(order + "II", data[at:at + 8])
        if size < 12 or size % 4 or at + size > len(data):
            return
        body = data[at + 8:at + size - 4]
        if kind == 1:
            links.append((struct.unpack(order + "H", body[:2])[0], resolution(body[8:], order)))
        elif kind == 6 and len(body) >= 20:
            face, high, low, length, _ = struct.unpack(order + "IIIII", body[:20])
            if face < len(links) and 20 + length <= len(body):
                yield ((high << 32) | low) / links[face][1], body[20:20 + length], links[face][0]
        at += size


def resolution(options, order):
    at = 0
    while at + 4 <= len(options):
        code, size = struct.unpack(order + "HH", options[at:at + 4])
        if code == 9 and size == 1:
            power = options[at + 4]
            return 2.0 ** (power & 0x7F) if power & 0x80 else 10.0 ** power
        if code == 0:
            break
        at += 4 + size + (-size % 4)
    return 1e6


def write(path: Path, packets: list[tuple[float, bytes]], link: int = ETHERNET) -> None:
    with path.open("wb") as out:
        out.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, MAX_PACKET, link))
        for when, packet in packets:
            micro = round(when * 1e6)
            out.write(struct.pack("<IIII", micro // 1_000_000, micro % 1_000_000, len(packet), len(packet)) + packet)
