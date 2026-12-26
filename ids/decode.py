"""Decodes packets from the link layer up. Damaged packets are reported, never trusted."""
from __future__ import annotations

import socket
import struct
from dataclasses import dataclass, field

FIN, SYN, RST, PSH, ACK = 1, 2, 4, 8, 16


@dataclass(slots=True)
class Packet:
    number: int
    time: float
    size: int
    src: str = ""
    dst: str = ""
    proto: str = "other"
    sport: int = 0
    dport: int = 0
    flags: int = 0
    seq: int = 0
    ttl: int = 0
    payload: bytes = b""
    problem: str = ""
    raw: bytes = field(default=b"", repr=False)
    arp: tuple | None = None

    @property
    def flow(self) -> tuple:
        a, b = (self.src, self.sport), (self.dst, self.dport)
        return (self.proto, *min(a, b), *max(a, b))


def decode(number: int, time: float, raw: bytes, link: int) -> Packet:
    p = Packet(number, time, len(raw), raw=raw)
    try:
        if link == 1:
            kind, at = struct.unpack("!H", raw[12:14])[0], 14
            while kind in (0x8100, 0x88A8):
                kind, at = struct.unpack("!H", raw[at + 2:at + 4])[0], at + 4
        elif link == 113:
            kind, at = struct.unpack("!H", raw[14:16])[0], 16
        elif link in (101, 12, 14):
            kind, at = (0x0800 if raw[0] >> 4 == 4 else 0x86DD), 0
        elif link == 0:
            kind, at = (0x0800 if raw[4] >> 4 == 4 else 0x86DD), 4
        else:
            p.problem = f"link type {link} is not supported"
            return p
        if kind == 0x0800:
            ipv4(p, raw[at:])
        elif kind == 0x86DD:
            ipv6(p, raw[at:])
        elif kind == 0x0806:
            arp(p, raw[at:])
    except (struct.error, IndexError, OSError, ValueError) as error:
        p.problem = p.problem or f"damaged packet ({error})"
    return p


def arp(p, data):
    operation, sender, address, _, target = struct.unpack("!6xH6s4s6s4s", data[:28])
    p.proto, p.src, p.dst = "arp", socket.inet_ntoa(address), socket.inet_ntoa(target)
    p.arp = ("reply" if operation == 2 else "request", sender.hex(":"))


def ipv4(p, data):
    first, _, total, _, fragment, p.ttl, proto = struct.unpack("!BBHHHBB", data[:10])
    head = (first & 15) * 4
    if first >> 4 != 4 or head < 20 or total < head:
        raise ValueError("bad IPv4 header")
    p.src, p.dst = socket.inet_ntoa(data[12:16]), socket.inet_ntoa(data[16:20])
    if fragment & 0x1FFF:
        p.proto, p.problem = "fragment", "a later IP fragment, not inspected"
        return
    transport(p, proto, data[head:total] if total <= len(data) else data[head:])


def ipv6(p, data):
    _, size, proto, p.ttl = struct.unpack("!IHBB", data[:8])
    p.src, p.dst = socket.inet_ntop(socket.AF_INET6, data[8:24]), socket.inet_ntop(socket.AF_INET6, data[24:40])
    rest = data[40:40 + size]
    while proto in (0, 43, 60):
        proto, rest = rest[0], rest[(rest[1] + 1) * 8:]
    transport(p, proto, rest)


def transport(p, proto, data):
    if proto == 6:
        p.proto = "tcp"
        p.sport, p.dport, p.seq, _, offset, p.flags = struct.unpack("!HHIIBB", data[:14])
        head = (offset >> 4) * 4
        if head < 20 or head > len(data):
            raise ValueError("bad TCP header")
        p.payload = data[head:]
    elif proto == 17:
        p.proto = "udp"
        p.sport, p.dport, size = struct.unpack("!HHH", data[:6])
        p.payload = data[8:max(8, size)]
    elif proto in (1, 58):
        p.proto, p.payload = "icmp", data[8:]
        p.sport = data[0]
    else:
        p.proto = f"ip-{proto}"


def dns(payload: bytes) -> dict | None:
    """Reads the first question. Compression pointers are followed with a limit, so a loop cannot trap the reader."""
    try:
        _, flags, questions = struct.unpack("!HHH", payload[:6])
        if questions != 1:
            return None
        labels, at, jumps = [], 12, 0
        while size := payload[at]:
            if size >= 0xC0:
                at, jumps = ((size & 0x3F) << 8) | payload[at + 1], jumps + 1
                if jumps > 8:
                    return None
                continue
            if size > 63 or at + 1 + size > len(payload):
                return None
            labels.append(payload[at + 1:at + 1 + size].decode("ascii", "replace"))
            at += size + 1
        return {"name": ".".join(labels).lower(), "type": struct.unpack("!H", payload[at + 1:at + 3])[0], "response": bool(flags & 0x8000), "code": flags & 15}
    except (struct.error, IndexError):
        return None


def http(stream: bytes) -> dict | None:
    line, _, rest = stream.partition(b"\r\n")
    parts = line.split(b" ")
    if b"\r\n\r\n" in stream and len(parts) == 3 and parts[2].startswith(b"HTTP/1") and parts[0].isalpha():
        headers = dict(x.split(b":", 1) for x in rest.partition(b"\r\n\r\n")[0].split(b"\r\n") if b":" in x)
        low = {k.lower(): v.strip().decode("latin-1") for k, v in headers.items()}
        return {"method": parts[0].decode(), "path": parts[1].decode("latin-1"), "host": low.get(b"host", ""), "agent": low.get(b"user-agent", "")}
    return None


def tls_name(stream: bytes) -> str | None:
    """The server name a browser asks for, read from the first message of a TLS connection."""
    try:
        if stream[0] != 22 or stream[5] != 1:
            return None
        at = 43
        at += 1 + stream[at]
        at += 2 + struct.unpack("!H", stream[at:at + 2])[0]
        at += 1 + stream[at]
        end = at + 2 + struct.unpack("!H", stream[at:at + 2])[0]
        at += 2
        while at + 4 <= end:
            kind, size = struct.unpack("!HH", stream[at:at + 4])
            if kind == 0:
                length = struct.unpack("!H", stream[at + 7:at + 9])[0]
                return stream[at + 9:at + 9 + length].decode("ascii")
            at += 4 + size
    except (struct.error, IndexError, UnicodeDecodeError):
        pass
    return None
