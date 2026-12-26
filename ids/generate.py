"""Builds a capture of a fictional office, packet by packet, with correct checksums.

Outside addresses come from ranges reserved for documentation. The attack text is plain data written to a file.
Nothing is sent over a network.
"""
from __future__ import annotations

import random
import socket
import struct
from pathlib import Path

from . import pcap
from .decode import ACK, FIN, PSH, RST, SYN

T0 = 1796720400.0  # 8 December 2026, 13:00 in Abu Dhabi
WEB, FILES, DNS, GATEWAY = "10.20.0.10", "10.20.0.20", "10.20.0.53", "10.20.0.1"
CLIENTS = [f"10.20.1.{n}" for n in range(11, 23)]
SITES = {"www.news.example": "198.51.100.10", "mail.example": "198.51.100.11", "cdn.example": "198.51.100.12", "maps.example": "198.51.100.13", "updates.example": "198.51.100.14"}
BLOCKED = "c2-lab.example"


def checksum(data: bytes) -> int:
    data += b"\0" * (len(data) % 2)
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def mac(ip: str) -> bytes:
    return b"\x02\x00" + socket.inet_aton(ip) if ip.startswith("10.20.") else b"\x02\x00" + socket.inet_aton(GATEWAY)


def ip_packet(src, dst, proto, body, ident=0, ttl=64):
    a, b = socket.inet_aton(src), socket.inet_aton(dst)
    head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), ident, 0x4000, ttl, proto, 0, a, b)
    return mac(dst) + mac(src) + b"\x08\x00" + head[:10] + struct.pack("!H", checksum(head)) + head[12:] + body


def tcp_packet(src, sport, dst, dport, seq, ack, flags, payload=b""):
    head = struct.pack("!HHIIBBHHH", sport, dport, seq % 2**32, ack % 2**32, 0x50, flags, 64240, 0, 0)
    pseudo = socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack("!BBH", 0, 6, 20 + len(payload))
    return ip_packet(src, dst, 6, head[:16] + struct.pack("!H", checksum(pseudo + head + payload)) + head[18:] + payload)


def udp_packet(src, sport, dst, dport, payload):
    head = struct.pack("!HHH", sport, dport, 8 + len(payload))
    pseudo = socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack("!BBH", 0, 17, 8 + len(payload))
    return ip_packet(src, dst, 17, head + struct.pack("!H", checksum(pseudo + head + b"\0\0" + payload) or 0xFFFF) + payload)


def icmp_packet(src, dst, kind, payload):
    head = struct.pack("!BBHHH", kind, 0, 0, 7, 1)
    return ip_packet(src, dst, 1, head[:2] + struct.pack("!H", checksum(head + payload)) + head[4:] + payload)


def question(ident, name, answer=None, code=0):
    body = b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\0" + struct.pack("!HH", 1, 1)
    if answer is None and not code:
        return struct.pack("!HHHHHH", ident, 0x0100, 1, 0, 0, 0) + body
    extra = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 300, 4) + socket.inet_aton(answer) if answer else b""
    return struct.pack("!HHHHHH", ident, 0x8180 | code, 1, bool(answer), 0, 0) + body + extra


def client_hello(r, name):
    host = name.encode()
    sni = struct.pack("!HHHBH", 0, len(host) + 5, len(host) + 3, 0, len(host)) + host
    body = b"\x03\x03" + r.randbytes(32) + b"\0" + b"\x00\x04\x13\x01\x13\x02" + b"\x01\0" + struct.pack("!H", len(sni)) + sni
    hand = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hand)) + hand


class Builder:
    def __init__(self, seed=11):
        self.r = random.Random(seed)
        self.packets: list[tuple[float, bytes]] = []

    def put(self, t, raw):
        self.packets.append((T0 + t, raw))

    def lookup(self, t, src, name, answer="198.51.100.10", code=0):
        port, ident = self.r.randint(20000, 60000), self.r.randint(1, 65000)
        self.put(t, udp_packet(src, port, DNS, 53, question(ident, name)))
        self.put(t + 0.012, udp_packet(DNS, 53, src, port, question(ident, name, None if code else answer, code)))

    def connect(self, t, src, dst, port, send=(), back=(), sport=None, shuffle=False, close=True):
        """A complete TCP conversation. `send` and `back` are lists of segments."""
        r = self.r
        sport = sport or r.randint(20000, 60000)
        a, b = r.randrange(2**32), r.randrange(2**32)
        self.put(t, tcp_packet(src, sport, dst, port, a, 0, SYN))
        self.put(t + 0.01, tcp_packet(dst, port, src, sport, b, a + 1, SYN | ACK))
        self.put(t + 0.02, tcp_packet(src, sport, dst, port, a + 1, b + 1, ACK))
        a, b, t = a + 1, b + 1, t + 0.03
        ready = []
        for part in send:
            ready.append(tcp_packet(src, sport, dst, port, a, b, PSH | ACK, part))
            a += len(part)
        if shuffle:
            ready = ready[1:] + ready[:1] if len(ready) > 2 else ready[::-1]
        for raw in ready:
            self.put(t, raw)
            t += 0.004
        if ready:
            self.put(t, tcp_packet(dst, port, src, sport, b, a, ACK))
        for part in back:
            t += 0.006
            self.put(t, tcp_packet(dst, port, src, sport, b, a, PSH | ACK, part))
            b += len(part)
        if close:
            t += 0.02
            self.put(t, tcp_packet(src, sport, dst, port, a, b, FIN | ACK))
            self.put(t + 0.01, tcp_packet(dst, port, src, sport, b, a + 1, FIN | ACK))
            self.put(t + 0.02, tcp_packet(src, sport, dst, port, a + 1, b + 1, ACK))

    def http(self, t, src, dst, path, reply=b"<html>ok</html>", status="200 OK", headers="", host="clinic.example", pieces=1, shuffle=False, method="GET", body=b""):
        text = f"{method} {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\n{headers}\r\n".encode() + body
        step = max(1, -(-len(text) // pieces))
        answer = f"HTTP/1.1 {status}\r\nContent-Length: {len(reply)}\r\n\r\n".encode() + reply
        self.connect(t, src, dst, 80, [text[i:i + step] for i in range(0, len(text), step)], [answer[i:i + 1400] for i in range(0, len(answer), 1400)], shuffle=shuffle)


def normal(b: Builder, length=600):
    r = b.r
    for src in CLIENTS:
        for _ in range(16):
            t, name = r.uniform(0, length), r.choice(list(SITES))
            b.lookup(t, src, name, SITES[name])
            b.connect(t + 0.05, src, SITES[name], 443, [client_hello(r, name), r.randbytes(r.randint(80, 500))], [r.randbytes(r.randint(200, 1400)) for _ in range(r.randint(1, 6))])
        for _ in range(3):
            b.connect(r.uniform(0, length), src, FILES, 445, [r.randbytes(120)], [r.randbytes(900)])
    for _ in range(90):
        b.http(r.uniform(0, length), f"192.0.2.{r.randint(2, 200)}", WEB, r.choice(["/", "/doctors", "/news?page=2", "/css/../css/site.css", "/union/select-committee"]))
    for n in range(20):
        ip = r.choice(CLIENTS)
        b.put(r.uniform(0, length), b"\xff" * 6 + mac(ip) + b"\x08\x06" + struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 1, mac(ip), socket.inet_aton(ip), b"\0" * 6, socket.inet_aton(GATEWAY)))
        b.put(r.uniform(0, length), mac(ip) + mac(GATEWAY) + b"\x08\x06" + struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 2, mac(GATEWAY), socket.inet_aton(GATEWAY), mac(ip), socket.inet_aton(ip)))
    for _ in range(6):
        b.put(r.uniform(0, length), icmp_packet("192.0.2.9", WEB, 8, b"abcdefgh" * 7))
    for n in range(5):  # a harmless program that checks for updates, but not at a fixed pace
        b.connect(20 + n * 90 + r.uniform(-40, 40), CLIENTS[2], SITES["updates.example"], 443, [client_hello(r, "updates.example")], [r.randbytes(300)])


def attacks(b: Builder):
    r, intruder = b.r, "203.0.113.66"
    for n, port in enumerate(r.sample(range(1, 1024), 60)):
        at = 60 + n * 0.15
        b.put(at, tcp_packet(intruder, 41000 + n, WEB, port, n * 1000, 0, SYN))
        b.put(at + 0.01, tcp_packet(WEB, port, intruder, 41000 + n, 0, n * 1000 + 1, RST | ACK))
    account = b"root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
    # The request is cut into small segments that arrive out of order, so no single packet holds the pattern.
    b.http(95, intruder, WEB, "/download?file=../../../../etc/passwd", account, pieces=14, shuffle=True)
    b.http(110, intruder, WEB, "/doctors?id=1+UNION+SELECT+name,hash+FROM+users", b"error", "500 Error", pieces=3)
    b.http(118, intruder, WEB, "/cgi-bin/status", b"", "404 Not Found", headers="X-Test: () { :;}; /bin/echo lab\r\n")
    for n in range(30):
        b.connect(150 + n * 1.3, "203.0.113.70", FILES, 22, [b"SSH-2.0-client\r\n"], [b"SSH-2.0-server\r\n", r.randbytes(60)])
    victim = CLIENTS[4]
    program = b"MZ" + b"\0" * 62 + b"This program cannot be run in DOS mode.\r\n" + b"training sample, not a program " * 120
    b.http(230, victim, "203.0.113.80", "/tools/viewer.exe", program, host="files.c2-lab.example")
    b.lookup(229, victim, "files." + BLOCKED, "203.0.113.80")
    for n in range(24):
        b.connect(250 + n * 14 + r.uniform(-0.5, 0.5), victim, "203.0.113.80", 8443, [r.randbytes(90)], [r.randbytes(40)])
    letters = "abcdefghijklmnopqrstuvwxyz234567"
    for n in range(70):
        b.lookup(300 + n * 1.5, CLIENTS[7], "".join(r.choices(letters, k=30)) + ".t1.sync-cdn.example", code=3)
    thief = b"\x02\x00\xde\xad\xbe\xef"
    for n in range(8):
        for ip in CLIENTS[:3]:
            b.put(420 + n * 2, mac(ip) + thief + b"\x08\x06" + struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 2, thief, socket.inet_aton(GATEWAY), mac(ip), socket.inet_aton(ip)))
    b.put(500, icmp_packet("203.0.113.90", WEB, 8, b"A" * 1200))
    b.connect(520, "203.0.113.71", FILES, 21, [b"USER root\r\n"], [b"331 Password required\r\n"])


EXPECTED = {1000101, 1000102, 1000103, 1000104, 1000105, 1000107, 1000108, 1000109, 1000110, 2000101, 2000103, 2000104, 2000105}


def write(path: Path, seed: int = 11, with_attacks: bool = True) -> int:
    b = Builder(seed)
    normal(b)
    if with_attacks:
        attacks(b)
    b.packets.sort(key=lambda x: x[0])
    path.parent.mkdir(parents=True, exist_ok=True)
    pcap.write(path, b.packets)
    return len(b.packets)
