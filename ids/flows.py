"""Follows conversations and rebuilds TCP streams, so an attack split across packets is still seen whole."""
from __future__ import annotations

from dataclasses import dataclass, field

from .decode import ACK, FIN, RST, SYN, Packet, dns, http, tls_name

LIMIT = 1 << 20
HALF = 1 << 31


@dataclass
class Stream:
    """One direction of a TCP connection."""
    next: int | None = None
    data: bytearray = field(default_factory=bytearray)
    waiting: dict[int, bytes] = field(default_factory=dict)
    overlaps: int = 0

    def add(self, seq: int, payload: bytes, syn: bool) -> bytes:
        """Returns the bytes that became readable because of this packet."""
        if syn:
            self.next = (seq + 1) % (1 << 32)
            return b""
        if not payload:
            return b""
        if self.next is None:
            self.next = seq
        if len(self.data) >= LIMIT:
            return b""
        ahead = (seq - self.next) % (1 << 32)
        if ahead and ahead < HALF:
            if len(self.waiting) < 512:
                self.waiting.setdefault(seq, payload)
            return b""
        fresh = self.take(seq, payload)
        # Something that was early may fit now.
        moved = True
        while moved and self.waiting:
            moved = False
            for at in list(self.waiting):
                if (self.next - at) % (1 << 32) < HALF:
                    fresh += self.take(at, self.waiting.pop(at))
                    moved = True
        self.data += fresh
        return fresh

    def take(self, seq: int, payload: bytes) -> bytes:
        """The first copy of a byte wins, so a later overlap cannot rewrite what was inspected."""
        behind = (self.next - seq) % (1 << 32)
        if behind:
            self.overlaps += 1
        new = payload[behind:]
        self.next = (self.next + len(new)) % (1 << 32)
        return new


@dataclass
class Flow:
    key: tuple
    client: str
    server: str
    cport: int
    port: int
    proto: str
    first: float
    last: float = 0.0
    packets: int = 0
    up: int = 0
    down: int = 0
    state: str = "new"
    app: str = ""
    detail: str = ""
    to_server: Stream = field(default_factory=Stream)
    to_client: Stream = field(default_factory=Stream)
    alerts: int = 0


class Table:
    def __init__(self):
        self.flows: dict[tuple, Flow] = {}
        self.done: list[Flow] = []

    def update(self, p: Packet) -> tuple[Flow, bool, bytes]:
        """Returns the flow, whether the packet goes to the server, and any newly readable bytes."""
        flow = self.flows.get(p.flow)
        opening = p.proto == "tcp" and p.flags & (SYN | ACK) == SYN
        if flow and (opening and flow.state in ("closed", "reset") or p.time - flow.last > 300):
            self.done.append(self.flows.pop(p.flow))
            flow = None
        if flow is None:
            # Without an opening packet, the lower port is almost always the service.
            forward = opening or p.proto != "tcp" and p.dport <= p.sport or not p.flags & SYN and p.dport < p.sport
            a, b = ((p.src, p.sport), (p.dst, p.dport)) if forward else ((p.dst, p.dport), (p.src, p.sport))
            flow = self.flows[p.flow] = Flow(p.flow, a[0], b[0], a[1], b[1], p.proto, p.time)
        up = (p.src, p.sport) == (flow.client, flow.cport)
        flow.last, flow.packets = p.time, flow.packets + 1
        if up:
            flow.up += len(p.payload)
        else:
            flow.down += len(p.payload)
        fresh = p.payload
        if p.proto == "tcp":
            stream = flow.to_server if up else flow.to_client
            fresh = stream.add(p.seq, p.payload, bool(p.flags & SYN))
            if p.flags & RST:
                flow.state = "refused" if flow.state == "new" else "reset"
            elif p.flags & FIN:
                flow.state = "closed"
            elif p.flags & SYN and p.flags & ACK:
                flow.state = "open"
            if fresh and not flow.app and up:
                if request := http(bytes(flow.to_server.data)):
                    flow.app, flow.detail = "http", f"{request['method']} {request['host']}{request['path']}"
                elif name := tls_name(bytes(flow.to_server.data)):
                    flow.app, flow.detail = "tls", name
        elif p.proto == "udp" and 53 in (p.sport, p.dport):
            if question := dns(p.payload):
                flow.app, flow.detail = "dns", question["name"]
        return flow, up, fresh

    def all(self) -> list[Flow]:
        return sorted(self.done + list(self.flows.values()), key=lambda f: f.first)
