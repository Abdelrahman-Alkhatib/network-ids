"""Finds attacks that no single packet shows: scans, tunnels, regular check-ins and address spoofing."""
from __future__ import annotations

import math
from collections import Counter, defaultdict
from statistics import mean, median, pstdev

from .decode import ACK, SYN, dns


def entropy(text: str) -> float:
    counts = Counter(text)
    return -sum(n / len(text) * math.log2(n / len(text)) for n in counts.values()) if text else 0.0


class Behaviour:
    PORTS, HOSTS, SCAN_WINDOW = 20, 20, 60
    TUNNEL_NAMES, TUNNEL_ENTROPY = 30, 3.4
    BEACON_CHECKS, BEACON_JITTER = 8, 0.12

    def __init__(self, inside):
        self.inside = inside
        self.touched: dict = defaultdict(dict)
        self.owners: dict = {}
        self.names: dict = defaultdict(dict)
        self.starts: dict = defaultdict(list)
        self.told: set = set()

    def once(self, key, *alert):
        if key in self.told:
            return []
        self.told.add(key)
        return [alert]

    def packet(self, p) -> list[tuple]:
        """Returns (sid, title, class, source, target, reason)."""
        if p.arp and p.arp[0] == "reply":
            owner = self.owners.setdefault(p.src, p.arp[1])
            if owner != p.arp[1]:
                return self.once(("arp", p.src), 2000104, "Two machines claim one address", "spoofing", p.src, p.dst, f"{p.src} belonged to {owner}, then {p.arp[1]} claimed it.")
        if p.proto == "tcp" and p.flags & (SYN | ACK) == SYN:
            self.starts[p.src, p.dst, p.dport].append(p.time)
            seen = self.touched[p.src]
            seen[p.dst, p.dport] = p.time
            if len(seen) >= self.PORTS:
                recent = [k for k, t in seen.items() if t >= p.time - self.SCAN_WINDOW]
                for old in [k for k, t in seen.items() if t < p.time - self.SCAN_WINDOW]:
                    del seen[old]
                ports, hosts = {k[1] for k in recent if k[0] == p.dst}, {k[0] for k in recent if k[1] == p.dport}
                if len(ports) >= self.PORTS:
                    return self.once(("ports", p.src, p.dst), 2000101, "One address tried many ports", "scan", p.src, p.dst, f"{len(ports)} different ports on {p.dst} within {self.SCAN_WINDOW} seconds.")
                if len(hosts) >= self.HOSTS:
                    return self.once(("hosts", p.src, p.dport), 2000102, "One address tried many machines", "scan", p.src, f"port {p.dport}", f"{len(hosts)} machines on port {p.dport} within {self.SCAN_WINDOW} seconds.")
        if p.proto == "udp" and p.dport == 53 and (q := dns(p.payload)) and not q["response"]:
            labels = q["name"].split(".")
            if len(labels) > 2:
                parent = ".".join(labels[-2:])
                names = self.names[p.src, parent]
                names[".".join(labels[:-2])] = p.time
                if len(names) >= self.TUNNEL_NAMES:
                    average = mean(entropy(n) for n in names)
                    if average >= self.TUNNEL_ENTROPY:
                        return self.once(("tunnel", p.src, parent), 2000103, "Data hidden in name lookups", "tunnel", p.src, parent, f"{len(names)} unique names under {parent}, averaging {average:.1f} bits of randomness per letter.")
        return []

    def finish(self) -> list[tuple]:
        """Regular check-ins can only be judged once the capture is complete."""
        found = []
        for (src, dst, port), times in self.starts.items():
            if len(times) < self.BEACON_CHECKS or not self.inside(src) or self.inside(dst):
                continue
            gaps = [b - a for a, b in zip(times, times[1:])]
            middle = median(gaps)
            jitter = pstdev(gaps) / mean(gaps) if mean(gaps) else 1
            if middle >= 5 and jitter <= self.BEACON_JITTER:
                found.append((times[-1], 2000105, "Regular check-ins to one outside address", "beacon", src, f"{dst}:{port}", f"{len(times)} connections, {middle:.0f} seconds apart, varying by {jitter:.0%}."))
        return found
