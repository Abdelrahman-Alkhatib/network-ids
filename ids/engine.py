"""Runs a capture through decoding, stream rebuilding, rules and behaviour checks."""
from __future__ import annotations

import ipaddress
from collections import Counter, defaultdict

from . import behaviour, decode, flows, pcap, rules


class Report:
    def __init__(self):
        self.packets = self.bytes = 0
        self.protocols: Counter = Counter()
        self.problems: Counter = Counter()
        self.alerts: list[dict] = []
        self.flows: list[flows.Flow] = []
        self.seconds: dict[int, list[int]] = defaultdict(lambda: [0, 0])
        self.names: Counter = Counter()
        self.first = self.last = 0.0


def inspect(data: bytes, rule_text: str) -> Report:
    active, report = rules.parse(rule_text), Report()
    home = [ipaddress.ip_network(line.split()[2]) for line in rule_text.splitlines() if line.startswith("var HOME_NET")]
    known: dict[str, bool] = {}

    def inside(ip: str) -> bool:
        if ip not in known:
            address = ipaddress.ip_address(ip)
            known[ip] = any(address in n for n in home)
        return known[ip]

    matcher, watch, table = rules.Matcher(active), behaviour.Behaviour(inside), flows.Table()
    open_alerts: dict[tuple, dict] = {}

    def alert(key, when, sid, title, kind, src, dst, reason, packet=None, places=(), shown=b"", flow=None):
        if key in open_alerts:
            open_alerts[key]["count"] += 1
            open_alerts[key]["last"] = when
            return
        first = max(0, places[0][0] - 48) if places else 0
        item = open_alerts[key] = {"id": len(report.alerts) + 1, "time": when, "last": when, "sid": sid, "title": title, "kind": kind, "severity": rules.SEVERITY.get(kind, "medium"),
                                   "src": src, "dst": dst, "reason": reason, "packet": packet, "count": 1, "bytes": shown[first:first + 320].hex(), "start": first, "marks": [list(p) for p in places]}
        report.alerts.append(item)
        if flow:
            flow.alerts += 1

    for number, (when, raw, link) in enumerate(pcap.read(data), 1):
        p = decode.decode(number, when, raw, link)
        report.first, report.last = report.first or when, when
        report.packets, report.bytes = number, report.bytes + len(raw)
        report.protocols[p.proto] += 1
        bucket = report.seconds[int(when)]
        bucket[0] += 1
        if p.problem:
            report.problems[p.problem] += 1
        if not p.src:
            continue
        before = len(report.alerts)
        for sid, title, kind, src, dst, reason in watch.packet(p):
            alert((sid, src, dst), when, sid, title, kind, src, dst, reason, number)
        if p.proto in ("tcp", "udp", "icmp"):
            flow, up, fresh = table.update(p)
            if p.proto == "udp" and p.dport == 53 and (q := decode.dns(p.payload)):
                report.names[q["name"]] += 1
            stream = bytes((flow.to_server if up else flow.to_client).data) if p.proto == "tcp" and fresh else b""
            # A TCP packet that adds no new readable data cannot complete a pattern. It can still match on flags alone.
            for rule, places, shown in matcher.check(p, flow, up, stream):
                if p.proto == "tcp" and (rule.contents or rule.pcre) and not fresh:
                    continue
                key = (rule.sid, p.src, p.dst) if rule.limit or not rule.contents else (rule.sid, p.flow, flow.first)
                note = f"{len(places)} pattern{'s' * (len(places) != 1)} found in the {'rebuilt stream' if stream else 'packet'}." if places else "Every condition in the rule header was met." if not rule.limit else f"More than {rule.limit[1]} connections in {rule.limit[2]:.0f} seconds."
                alert(key, when, rule.sid, rule.msg, rule.classtype, f"{p.src}:{p.sport}" if p.sport and p.proto != "icmp" else p.src, f"{p.dst}:{p.dport}" if p.dport else p.dst, note, number, places, shown, flow)
        bucket[1] += len(report.alerts) - before
    for when, sid, title, kind, src, dst, reason in watch.finish():
        alert((sid, src, dst), when, sid, title, kind, src, dst, reason)
    report.flows = table.all()
    report.alerts.sort(key=lambda a: a["time"])
    return report
