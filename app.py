"""Tripline command line.

  python app.py                    build the sample capture if needed and open the interface
  python app.py inspect FILE       inspect your own pcap or pcapng file and print the alerts
  python app.py demo               write the recorded copy used by the portfolio
"""
from __future__ import annotations

import argparse
import base64
import json
import sys
import threading
import time
from collections import Counter
from pathlib import Path

from ids import engine, generate, pcap, rules
from webapp import ApiError, serve

ROOT = Path(__file__).resolve().parent
SAMPLE, RULES, PORT = ROOT / "data" / "office.pcap", ROOT / "rules" / "local.rules", 8102
ORDER = ["critical", "high", "medium", "low"]


class Sensor:
    def __init__(self, capture: Path):
        self.lock = threading.Lock()
        self.name, self.data = capture.name, capture.read_bytes()
        self.text = RULES.read_text(encoding="utf-8")
        self.inspect()

    def inspect(self):
        started = time.perf_counter()
        self.report = engine.inspect(self.data, self.text)
        self.took = time.perf_counter() - started

    def overview(self, _=None) -> dict:
        r = self.report
        first, size = int(r.first), int(r.last) - int(r.first) + 1
        step = max(1, -(-size // 120))
        traffic, alerts = [0] * -(-size // step), [0] * -(-size // step)
        for second, (packets, _) in r.seconds.items():
            traffic[(second - first) // step] += packets
        for a in r.alerts:
            alerts[(int(a["time"]) - first) // step] += 1
        check = ROOT / "docs" / "cross_check.json"
        return {"name": self.name, "packets": r.packets, "bytes": r.bytes, "flows": len(r.flows), "alerts": len(r.alerts), "took": round(self.took, 3), "first": r.first, "last": r.last, "step": step,
                "traffic": traffic, "marks": alerts, "protocols": r.protocols, "problems": r.problems, "severity": Counter(a["severity"] for a in r.alerts),
                "checked": json.loads(check.read_text(encoding="utf-8"))["office"] if check.exists() and self.name == SAMPLE.name else None}

    def alerts(self, _=None) -> list[dict]:
        return sorted(self.report.alerts, key=lambda a: (ORDER.index(a["severity"]), a["time"]))

    def flows(self, _=None) -> list[dict]:
        keep = ("client", "cport", "server", "port", "proto", "first", "last", "packets", "up", "down", "state", "app", "detail", "alerts")
        ranked = sorted(self.report.flows, key=lambda f: (-f.alerts, -(f.up + f.down)))[:250]
        return [{k: getattr(f, k) for k in keep} | {"out_of_order": f.to_server.overlaps + f.to_client.overlaps} for f in ranked]

    def graph(self, _=None) -> dict:
        links: dict[tuple, list[int]] = {}
        for f in self.report.flows:
            item = links.setdefault((f.client, f.server), [0, 0])
            item[0] += f.up + f.down
            item[1] += 1
        bad = {}
        for a in self.report.alerts:
            for end in (a["src"].split(":")[0], a["dst"].split(":")[0]):
                level = ORDER.index(a["severity"])
                bad[end] = min(bad.get(end, 9), level)
        home = [line.split()[2] for line in self.text.splitlines() if line.startswith("var HOME_NET")]
        inside = rules.Address(home[0], {}) if home else None
        nodes = {ip for pair in links for ip in pair}
        return {"nodes": [{"ip": n, "inside": bool(inside and inside.has(n)), "level": ORDER[bad[n]] if n in bad else None} for n in sorted(nodes)],
                "links": [{"a": a, "b": b, "bytes": size, "count": count} for (a, b), (size, count) in links.items()]}

    def rules(self, _=None) -> dict:
        hits = Counter()
        for a in self.report.alerts:
            hits[a["sid"]] += 1
        return {"text": self.text, "rules": [{"sid": r.sid, "msg": r.msg, "severity": r.severity, "kind": r.classtype, "hits": hits[r.sid], "text": r.text} for r in rules.parse(self.text)]}

    def change(self, args: dict) -> dict:
        """Runs edited rules or another capture. Nothing is kept unless the whole run works."""
        with self.lock:
            before = self.data, self.name, self.text
            try:
                if "rules" in args:
                    self.text = str(args["rules"])[:200_000]
                if "file" in args:
                    self.data, self.name = base64.b64decode(args["file"], validate=True), str(args.get("name", "capture"))[:120]
                self.inspect()
            except (rules.RuleError, pcap.CaptureError, ValueError) as error:
                self.data, self.name, self.text = before
                raise ApiError(str(error)) from error
            return self.overview()


def main() -> int:
    cli = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    cli.add_argument("command", nargs="?", default="serve", choices=["serve", "inspect", "demo"])
    cli.add_argument("file", nargs="?")
    cli.add_argument("--port", type=int, default=PORT)
    cli.add_argument("--no-browser", action="store_true")
    args = cli.parse_args()
    if not SAMPLE.exists():
        print("Building the sample capture…")
        generate.write(SAMPLE)
        generate.write(SAMPLE.with_name("quiet.pcap"), with_attacks=False)
    try:
        sensor = Sensor(Path(args.file) if args.file else SAMPLE)
    except (OSError, pcap.CaptureError) as error:
        print(error, file=sys.stderr)
        return 2
    if args.command == "inspect":
        r = sensor.report
        print(f"{r.packets} packets, {len(r.flows)} conversations, {len(r.alerts)} alerts in {sensor.took:.2f} s")
        for a in sensor.alerts():
            print(f"{a['severity']:9}{a['sid']}  {a['title']}  {a['src']} to {a['dst']}. {a['reason']}")
        return 0
    get = {"overview": sensor.overview, "alerts": sensor.alerts, "flows": sensor.flows, "graph": sensor.graph, "rules": sensor.rules}
    if args.command == "demo":
        from demo import write_demo
        write_demo(ROOT, get, [(k, {}) for k in get])
        return 0
    serve(ROOT / "web", get, {"change": sensor.change}, args.port, "Tripline", not args.no_browser)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
