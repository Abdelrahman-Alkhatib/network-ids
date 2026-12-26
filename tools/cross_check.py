"""Compares Tripline with TShark and Suricata on the same capture and the same rules.

Needs both programs installed (on Ubuntu: apt install tshark suricata). The application itself does not need them.
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from ids import engine  # noqa: E402


def run(*args) -> str:
    return subprocess.run(args, capture_output=True, text=True, check=True).stdout


def fields(capture, show, *names) -> list[list[str]]:
    args = [x for n in names for x in ("-e", n)]
    return [line.split("\t") for line in run("tshark", "-r", str(capture), "-Y", show, "-T", "fields", *args).splitlines()]


def rebuilt(capture, number) -> tuple[bytes, bytes]:
    """Both directions of one TCP stream as TShark rebuilds it."""
    up, down = "", ""
    for line in run("tshark", "-r", str(capture), "-q", "-z", f"follow,tcp,raw,{number}").splitlines():
        if set(line.strip()) <= set("0123456789abcdef") and line.strip():
            if line.startswith("\t"):
                down += line.strip()
            else:
                up += line.strip()
    return bytes.fromhex(up), bytes.fromhex(down)


def suricata(capture, rules: str) -> Counter:
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder)
        lines = [x for x in rules.splitlines() if x.startswith("alert")]
        (path / "test.rules").write_text("\n".join(lines) + "\n")
        kinds = {x.split("classtype:")[1].split(";")[0] for x in lines}
        (path / "classification.config").write_text("".join(f"config classification: {k},{k},2\n" for k in kinds))
        done = subprocess.run(["suricata", "-r", str(capture), "-S", str(path / "test.rules"), "-l", folder, "-k", "all", "--runmode", "single", "--set", "vars.address-groups.HOME_NET=[10.20.0.0/16]",
                               "--set", "vars.address-groups.EXTERNAL_NET=!$HOME_NET", "--set", f"classification-file={path / 'classification.config'}"], capture_output=True, text=True)
        if "error" in (done.stdout + done.stderr).lower():
            print(done.stdout[-1500:], done.stderr[-1500:])
        hits = [json.loads(x) for x in (path / "eve.json").read_text().splitlines()]
        return Counter(x["alert"]["signature_id"] for x in hits if x["event_type"] == "alert" and x["alert"]["signature_id"] >= 1000000)


def main() -> dict:
    result = {}
    rules = (ROOT / "rules" / "local.rules").read_text(encoding="utf-8")
    for name in ("office", "quiet"):
        capture = ROOT / "data" / f"{name}.pcap"
        ours = engine.inspect(capture.read_bytes(), rules)
        checks = {"packets": (ours.packets, len(fields(capture, "frame", "frame.number")))}
        for proto in ("tcp", "udp", "arp", "icmp"):
            checks[f"{proto} packets"] = (ours.protocols[proto], len(fields(capture, proto, "frame.number")))
        tcp = [f for f in ours.flows if f.proto == "tcp"]
        streams = {(r[1], r[2], r[3], r[4]): int(r[0]) for r in fields(capture, "tcp.flags.syn==1 && tcp.flags.ack==0", "tcp.stream", "ip.src", "tcp.srcport", "ip.dst", "tcp.dstport")}
        checks["tcp conversations"] = (len(tcp), len(streams))
        checks["name lookups"] = (sum(ours.names.values()), len(fields(capture, "dns.flags.response==0", "dns.qry.name")))
        names = Counter(r[0].lower() for r in fields(capture, "dns.flags.response==0", "dns.qry.name"))
        checks["same names looked up"] = (sum((ours.names & names).values()), sum(names.values()))
        web = [f for f in tcp if f.port in (80, 21, 22)]
        same = sum((bytes(f.to_server.data), bytes(f.to_client.data)) == rebuilt(capture, streams[f.client, str(f.cport), f.server, str(f.port)]) for f in web)
        checks["identical rebuilt streams"] = (same, len(web))
        theirs = suricata(capture, rules)
        checks["same rules fired as Suricata"] = (sorted({a["sid"] for a in ours.alerts if a["sid"] < 2000000}), sorted(theirs))
        result[name] = {k: {"tripline": a, "reference": b, "agree": a == b} for k, (a, b) in checks.items()}
    (ROOT / "docs" / "cross_check.json").write_text(json.dumps(result, indent=1), encoding="utf-8")
    for name, checks in result.items():
        for check, v in checks.items():
            print(f"{'ok ' if v['agree'] else 'NO '} {name:7}{check:32}{v['tripline']} / {v['reference']}")
    return result


if __name__ == "__main__":
    raise SystemExit(0 if all(v["agree"] for c in main().values() for v in c.values()) else 1)
