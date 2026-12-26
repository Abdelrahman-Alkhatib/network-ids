"""Parses and evaluates a useful part of the Snort 2 rule language."""
from __future__ import annotations

import ipaddress
import re
from collections import defaultdict, deque
from dataclasses import dataclass, field

HEADER = re.compile(r"^alert\s+(tcp|udp|icmp|ip)\s+(\S+)\s+(\S+)\s+(->|<>)\s+(\S+)\s+(\S+)\s*\((.*)\)\s*$", re.S)
FLAG_BITS = {"F": 1, "S": 2, "R": 4, "P": 8, "A": 16, "U": 32}
SEVERITY = {"web-attack": "high", "data-leak": "critical", "password-guessing": "high", "suspicious-download": "high", "command-and-control": "critical",
            "unusual-traffic": "low", "policy": "medium", "scan": "medium", "spoofing": "critical", "tunnel": "critical", "beacon": "high"}


class RuleError(ValueError):
    pass


@dataclass
class Content:
    pattern: bytes
    negated: bool = False
    nocase: bool = False
    offset: int = 0
    depth: int | None = None
    distance: int | None = None
    within: int | None = None


@dataclass
class Rule:
    text: str
    proto: str
    src: "Address"
    sport: "Port"
    dst: "Address"
    dport: "Port"
    both: bool
    msg: str = ""
    sid: int = 0
    rev: int = 1
    classtype: str = "policy"
    contents: list[Content] = field(default_factory=list)
    pcre: list[tuple[re.Pattern, bool]] = field(default_factory=list)
    to_server: bool | None = None
    established: bool = False
    flags: tuple[int, bool] | None = None
    dsize: tuple[str, int, int] | None = None
    limit: tuple[str, int, float] | None = None

    @property
    def severity(self) -> str:
        return SEVERITY.get(self.classtype, "medium")


class Address:
    def __init__(self, text: str, names: dict[str, str]):
        self.negated = text.startswith("!")
        text = text.lstrip("!")
        if text.startswith("$"):
            if text[1:] not in names:
                raise RuleError(f"{text} is not defined.")
            inner = Address(names[text[1:]], names)
            self.negated ^= inner.negated
            self.nets = inner.nets
        elif text == "any":
            self.nets = None
            if self.negated:
                raise RuleError("!any can never match.")
        else:
            try:
                self.nets = [ipaddress.ip_network(x, strict=False) for x in text.strip("[]").split(",")]
            except ValueError as error:
                raise RuleError(f"{text} is not an address.") from error
        self.cache: dict[str, bool] = {}

    def has(self, ip: str) -> bool:
        if self.nets is None:
            return True
        if ip not in self.cache:
            address = ipaddress.ip_address(ip)
            self.cache[ip] = any(address in n for n in self.nets) != self.negated
        return self.cache[ip]


class Port:
    def __init__(self, text: str):
        self.negated = text.startswith("!")
        self.ranges = None
        body = text.lstrip("!")
        if body == "any":
            return
        try:
            self.ranges = []
            for part in body.strip("[]").split(","):
                low, _, high = part.partition(":")
                self.ranges.append((int(low or 0), int(high or 65535) if ":" in part else int(low)))
        except ValueError as error:
            raise RuleError(f"{text} is not a port.") from error

    def has(self, port: int) -> bool:
        return self.ranges is None or any(a <= port <= b for a, b in self.ranges) != self.negated


def split_options(text: str) -> list[tuple[str, str]]:
    """Semicolons inside quotation marks, and escaped ones, belong to the value."""
    parts, now, quoted, escaped = [], "", False, False
    for c in text:
        if escaped:
            now, escaped = now + c, False
        elif c == "\\":
            now, escaped = now + c, True
        elif c == '"':
            now, quoted = now + c, not quoted
        elif c == ";" and not quoted:
            parts.append(now.strip())
            now = ""
        else:
            now += c
    if now.strip() or quoted:
        raise RuleError("Every option must end with a semicolon.")
    return [tuple(x.strip() for x in (p.partition(":")[0], p.partition(":")[2])) for p in parts if p]


def pattern(text: str) -> bytes:
    """`GET |0D 0A|` mixes text with bytes written in hexadecimal."""
    out, hexed = bytearray(), False
    for i, piece in enumerate(re.split(r"(?<!\\)\|", text)):
        hexed = i % 2 == 1
        try:
            out += bytes.fromhex(piece) if hexed else re.sub(r"\\(.)", r"\1", piece).encode("latin-1")
        except ValueError as error:
            raise RuleError(f"|{piece}| is not hexadecimal.") from error
    if hexed or not out:
        raise RuleError("A content pattern is empty or not closed.")
    return bytes(out)


def parse_rule(line: str, names: dict[str, str]) -> Rule:
    m = HEADER.match(line)
    if not m:
        raise RuleError("The start of the rule is not in the form: alert tcp source port -> destination port (options)")
    proto, src, sport, way, dst, dport, body = m.groups()
    rule = Rule(line, proto, Address(src, names), Port(sport), Address(dst, names), Port(dport), way == "<>")
    for name, value in split_options(body):
        try:
            option(rule, name, value)
        except (ValueError, IndexError) as error:
            if isinstance(error, RuleError):
                raise
            raise RuleError(f"{name}:{value} could not be read.") from error
    if not rule.sid or not rule.msg:
        raise RuleError("A rule needs both msg and sid.")
    for c in rule.contents:
        room = c.within if c.within is not None else c.depth
        if room is not None and room < len(c.pattern):
            raise RuleError(f"A {len(c.pattern)} byte pattern cannot fit in a window of {room} bytes.")
    return rule


def option(rule: Rule, name: str, value: str):
    if name == "msg":
        rule.msg = value.strip('"')
    elif name in ("sid", "rev"):
        setattr(rule, name, int(value))
    elif name == "classtype":
        rule.classtype = value
    elif name == "content":
        negated = value.startswith("!")
        rule.contents.append(Content(pattern(value.lstrip("!").strip()[1:-1]), negated))
    elif name in ("nocase", "offset", "depth", "distance", "within"):
        if not rule.contents:
            raise RuleError(f"{name} must follow a content pattern.")
        setattr(rule.contents[-1], name, True if name == "nocase" else int(value))
    elif name == "pcre":
        negated = value.startswith("!")
        text = value.lstrip("!").strip()[1:-1]
        end = text.rindex("/")
        flags = {"i": re.I, "s": re.S, "m": re.M}
        unknown = set(text[end + 1:]) - set(flags)
        if unknown or not text.startswith("/"):
            raise RuleError("pcre supports the modifiers i, s and m.")
        rule.pcre.append((re.compile(text[1:end].replace("\\/", "/").encode("latin-1"), sum(flags[f] for f in set(text[end + 1:]))), negated))
    elif name == "flow":
        for word in value.split(","):
            word = word.strip()
            if word in ("to_server", "from_client", "to_client", "from_server"):
                rule.to_server = word in ("to_server", "from_client")
            elif word == "established":
                rule.established = True
            else:
                raise RuleError(f"flow does not support {word}.")
    elif name == "flags":
        plus = value.endswith("+")
        rule.flags = (sum(FLAG_BITS[c] for c in value.rstrip("+")), plus) if set(value.rstrip("+")) <= set(FLAG_BITS) else None
        if rule.flags is None:
            raise RuleError(f"flags does not support {value}.")
    elif name == "dsize":
        if "<>" in value:
            a, b = value.split("<>")
            rule.dsize = ("<>", int(a), int(b))
        else:
            rule.dsize = (value[0], int(value[1:]), 0) if value[0] in "<>" else ("=", int(value), 0)
    elif name == "detection_filter":
        parts = dict(x.strip().split(" ", 1) for x in value.split(","))
        rule.limit = (parts["track"].strip(), int(parts["count"]), float(parts["seconds"]))
    elif name not in ("reference", "priority", "metadata", "gid"):
        raise RuleError(f"The option {name} is not supported.")


def parse(text: str) -> list[Rule]:
    names, rules, seen = {}, [], set()
    for number, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            if m := re.match(r"^(?:ip)?var\s+(\w+)\s+(\S+)$", line):
                names[m[1]] = m[2]
                continue
            rule = parse_rule(line, names)
            if rule.sid in seen:
                raise RuleError(f"sid {rule.sid} is used twice.")
            seen.add(rule.sid)
            rules.append(rule)
        except RuleError as error:
            raise RuleError(f"Line {number}: {error}") from error
    return rules


def find(contents: list[Content], data: bytes) -> list[tuple[int, int]] | None:
    """Places every pattern, trying later positions when a following pattern does not fit. Returns where each one is."""
    low = data.lower()

    def place(n: int, end: int) -> list | None:
        if n == len(contents):
            return []
        c = contents[n]
        needle, hay = (c.pattern.lower(), low) if c.nocase else (c.pattern, data)
        relative = c.distance is not None or c.within is not None
        start = max(0, end + (c.distance or 0)) if relative else c.offset
        stop = len(data)
        if relative and c.within is not None:
            stop = min(stop, start + c.within)
        elif c.depth is not None:
            stop = min(stop, start + c.depth)
        at = hay.find(needle, start, stop)
        if c.negated:
            return place(n + 1, end) if at < 0 else None
        while at >= 0:
            rest = place(n + 1, at + len(needle))
            if rest is not None:
                return [(at, at + len(needle)), *rest]
            at = hay.find(needle, at + 1, stop)
        return None

    return place(0, 0)


class Matcher:
    def __init__(self, rules: list[Rule]):
        self.rules = rules
        self.times: dict = defaultdict(deque)

    def check(self, p, flow, up: bool, stream: bytes) -> list[tuple[Rule, list, bytes]]:
        """`stream` is the rebuilt data of this direction so far. Packets without a stream are checked on their own."""
        hits = []
        for rule in self.rules:
            if rule.proto not in ("ip", p.proto):
                continue
            straight = rule.src.has(p.src) and rule.sport.has(p.sport) and rule.dst.has(p.dst) and rule.dport.has(p.dport)
            if not straight and not (rule.both and rule.src.has(p.dst) and rule.sport.has(p.dport) and rule.dst.has(p.src) and rule.dport.has(p.sport)):
                continue
            if rule.to_server is not None and rule.to_server != up or rule.established and flow.state not in ("open", "closed", "reset"):
                continue
            if rule.flags:
                bits, plus = rule.flags
                if (p.flags & bits != bits) if plus else (p.flags & 0x3F != bits):
                    continue
            if rule.dsize:
                kind, a, b = rule.dsize
                size = len(p.payload)
                if not {"<": size < a, ">": size > a, "=": size == a, "<>": a < size < b}[kind]:
                    continue
            data, places = stream if stream else p.payload, []
            if rule.contents:
                places = find(rule.contents, data)
                if places is None:
                    continue
            if not all((expression.search(data) is None) == negated for expression, negated in rule.pcre):
                continue
            if rule.limit:
                track, count, seconds = rule.limit
                times = self.times[rule.sid, p.src if track == "by_src" else p.dst]
                times.append(p.time)
                while times[0] < p.time - seconds:
                    times.popleft()
                if len(times) <= count:
                    continue
            hits.append((rule, places, data))
        return hits
