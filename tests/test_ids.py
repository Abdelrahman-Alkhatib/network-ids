import random
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from app import Sensor  # noqa: E402
from ids import behaviour, decode, engine, flows, generate as g, pcap, rules  # noqa: E402
from webapp import ApiError  # noqa: E402

RULES = (Path(__file__).resolve().parent.parent / "rules" / "local.rules").read_text(encoding="utf-8")
NAMES = "var HOME_NET 10.20.0.0/16\n"


def capture(build) -> bytes:
    b = g.Builder(1)
    build(b)
    b.packets.sort(key=lambda x: x[0])
    with tempfile.TemporaryDirectory() as d:
        pcap.write(Path(d) / "x.pcap", b.packets)
        return (Path(d) / "x.pcap").read_bytes()


def sids(build, text=RULES):
    return [a["sid"] for a in engine.inspect(capture(build), text).alerts]


class Captures(unittest.TestCase):
    def test_both_byte_orders_and_precisions(self):
        import struct
        for order, magic, scale in (("<", 0xA1B2C3D4, 1e6), (">", 0xA1B2C3D4, 1e6), ("<", 0xA1B23C4D, 1e9), (">", 0xA1B23C4D, 1e9)):
            data = struct.pack(order + "IHHiIII", magic, 2, 4, 0, 0, 65535, 1) + struct.pack(order + "IIII", 5, int(scale / 2), 3, 3) + b"abc"
            self.assertEqual(list(pcap.read(data)), [(5.5, b"abc", 1)])

    def test_pcapng(self):
        import struct
        def block(kind, body):
            size = 12 + len(body)
            return struct.pack("<II", kind, size) + body + struct.pack("<I", size)
        data = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)) + block(1, struct.pack("<HHI", 1, 0, 0)) + block(6, struct.pack("<IIIII", 0, 0, 2_500_000, 4, 4) + b"wxyz")
        self.assertEqual(list(pcap.read(data)), [(2.5, b"wxyz", 1)])

    def test_cut_off_file_keeps_what_it_can(self):
        whole = capture(lambda b: b.http(0, "192.0.2.1", g.WEB, "/"))
        self.assertEqual(len(list(pcap.read(whole[:-5]))), len(list(pcap.read(whole))) - 1)

    def test_other_files_are_refused(self):
        for data in (b"", b"PK\x03\x04" + b"\0" * 40):
            with self.assertRaises(pcap.CaptureError):
                list(pcap.read(data))


class Decoding(unittest.TestCase):
    def test_random_damage_never_crashes(self):
        r = random.Random(4)
        good = g.tcp_packet("192.0.2.1", 5000, g.WEB, 80, 1, 1, 24, b"GET / HTTP/1.1\r\n\r\n")
        for _ in range(4000):
            raw = bytearray(good[:r.randint(0, len(good))])
            for _ in range(r.randint(0, 6)):
                if raw:
                    raw[r.randrange(len(raw))] = r.randrange(256)
            decode.decode(1, 0.0, bytes(raw), r.choice([1, 101, 113, 0, 99]))
            decode.dns(bytes(raw))
            decode.tls_name(bytes(raw))

    def test_name_with_a_loop_ends(self):
        self.assertIsNone(decode.dns(b"\0\1\1\0\0\1\0\0\0\0\0\0\xc0\x0c\0\1\0\1"))

    def test_server_name_from_tls(self):
        self.assertEqual(decode.tls_name(g.client_hello(random.Random(1), "mail.example")), "mail.example")


class Streams(unittest.TestCase):
    def test_any_order_gives_the_same_bytes(self):
        r, text = random.Random(2), bytes(range(256)) * 4
        for _ in range(200):
            cuts, parts = sorted(r.sample(range(1, len(text)), 12)), []
            for a, b in zip([0, *cuts], [*cuts, len(text)]):
                parts.append((a, text[a:b]))
            parts += r.sample(parts, 4)
            r.shuffle(parts)
            base, s = 2**32 - 300, flows.Stream()
            s.add(base - 1, b"", True)
            for a, part in parts:
                s.add((base + a) % 2**32, part, False)
            self.assertEqual(bytes(s.data), text)

    def test_overlap_cannot_rewrite_seen_bytes(self):
        s = flows.Stream()
        s.add(0, b"", True)
        s.add(1, b"GET /safe", False)
        s.add(5, b"/evil-and-more", False)
        self.assertEqual(bytes(s.data), b"GET /safe-and-more")


class Rules(unittest.TestCase):
    def test_pattern_split_across_shuffled_packets(self):
        self.assertIn(1000101, sids(lambda b: b.http(0, "203.0.113.1", g.WEB, "/x?f=../../../etc/passwd", pieces=20, shuffle=True)))

    def test_harmless_lookalikes_stay_quiet(self):
        def build(b):
            b.http(0, "203.0.113.1", g.WEB, "/union/select-committee")
            b.http(1, "203.0.113.1", g.WEB, "/css/../css/site.css")
            b.http(2, g.CLIENTS[0], g.WEB, "/x?f=../../../../etc/passwd")
        self.assertEqual(sids(build), [])

    def test_positions(self):
        data = b"AAAAGETxxPOST"
        c = rules.Content
        self.assertEqual(rules.find([c(b"GET", offset=4, depth=3)], data), [(4, 7)])
        self.assertIsNone(rules.find([c(b"GET", offset=4, depth=2)], data))
        self.assertIsNone(rules.find([c(b"GET", depth=4)], data))
        self.assertEqual(rules.find([c(b"GET"), c(b"post", nocase=True, distance=2, within=4)], data), [(4, 7), (9, 13)])
        self.assertIsNone(rules.find([c(b"GET"), c(b"POST", distance=3)], data))
        self.assertIsNone(rules.find([c(b"GET"), c(b"POST", negated=True)], data))
        # The first "A" leads nowhere. The search must go back and try the next one.
        self.assertEqual(rules.find([c(b"A"), c(b"G", distance=0, within=1)], data), [(3, 4), (4, 5)])

    def test_mistakes_are_explained(self):
        head = "alert tcp any any -> any 80 "
        for text, part in ((head + '(content:"x"; sid:1;)', "msg and sid"), (head + '(msg:"a"; content:"abcd"; depth:3; sid:1;)', "cannot fit"), (head + '(msg:"a"; magic:1; sid:1;)', "not supported"),
                           ("alert tcp $NOWHERE any -> any 80 (msg:\"a\"; sid:1;)", "not defined"), (head + '(msg:"a"; content:"|0G|"; sid:1;)', "hexadecimal"), (head + '(msg:"a"; sid:1)', "semicolon")):
            with self.assertRaisesRegex(rules.RuleError, f"Line 1:.*{part}"):
                rules.parse(text)

    def test_ports_and_addresses(self):
        port = rules.Port("[80,8000:8100]")
        self.assertEqual([port.has(x) for x in (79, 80, 8000, 8100, 8101)], [False, True, True, True, False])
        self.assertTrue(rules.Port("!80").has(81))
        self.assertTrue(rules.Address("!$H", {"H": "10.0.0.0/8"}).has("192.0.2.1"))


class Behaviour(unittest.TestCase):
    def test_slow_traffic_to_many_ports_is_not_a_scan(self):
        def build(gap):
            return lambda b: [b.put(n * gap, g.tcp_packet("203.0.113.1", 4000 + n, g.WEB, n + 1, 0, 0, 2)) for n in range(40)]
        self.assertIn(2000101, sids(build(0.5)))
        self.assertNotIn(2000101, sids(build(10)))

    def test_irregular_connections_are_not_check_ins(self):
        def build(jitter):
            r = random.Random(3)
            return lambda b: [b.connect(n * 20 + r.uniform(0, jitter), g.CLIENTS[0], "203.0.113.9", 443) for n in range(20)]
        self.assertIn(2000105, sids(build(1)))
        self.assertNotIn(2000105, sids(build(18)))

    def test_randomness(self):
        self.assertEqual(behaviour.entropy("aaaa"), 0)
        self.assertEqual(behaviour.entropy("abcd"), 2)


class Whole(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.busy, cls.quiet = Path(cls.temp.name) / "a.pcap", Path(cls.temp.name) / "b.pcap"

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def test_every_attack_found_and_nothing_else(self):
        for seed in range(20, 26):
            g.write(self.busy, seed)
            g.write(self.quiet, seed, with_attacks=False)
            self.assertEqual({a["sid"] for a in engine.inspect(self.busy.read_bytes(), RULES).alerts}, g.EXPECTED, seed)
            self.assertEqual(engine.inspect(self.quiet.read_bytes(), RULES).alerts, [], seed)

    def test_failed_change_keeps_the_working_rules(self):
        g.write(self.busy)
        sensor = Sensor(self.busy)
        before = sensor.overview()["alerts"]
        for bad in ({"rules": "alert nonsense"}, {"file": "AAAA"}, {"file": "%%%"}):
            with self.assertRaises(ApiError):
                sensor.change(bad)
        self.assertEqual((sensor.overview()["alerts"], sensor.text), (before, RULES))
        self.assertLess(sensor.change({"rules": NAMES})["alerts"], before)


if __name__ == "__main__":
    unittest.main()
