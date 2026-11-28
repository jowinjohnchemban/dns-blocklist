import struct
import unittest

from blocklist.oracle import DnsOracle


def response(qid: int, rcode: int, addrs: list[str], name: str = "a.example.com") -> bytes:
    """A minimal DNS response whose answers use a compressed name."""
    question = DnsOracle.build_query(name, qid)[12:]
    head = struct.pack(">HHHHHH", qid, 0x8180 | rcode, 1, len(addrs), 0, 0)
    answers = b"".join(
        b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + bytes(int(o) for o in a.split(".")) for a in addrs
    )
    return head + question + answers


class OracleTests(unittest.TestCase):
    def test_query_layout(self):
        q = DnsOracle.build_query("a.example.com", 0x1234)
        self.assertEqual(q[:2], b"\x12\x34")
        self.assertTrue(q.endswith(b"\x00\x00\x01\x00\x01"))

    def test_parse_response(self):
        self.assertEqual(DnsOracle.parse_response(response(7, 0, ["1.2.3.4", "5.6.7.8"])), (0, ["1.2.3.4", "5.6.7.8"]))
        self.assertEqual(DnsOracle.parse_response(response(7, 3, [])), (3, []))
        with self.assertRaises(ValueError):
            DnsOracle.parse_response(b"short")

    def test_sinkhole_detection(self):
        self.assertTrue(DnsOracle.is_sinkholed((3, [])))
        self.assertTrue(DnsOracle.is_sinkholed((0, ["0.0.0.0"])))  # noqa: S104
        self.assertFalse(DnsOracle.is_sinkholed((0, ["93.184.216.34"])))
        self.assertFalse(DnsOracle.is_sinkholed((0, [])))
        self.assertFalse(DnsOracle.is_sinkholed(None))  # no answer is no opinion

    def test_verdicts_use_the_baseline_first(self):
        oracle = DnsOracle(baseline="base", filters={"f1": "f1", "f2": "f2"})
        answers = {"base": (0, ["93.184.216.34"]), "f1": (3, []), "f2": (0, ["93.184.216.34"])}
        oracle._ask = lambda server, name: answers[server]  # type: ignore[method-assign]
        self.assertEqual(oracle.verdicts("x.example.com"), {"f1": True, "f2": False})
        answers["base"] = (3, [])  # a dead name: nothing to compare
        self.assertIsNone(oracle.verdicts("x.example.com"))


if __name__ == "__main__":
    unittest.main()
