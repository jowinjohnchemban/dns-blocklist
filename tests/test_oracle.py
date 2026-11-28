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

    @staticmethod
    def fake(oracle: DnsOracle, answers: dict[tuple[str, str], tuple[int, list[str]] | None]) -> None:
        """Replace the network: answers are keyed by (server, name); the canary resolves everywhere."""
        normal = (0, ["93.184.216.34"])

        def ask(server: str, name: str) -> tuple[int, list[str]] | None:
            if name == DnsOracle.CANARY:
                return answers.get((server, name), normal)
            return answers[server, name]

        oracle._ask = ask  # type: ignore[method-assign]

    def test_verdicts_use_the_baseline_first(self):
        oracle = DnsOracle(baseline="base", filters={"f1": "f1", "f2": "f2"})
        normal = (0, ["93.184.216.34"])
        answers = {("base", "x.example.com"): normal, ("f1", "x.example.com"): (3, []), ("f2", "x.example.com"): normal}
        self.fake(oracle, answers)
        self.assertEqual(oracle.verdicts("x.example.com"), {"f1": True})  # asking stops at the first block
        answers["base", "x.example.com"] = (3, [])  # a dead name: nothing to compare
        self.assertIsNone(oracle.verdicts("x.example.com"))

    def test_resolver_failing_the_canary_is_ignored(self):
        oracle = DnsOracle(baseline="base", filters={"good": "good", "broken": "broken", "silent": "silent"})
        normal = (0, ["93.184.216.34"])
        self.fake(
            oracle,
            {
                ("broken", DnsOracle.CANARY): (3, []),  # refuses even example.com: not a usable resolver
                ("silent", DnsOracle.CANARY): None,  # no answer at all
                ("base", "x.example.com"): normal,
                ("good", "x.example.com"): (3, []),
            },
        )
        self.assertEqual(oracle.usable_filters(), {"good": "good"})
        self.assertEqual(oracle.verdicts("x.example.com"), {"good": True})

    def test_verdicts_many_runs_the_canary_once_and_is_thread_safe(self):
        oracle = DnsOracle(baseline="base", filters={f"f{i}": f"f{i}" for i in range(8)}, workers=8)
        normal = (0, ["93.184.216.34"])
        answers: dict[tuple[str, str], tuple[int, list[str]] | None] = {}
        names = [f"n{i}.example.com" for i in range(40)]
        for name in names:
            answers["base", name] = normal
            for i in range(8):
                answers[f"f{i}", name] = (3, []) if i == 0 else normal
        self.fake(oracle, answers)
        result = oracle.verdicts_many(names)
        self.assertEqual(len(result), 40)
        self.assertTrue(all(v == {"f0": True} for v in result.values()))  # f0 blocks: no need to ask the rest

    def test_a_silent_resolver_is_no_opinion(self):
        oracle = DnsOracle(baseline="base", filters={"a": "a", "b": "b"})
        normal = (0, ["93.184.216.34"])
        self.fake(
            oracle, {("base", "x.example.com"): normal, ("a", "x.example.com"): None, ("b", "x.example.com"): normal}
        )
        # both pass the canary, but "a" does not answer for this name: None, not False
        oracle._usable = {"a": "a", "b": "b"}
        self.assertEqual(oracle.verdicts("x.example.com"), {"a": None, "b": False})

    def test_a_resolver_that_keeps_going_silent_is_benched(self):
        oracle = DnsOracle(baseline="base", filters={"quiet": "quiet", "ok": "ok"}, max_silent=3, workers=1)
        normal = (0, ["93.184.216.34"])
        asked: list[str] = []

        def ask(server: str, name: str):
            asked.append(server)
            if name == DnsOracle.CANARY:
                return normal
            return None if server == "quiet" else normal

        oracle._ask = ask  # type: ignore[method-assign]
        oracle.verdicts_many([f"n{i}.example.com" for i in range(10)])
        self.assertEqual(asked.count("quiet") - 1, 3)  # 1 canary ask, then benched after 3 silences
        self.assertEqual(asked.count("ok") - 1, 10)  # the healthy resolver kept being asked (1 canary ask)

    def test_the_time_budget_stops_the_questions(self):
        oracle = DnsOracle(baseline="base", filters={"f": "f"}, budget_seconds=-1)  # already spent
        oracle._ask = lambda server, name: (0, ["93.184.216.34"])  # type: ignore[method-assign]
        self.assertEqual(oracle.verdicts_many(["a.example.com"]), {"a.example.com": {"f": None}})

    def test_no_usable_resolver_means_no_opinion(self):
        oracle = DnsOracle(baseline="base", filters={"broken": "broken"})
        self.fake(oracle, {("broken", DnsOracle.CANARY): None, ("base", "x.example.com"): (0, ["1.2.3.4"])})
        self.assertIsNone(oracle.verdicts("x.example.com"))


if __name__ == "__main__":
    unittest.main()
