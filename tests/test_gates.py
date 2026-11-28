import unittest
from typing import ClassVar

from blocklist.gates import (
    BuildContext,
    NeverBlockGate,
    PopularNamesGate,
    PublishedList,
    RoundTripGate,
    SizeGate,
    SourceShrinkGate,
)
from blocklist.models import GateError, RuleSet


def context(rules: RuleSet, **overrides) -> BuildContext:
    fields = {
        "lists": {"strict": PublishedList("strict", "strict", "t", [], rules)},
        "allow": frozenset(),
        "never": frozenset(),
        "reviewed": frozenset(),
        "source_stats": [],
        "top_sites": [],
        "review_sites": frozenset(),
        "previous_texts": {},
        "previous_stats": None,
    }
    fields.update(overrides)
    return BuildContext(**fields)


class NeverBlock(unittest.TestCase):
    def test_conflict_fails_unless_allowed(self):
        rules = RuleSet((), {"google.com"})
        never = frozenset({"www.google.com"})
        with self.assertRaises(GateError):
            NeverBlockGate().check(context(rules, never=never))
        NeverBlockGate().check(context(rules, never=never, allow=frozenset({"google.com"})))


class Size(unittest.TestCase):
    def test_bounds_and_swings(self):
        SizeGate.check_one("x", 250_000, 0, 100_000)
        SizeGate.check_one("x", 250_000, 240_000, 100_000)
        for total, prev in [(50, 0), (2_000_000, 0), (150_000, 250_000), (400_000, 250_000)]:
            with self.assertRaises(GateError, msg=(total, prev)):
                SizeGate.check_one("x", total, prev, 100_000)

    def test_count_entries(self):
        self.assertEqual(SizeGate.count_entries("! c\n||a.com^\n0.0.0.0 b.com\n@@||c.com^\n"), 2)


class SourceShrink(unittest.TestCase):
    PREV: ClassVar = {"sources": [{"name": "A", "exact": 1000, "domain_rules": 0}]}

    def run_gate(self, name: str, exact: int) -> None:
        ctx = context(
            RuleSet(), previous_stats=self.PREV, source_stats=[{"name": name, "exact": exact, "domain_rules": 0}]
        )
        SourceShrinkGate().check(ctx)

    def test_ok(self):
        self.run_gate("A", 900)
        self.run_gate("new", 5)

    def test_shrink_fails(self):
        with self.assertRaises(GateError):
            self.run_gate("A", 100)


class FakeOracle:
    """Stands in for DnsOracle: name -> verdicts (None means a dead name)."""

    def __init__(self, verdicts):
        self._verdicts = verdicts

    def usable_filters(self):
        return {"x": "x", "y": "y"}

    def verdicts_many(self, names):
        return {n: self._verdicts.get(n) for n in names}


class Popular(unittest.TestCase):
    TOP: ClassVar = ["a.com", "b.com", "c.com", "d.com"]
    BAND: ClassVar = frozenset({"a.com", "b.com"})  # the names that must always be reviewed

    @staticmethod
    def gate(oracle=None) -> PopularNamesGate:
        return PopularNamesGate(oracle=oracle)

    def test_top_band_needs_review(self):
        rules = RuleSet((), {"a.com"})
        with self.assertRaises(GateError):
            self.gate().check(context(rules, top_sites=self.TOP, review_sites=self.BAND))
        self.gate().check(context(rules, top_sites=self.TOP, review_sites=self.BAND, reviewed=frozenset({"a.com"})))

    def test_lower_ranks_need_a_decision_only_when_no_resolver_agrees(self):
        rules = RuleSet((), {"c.com", "d.com"})
        agree = FakeOracle({"c.com": {"x": True, "y": False, "z": False}, "d.com": None})  # one agrees; d is dead
        self.gate(agree).check(context(rules, top_sites=self.TOP, review_sites=self.BAND))
        lonely = FakeOracle({"c.com": {"x": False, "y": False, "z": False}, "d.com": None})
        with self.assertRaises(GateError) as err:
            self.gate(lonely).check(context(rules, top_sites=self.TOP, review_sites=self.BAND))
        self.assertIn("c.com", str(err.exception))
        self.assertNotIn("d.com", str(err.exception))

    def test_timeouts_are_no_opinion_not_disagreement(self):
        rules = RuleSet((), {"c.com"})
        # Only two resolvers answered (both say "not blocked"): too few to call the name a suspect.
        flaky = FakeOracle({"c.com": {"x": False, "y": False, "z": None, "w": None}})
        ctx = context(rules, top_sites=self.TOP, review_sites=self.BAND)
        self.gate(flaky).check(ctx)
        self.assertEqual(ctx.report["popular"]["inconclusive"], 1)
        self.assertEqual(ctx.report["popular"]["suspects"], 0)
        self.assertEqual(ctx.report["popular"]["confirmed"], 0)

    def test_one_block_confirms_even_when_asking_stopped_early(self):
        ctx = context(RuleSet((), {"c.com"}), top_sites=self.TOP, review_sites=self.BAND)
        self.gate(FakeOracle({"c.com": {"x": True}})).check(ctx)  # asking stopped at the first block
        self.assertEqual((ctx.report["popular"]["confirmed"], ctx.report["popular"]["inconclusive"]), (1, 0))

    def test_allowed_names_are_not_blocked_names(self):
        ctx = context(RuleSet((), {"a.com"}), top_sites=self.TOP, review_sites=self.BAND, allow=frozenset({"a.com"}))
        self.gate().check(ctx)


class RoundTrip(unittest.TestCase):
    RULES = RuleSet({"a.example.org"}, {"b.example.com"}, ["ok.b.example.com"])
    GOOD = "! c\n||b.example.com^\n0.0.0.0 a.example.org\n@@||ok.b.example.com^\n"

    def test_good_and_bad(self):
        gate = RoundTripGate("adblock")
        gate.check_text(self.GOOD, self.RULES)
        for bad in (
            self.GOOD + "||b.example.com^\n",
            self.GOOD + "garbage line\n",
            self.GOOD.replace("a.example.org", "z.example.org"),
        ):
            with self.assertRaises(GateError):
                gate.check_text(bad, self.RULES)


if __name__ == "__main__":
    unittest.main()
