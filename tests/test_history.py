import json
import unittest

from blocklist.history import BuildHistory


def stats(generated: str, entries: int = 100) -> dict:
    return {
        "generated": generated,
        "lists": {"default": {"entries": entries, "domain_rules": 60, "exact_entries": 40, "formats": {"x": 1}}},
        "sources": [{"name": "A", "exact": 5, "domain_rules": 7}],
        "validation": {"public_suffixes_dropped": ["firm.in"]},
    }


class HistoryTests(unittest.TestCase):
    def test_add_build_is_idempotent_and_sorted(self):
        history = BuildHistory()
        self.assertTrue(history.add_build(stats("2026-11-02T00:00:00Z")))
        self.assertTrue(history.add_build(stats("2026-11-01T00:00:00Z")))
        self.assertFalse(history.add_build(stats("2026-11-02T00:00:00Z")))  # already recorded
        self.assertEqual([b["generated"][:10] for b in history.builds], ["2026-11-01", "2026-11-02"])

    def test_summary_keeps_only_what_trends_need(self):
        summary = BuildHistory.summarize(stats("2026-11-01T00:00:00Z"))
        self.assertEqual(summary["lists"]["default"], {"entries": 100, "domain_rules": 60, "exact_entries": 40})
        self.assertEqual(summary["sources"], {"A": 12})

    def test_trimming_keeps_the_newest(self):
        history = BuildHistory()
        for day in range(1, 6):
            history.add_build(stats(f"2026-11-0{day}T00:00:00Z"), keep=3)
        self.assertEqual([b["generated"][8:10] for b in history.builds], ["03", "04", "05"])

    def test_round_trip_and_bad_input(self):
        history = BuildHistory()
        history.add_build(stats("2026-11-01T00:00:00Z"))
        again = BuildHistory.from_json(history.to_json())
        self.assertEqual(again.builds, history.builds)
        for bad in (None, "", "not json", "[1, 2]", '{"builds": 5}'):
            self.assertEqual(BuildHistory.from_json(bad).builds, [], bad)

    def test_runs(self):
        history = BuildHistory()
        history.set_runs(
            [
                {
                    "createdAt": "2026-11-02T03:17:00Z",
                    "conclusion": "failure",
                    "status": "completed",
                    "event": "schedule",
                },
                {
                    "createdAt": "2026-11-01T03:17:00Z",
                    "conclusion": "success",
                    "status": "completed",
                    "event": "schedule",
                },
                {"createdAt": "2026-11-03T03:17:00Z", "conclusion": "", "status": "in_progress", "event": "schedule"},
                {"conclusion": "success"},  # no timestamp: ignored
            ]
        )
        self.assertEqual([r["result"] for r in history.runs], ["success", "failure", "in_progress"])
        json.loads(history.to_json())


if __name__ == "__main__":
    unittest.main()
