import csv
import io
import unittest

from blocklist.export import HEADER, CsvExporter, Provenance
from blocklist.models import Category, RuleSet, Source


def src(category: Category, name: str) -> Source:
    return Source(category, name, "https://example.invalid", "MIT", "https://example.invalid")


ADS = src(Category.ADS, "ads one")
ADS2 = src(Category.ADS, "ads two")
MAL = src(Category.MALWARE, "malware, with comma")
ANA = src(Category.ANALYTICS, "analytics one")

FETCHED = [
    (ADS, RuleSet({"both.example.com", "ads.example.com"}, {"tree.example.net"})),
    (ADS2, RuleSet({"both.example.com"})),
    (MAL, RuleSet((), {"bad.example.org", "tree.example.net"})),
    (ANA, RuleSet({"telemetry.example.io"})),
]


class ProvenanceTests(unittest.TestCase):
    def setUp(self):
        self.prov = Provenance(FETCHED)

    def test_categories_and_sources(self):
        self.assertEqual(self.prov.categories("tree.example.net"), [Category.ADS, Category.MALWARE])
        self.assertEqual([s.name for s in self.prov.sources("both.example.com")], ["ads one", "ads two"])
        self.assertEqual(self.prov.sources("unknown.example"), [])

    def test_score_uses_the_most_serious_category_plus_a_capped_agreement_bonus(self):
        self.assertEqual(self.prov.score("ads.example.com"), 35)
        self.assertEqual(self.prov.score("both.example.com"), 40)  # ads + one extra source
        self.assertEqual(self.prov.score("bad.example.org"), 80)
        self.assertEqual(self.prov.score("tree.example.net"), 85)  # malware base + one extra source
        self.assertEqual(self.prov.score("telemetry.example.io"), 30)
        self.assertEqual(self.prov.score("unknown.example"), 0)
        many = Provenance([(src(Category.MALWARE, f"m{i}"), RuleSet((), {"x.example.com"})) for i in range(30)])
        self.assertEqual(many.score("x.example.com"), 100)  # bonus capped, total capped

    def test_severity_buckets(self):
        self.assertEqual(
            [Provenance.severity(s) for s in (0, 49, 50, 79, 80, 100)],
            ["low", "low", "medium", "medium", "high", "high"],
        )


class CsvTests(unittest.TestCase):
    def test_rows(self):
        prov = Provenance(FETCHED)
        default = RuleSet({"ads.example.com"}, {"tree.example.net"})
        exporter = CsvExporter(prov, default)
        rules = RuleSet({"ads.example.com", "telemetry.example.io"}, {"tree.example.net"})
        rows = list(csv.DictReader(io.StringIO(exporter.render(rules))))
        self.assertEqual(list(rows[0].keys()), list(HEADER))
        by_name = {r["domain"]: r for r in rows}
        self.assertEqual(len(rows), 3)
        tree = by_name["tree.example.net"]
        self.assertEqual(
            (tree["match"], tree["categories"], tree["score"], tree["severity"], tree["in_default"], tree["tld"]),
            ("wildcard", "ads;malware", "85", "high", "true", "net"),
        )
        self.assertEqual(by_name["telemetry.example.io"]["in_default"], "false")  # only in strict
        self.assertEqual(by_name["ads.example.com"]["match"], "exact")

    def test_names_with_commas_are_quoted_and_round_trip(self):
        prov = Provenance(FETCHED)
        exporter = CsvExporter(prov, RuleSet())
        text = exporter.render(RuleSet((), {"bad.example.org"}))
        row = next(csv.DictReader(io.StringIO(text)))
        self.assertEqual(row["sources"], "malware, with comma")
        self.assertEqual(row["source_count"], "1")

    def test_output_is_sorted_and_deterministic(self):
        prov = Provenance(FETCHED)
        exporter = CsvExporter(prov, RuleSet())
        rules = RuleSet({"b.example.com", "a.example.com"}, {"c.example.net"})
        text = exporter.render(rules)
        self.assertEqual(text, exporter.render(rules))
        names = [r["domain"] for r in csv.DictReader(io.StringIO(text))]
        self.assertEqual(names, sorted(names))


if __name__ == "__main__":
    unittest.main()
