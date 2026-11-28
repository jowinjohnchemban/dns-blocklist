import unittest

from blocklist import formats
from blocklist.models import Category, RuleSet, Source

RULES = RuleSet({"ads.example.org"}, {"tracker.example.com"}, ["ok.tracker.example.com"])
SOURCES = [Source(Category.ADS, "src", "https://example.invalid/l", "MIT", "https://example.invalid")]


def render(fmt: formats.Formatter) -> str:
    return fmt.render("t", "https://example.invalid/", SOURCES, RULES)


class FormatterTests(unittest.TestCase):
    def test_adblock_keeps_all_three_rule_kinds(self):
        out = render(formats.AdblockFormatter())
        for line in ("||tracker.example.com^", "0.0.0.0 ads.example.org", "@@||ok.tracker.example.com^"):
            self.assertIn(line + "\n", out)

    def test_hosts_and_domains_list_names_only(self):
        self.assertIn("0.0.0.0 tracker.example.com\n", render(formats.HostsFormatter()))
        body = [ln for ln in render(formats.DomainsFormatter()).splitlines() if not ln.startswith("#")]
        self.assertEqual(body, ["ads.example.org", "tracker.example.com"])

    def test_rpz_wildcards_only_where_subdomains_are_blocked(self):
        out = render(formats.RpzFormatter(serial=1))
        self.assertIn("*.tracker.example.com CNAME .\n", out)
        self.assertIn("ads.example.org CNAME .\n", out)
        self.assertNotIn("*.ads.example.org", out)  # an exact entry must not cover subdomains
        self.assertIn("*.ok.tracker.example.com CNAME rpz-passthru.\n", out)

    def test_every_format_names_its_sources(self):
        for fmt in formats.FORMATTERS:
            self.assertIn("src (MIT)", render(fmt), fmt.key)

    def test_reference_is_adblock(self):
        self.assertEqual(formats.REFERENCE.key, "adblock")


if __name__ == "__main__":
    unittest.main()
