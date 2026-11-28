import unittest

from blocklist.parse import ListParser, Rule


class ParseLine(unittest.TestCase):
    def test_accepted(self):
        cases = {
            "0.0.0.0 ads.example.com": Rule("ads.example.com", False, False),
            "127.0.0.1   Tracker.Example.com  # note": Rule("tracker.example.com", False, False),
            "example.org": Rule("example.org", False, False),
            "||example.net^": Rule("example.net", False, True),
            "||example.net^$all": Rule("example.net", False, True),
            "@@||good.example.net^": Rule("good.example.net", True, True),
        }
        for line, want in cases.items():
            self.assertEqual(ListParser.parse_line(line), want, line)

    def test_rejected(self):
        for line in [
            "@@||good.example.net^$all",  # exceptions never take options
            "||example.net^$third-party",
            "||example.net^$doc",
            "||example.net^$all,badfilter",
            "||example.net/path^",
            "||*.example.net^",
            "##.banner",
            "! comment",
            "# comment",
            "[Adblock Plus]",
            "0.0.0.0 0.0.0.0",
            "127.0.0.1 localhost",
            "203.0.113.7",
            "",
        ]:
            self.assertIsNone(ListParser.parse_line(line), line)


class ValidDomain(unittest.TestCase):
    def test_valid(self):
        self.assertTrue(ListParser.valid_domain("a_b-c.example.com"))

    def test_invalid(self):
        for bad in [
            "x",
            "a..b",
            ".a.com",
            "a.com.",
            "1.2.3.4",
            "ex ample.com",
            "exämple.com",
            "-bad.example.com",
            "bad-.example.com",
            "ok.-bad.example.com",
            "a" * 254 + ".com",
            "a" * 64 + ".com",
        ]:
            self.assertFalse(ListParser.valid_domain(bad), bad)


if __name__ == "__main__":
    unittest.main()
