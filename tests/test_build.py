import unittest
from pathlib import Path

from blocklist.build import MAINTAINER_SOURCE, Builder, Config
from blocklist.models import Category, RuleSet, Source
from blocklist.net import HttpClient, ReleaseHistory


class StubFetcher:
    def fetch(self, source: Source) -> RuleSet:
        return RuleSet({"downloaded.example.com"})


def builder() -> Builder:
    client = HttpClient("test")
    built = Builder(Config(Path(".")), client, ReleaseHistory("none", "owner/repo", client), None)
    built._fetcher = StubFetcher()  # type: ignore[assignment]
    return built


class LoadTests(unittest.TestCase):
    def test_maintainer_source_uses_the_wildcard_names_and_never_the_network(self):
        rules = builder()._load(MAINTAINER_SOURCE, frozenset({"ads.example.net"}))
        self.assertEqual((rules.exact, rules.tree), (frozenset(), frozenset({"ads.example.net"})))

    def test_other_sources_are_downloaded(self):
        other = Source(Category.ADS, "x", "https://example.invalid", "MIT", "https://example.invalid")
        self.assertEqual(builder()._load(other, frozenset({"ignored.example"})).exact, {"downloaded.example.com"})


class AssembleTests(unittest.TestCase):
    def test_a_wildcard_entry_covers_subdomains_that_an_exact_source_entry_would_not(self):
        exact_only = RuleSet({"doubleclick.net"})
        self.assertFalse(exact_only.blocks("ad.doubleclick.net"))  # the gap this file closes
        merged = exact_only.union(RuleSet((), {"doubleclick.net"}))
        lists = Builder._assemble(
            [MAINTAINER_SOURCE],
            {c: (merged if c is Category.ADS else RuleSet()) for c in Category},
            frozenset(),
            frozenset(),
        )
        ads = lists["ads"].rules
        self.assertTrue(ads.blocks("ad.doubleclick.net"))
        self.assertTrue(ads.blocks("doubleclick.net"))
        self.assertEqual(ads.exact, frozenset())  # the now-redundant exact entry was pruned


class RepositoryFilesTests(unittest.TestCase):
    def test_wildcard_names_are_valid_and_not_protected(self):
        config = Config(Path(__file__).resolve().parent.parent)
        wildcard, never = config.names("wildcard-block.txt"), config.names("never-block.txt")
        self.assertTrue(wildcard)
        for name in wildcard:
            self.assertFalse(any(name == n or n.endswith("." + name) for n in never), name)


if __name__ == "__main__":
    unittest.main()
