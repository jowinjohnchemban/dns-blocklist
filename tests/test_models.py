import unittest

from blocklist.models import Category, RuleSet, parents


class Parents(unittest.TestCase):
    def test_parents(self):
        self.assertEqual(parents("a.b.example.com"), ["a.b.example.com", "b.example.com", "example.com"])
        self.assertEqual(parents("localhost"), [])


class RuleSetTests(unittest.TestCase):
    def test_pruned(self):
        rules = RuleSet({"ads.keep.com", "sub.tree.com", "solo.org"}, {"tree.com", "deep.tree.com"}).pruned()
        self.assertEqual(rules.exact, {"ads.keep.com", "solo.org"})  # sub.tree.com is covered
        self.assertEqual(rules.tree, {"tree.com"})  # deep.tree.com is under tree.com

    def test_blocking_semantics(self):
        allow = frozenset({"ok.tree.com"})
        rules = RuleSet({"ads.keep.com"}, {"tree.com"})
        self.assertTrue(rules.blocks("x.tree.com", allow))
        self.assertFalse(rules.blocks("ok.tree.com", allow))
        self.assertFalse(rules.blocks("a.ok.tree.com", allow))
        self.assertTrue(rules.blocks("ads.keep.com", allow))
        self.assertFalse(rules.blocks("keep.com", allow))  # an exact entry never blocks its parent
        self.assertFalse(rules.blocks("sub.ads.keep.com", allow))  # nor its subdomains

    def test_exception_kept_only_when_needed(self):
        rules = RuleSet((), {"tree.com"}).with_allow(frozenset({"ok.tree.com", "unrelated.org"}))
        self.assertEqual(rules.exceptions, ("ok.tree.com",))  # tree.com would still block it

    def test_allow_removes_entries_under_it(self):
        rules = RuleSet({"a.ok.com"}, {"b.ok.com"}).with_allow(frozenset({"ok.com"}))
        self.assertEqual((rules.exact, rules.tree, rules.exceptions), (frozenset(), frozenset(), ()))

    def test_union_and_without(self):
        merged = RuleSet({"a.com"}, {"b.com"}).union(RuleSet({"c.com"}, {"b.com"}))
        self.assertEqual((merged.exact, merged.tree), ({"a.com", "c.com"}, {"b.com"}))
        cleaned, removed = merged.without({"b.com", "zzz.com"})
        self.assertEqual((removed, cleaned.tree), (["b.com"], frozenset()))

    def test_keeping(self):
        rules = RuleSet({"a.js", "b.com"}, {"c.png", "d.org"})
        kept, removed = rules.keeping(lambda n: not n.endswith((".js", ".png")))
        self.assertEqual((kept.exact, kept.tree, removed), ({"b.com"}, {"d.org"}, ["a.js", "c.png"]))

    def test_operations_do_not_mutate(self):
        original = RuleSet({"a.com"}, {"b.com"})
        original.pruned()
        original.with_allow(frozenset({"a.com"}))
        original.union(RuleSet({"z.com"}))
        self.assertEqual((original.exact, original.tree), ({"a.com"}, {"b.com"}))


class CategoryTests(unittest.TestCase):
    def test_members_lists_every_category_in_order(self):
        self.assertEqual([c.value for c in Category.members()], ["ads", "malware", "trackers", "analytics", "general"])

    def test_own_list(self):
        self.assertFalse(Category.GENERAL.has_own_list)
        self.assertTrue(Category.ADS.has_own_list)


if __name__ == "__main__":
    unittest.main()
