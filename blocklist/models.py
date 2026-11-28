"""Core domain objects: categories, sources and the rule set that everything else operates on."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from enum import Enum


class GateError(Exception):
    """A safety gate failed: nothing may be published."""


class Category(str, Enum):
    """The purpose a source serves. It decides which published list(s) the source feeds."""

    ADS = "ads"
    MALWARE = "malware"
    TRACKERS = "trackers"
    ANALYTICS = "analytics"
    GENERAL = "general"  # mixed-purpose source: feeds the default and strict lists only

    @classmethod
    def members(cls) -> list[Category]:
        """Every category, in declaration order (explicit, so static analysers see a list)."""
        return list(cls.__members__.values())

    @property
    def has_own_list(self) -> bool:
        return self is not Category.GENERAL


@dataclass(frozen=True)
class Source:
    """One upstream list, as declared in sources.txt."""

    category: Category
    name: str
    url: str
    license: str
    home: str

    def describe(self) -> str:
        return f"{self.name} ({self.license}) {self.home}"


def parents(name: str) -> list[str]:
    """``a.b.example.com`` -> ``[a.b.example.com, b.example.com, example.com]`` (no bare TLD)."""
    out = []
    while "." in name:
        out.append(name)
        name = name.split(".", 1)[1]
    return out


class RuleSet:
    """The blocking rules of one list.

    * ``exact``       names blocked on their own (hosts-file entries)
    * ``tree``        names blocked together with all their subdomains (``||name^``)
    * ``exceptions``  allow entries that must stay in the output because a broader rule would
                      otherwise still block them

    Instances are treated as immutable: every operation returns a new RuleSet.
    """

    def __init__(self, exact: Iterable[str] = (), tree: Iterable[str] = (), exceptions: Iterable[str] = ()) -> None:
        self.exact: frozenset[str] = frozenset(exact)
        self.tree: frozenset[str] = frozenset(tree)
        self.exceptions: tuple[str, ...] = tuple(sorted(set(exceptions)))

    @property
    def total(self) -> int:
        return len(self.exact) + len(self.tree)

    def covers(self, name: str) -> bool:
        """Would these rules block ``name``, ignoring any allow list?"""
        return name in self.exact or any(p in self.tree for p in parents(name))

    def blocks(self, name: str, allow: frozenset[str] | set[str] = frozenset()) -> bool:
        """Same precedence every consumer applies: an allow entry on the name or a parent wins."""
        if any(p in allow for p in parents(name)):
            return False
        return self.covers(name)

    def union(self, *others: RuleSet) -> RuleSet:
        exact, tree = set(self.exact), set(self.tree)
        for other in others:
            exact |= other.exact
            tree |= other.tree
        return RuleSet(exact, tree)

    def pruned(self) -> RuleSet:
        """Drop entries that add nothing, without changing what is blocked.

        An exact entry at or under a whole-domain rule, and a whole-domain rule under a strictly
        broader one, are redundant.
        """
        tree = {d for d in self.tree if not any(p in self.tree for p in parents(d)[1:])}
        exact = {d for d in self.exact if not any(p in tree for p in parents(d))}
        return RuleSet(exact, tree, self.exceptions)

    def with_allow(self, allow: frozenset[str]) -> RuleSet:
        """Apply the allow list: remove entries at or under an allowed name, and keep an
        exception line only where a broader rule would still block the allowed name."""

        def allowed(name: str) -> bool:
            return any(p in allow for p in parents(name))

        kept = RuleSet({d for d in self.exact if not allowed(d)}, {d for d in self.tree if not allowed(d)})
        return RuleSet(kept.exact, kept.tree, (a for a in allow if kept.covers(a)))

    def keeping(self, predicate: Callable[[str], bool]) -> tuple[RuleSet, list[str]]:
        """Keep only entries whose name satisfies ``predicate``; also return the names removed."""
        removed = sorted(n for n in self.exact | self.tree if not predicate(n))
        drop = set(removed)
        return RuleSet(self.exact - drop, self.tree - drop, self.exceptions), removed

    def without(self, names: Iterable[str]) -> tuple[RuleSet, list[str]]:
        """Remove exact matches of ``names``; also return which of them were present."""
        drop = set(names)
        present = sorted((self.exact | self.tree) & drop)
        return RuleSet(self.exact - drop, self.tree - drop, self.exceptions), present
