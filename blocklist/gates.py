"""Safety gates. Each gate is a :class:`Gate`; any one failing stops the build and nothing is
published, so the previous release stays current.

A blocklist's worst failure is blocking something legitimate, so besides size sanity the gates
look for exactly that:

* NeverBlockGate     protected names (never-block.txt) must not be blocked
* SizeGate           plausible size, no sharp swing against the previous release
* SourceShrinkGate   no single source may silently lose most of its rules
* PopularNamesGate   popular names that get blocked need a person's review, or an independent
                     resolver that agrees (oracle.py)
* RoundTripGate      the file consumers read parses back to exactly the rules that were checked
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

from .models import GateError, RuleSet, Source
from .oracle import DnsOracle
from .parse import ListParser


@dataclass
class PublishedList:
    """One list as it will be published."""

    key: str  # "ads", ..., "default", "strict"
    stem: str  # file name stem
    title: str
    sources: list[Source]
    rules: RuleSet
    rendered: dict[str, str] = field(default_factory=dict)  # format key -> file text


@dataclass
class BuildContext:
    lists: dict[str, PublishedList]
    allow: frozenset[str]
    never: frozenset[str]
    reviewed: frozenset[str]
    source_stats: list[dict[str, Any]]
    top_sites: list[str]  # popular names to look at (ranks up to a few thousand)
    review_sites: frozenset[str]  # the most popular names: a person must review these if blocked
    previous_texts: dict[str, str]  # list key -> previous reference-format text ("" if none)
    previous_stats: dict[str, Any] | None
    report: dict[str, Any] = field(default_factory=dict)  # gates may record facts here (goes to stats.json)


class Gate(ABC):
    @abstractmethod
    def check(self, ctx: BuildContext) -> None:
        """Raise :class:`GateError` if the build must not be published."""


class NeverBlockGate(Gate):
    """The strict list is a superset of every other list, so checking it covers them all."""

    def check(self, ctx: BuildContext) -> None:
        strict = ctx.lists["strict"].rules
        conflicts = sorted(n for n in ctx.never if strict.blocks(n, ctx.allow))
        if conflicts:
            raise GateError(
                f"{len(conflicts)} protected names would be blocked "
                f"(find out which source lists them before touching allow.txt): {', '.join(conflicts)}"
            )


class SizeGate(Gate):
    MIN_FULL = 100_000  # far below any real build: catches a truncated or empty download
    MIN_CATEGORY = 1_000
    MAX_ENTRIES = 1_500_000
    MAX_SHRINK_PCT = 25
    MAX_GROWTH_PCT = 50

    def check(self, ctx: BuildContext) -> None:
        for key, published in ctx.lists.items():
            minimum = self.MIN_CATEGORY if key in ("ads", "malware", "trackers", "analytics") else self.MIN_FULL
            previous = self.count_entries(ctx.previous_texts.get(key, ""))
            self.check_one(published.stem, published.rules.total, previous, minimum)

    @classmethod
    def check_one(cls, label: str, total: int, previous: int, minimum: int) -> None:
        if not minimum <= total <= cls.MAX_ENTRIES:
            raise GateError(f"{label}: total {total} is outside the plausible range {minimum}..{cls.MAX_ENTRIES}")
        if previous:
            if total * 100 < previous * (100 - cls.MAX_SHRINK_PCT):
                raise GateError(f"{label} shrank from {previous} to {total} (more than {cls.MAX_SHRINK_PCT}%)")
            if total * 100 > previous * (100 + cls.MAX_GROWTH_PCT):
                raise GateError(f"{label} grew from {previous} to {total} (more than {cls.MAX_GROWTH_PCT}%)")

    @staticmethod
    def count_entries(text: str) -> int:
        """Rule lines of a published list (comments and exceptions excluded)."""
        return sum(1 for ln in text.splitlines() if ln and ln[0] != "!" and not ln.startswith("@@"))


class SourceShrinkGate(Gate):
    MIN_KEEP_PCT = 50

    def check(self, ctx: BuildContext) -> None:
        if not ctx.previous_stats:
            return
        before = {s["name"]: s["exact"] + s["domain_rules"] for s in ctx.previous_stats.get("sources", [])}
        for s in ctx.source_stats:
            old, new = before.get(s["name"], 0), s["exact"] + s["domain_rules"]
            if old >= 100 and new * 100 < old * self.MIN_KEEP_PCT:
                raise GateError(f"source {s['name']!r} shrank from {old} to {new} rules (did its format change?)")


class PopularNamesGate(Gate):
    """Popular names that end up blocked must not slip through unnoticed.

    * the top ``review_band`` names need a person's review (reviewed-blocked.txt). Most are genuine
      ad or tracker infrastructure such as doubleclick.net, so this is a review gate, not a ban;
    * further down the ranking, a blocked name needs review only when it is live and NO independent
      resolver blocks it (a false-positive suspect). Dead names are harmless and are ignored.
    """

    MIN_OPINIONS = 3  # resolvers that must actually answer before "nobody blocks it" means anything

    def __init__(self, oracle: DnsOracle | None = None) -> None:
        self._oracle = oracle

    def check(self, ctx: BuildContext) -> None:
        strict = ctx.lists["strict"].rules
        blocked = [n for n in ctx.top_sites if strict.blocks(n, ctx.allow)]
        unreviewed = [n for n in blocked if n not in ctx.reviewed]
        top = {n for n in unreviewed if n in ctx.review_sites}

        suspects: list[str] = []
        inconclusive = 0
        confirmed = 0
        lower = [n for n in unreviewed if n not in top]
        if self._oracle and lower:
            for name, verdict in self._oracle.verdicts_many(lower).items():
                if verdict is None:
                    continue  # dead name: nothing to compare
                answers = [v for v in verdict.values() if v is not None]
                if any(answers):
                    confirmed += 1  # an independent resolver blocks it too
                elif len(answers) < self.MIN_OPINIONS:
                    inconclusive += 1  # too few resolvers answered (timeouts, rate limits)
                elif not any(answers):
                    suspects.append(name)

        ctx.report["popular"] = {
            "checked": len(ctx.top_sites),
            "blocked": len(blocked),
            "reviewed": len(blocked) - len(unreviewed),
            "oracle_checked": len(lower) if self._oracle else 0,
            "confirmed": confirmed,
            "suspects": len(suspects),
            "inconclusive": inconclusive,
            "resolvers": sorted(self._oracle.usable_filters()) if self._oracle else [],
        }
        pending = sorted(top | set(suspects))
        if pending:
            raise GateError(
                f"{len(pending)} popular names are blocked and need a decision. If blocking is right, "
                f"add them to reviewed-blocked.txt; if not, add them to allow.txt: {', '.join(pending)}"
            )


class RoundTripGate(Gate):
    """The reference-format file must parse back to exactly the rules in memory, without
    duplicates, so the file consumers read is the file that was checked."""

    def __init__(self, reference_key: str, parser: type[ListParser] = ListParser) -> None:
        self._ref = reference_key
        self._parser = parser

    def check(self, ctx: BuildContext) -> None:
        for published in ctx.lists.values():
            self.check_text(published.rendered[self._ref], published.rules)

    def check_text(self, text: str, rules: RuleSet) -> None:
        exact: set[str] = set()
        tree: set[str] = set()
        exceptions: list[str] = []
        seen: set[str] = set()
        for line in text.splitlines():
            if not line or line[0] == "!":
                continue
            if line in seen:
                raise GateError(f"duplicate line in output: {line!r}")
            seen.add(line)
            rule = self._parser.parse_line(line)
            if rule is None:
                raise GateError(f"output line does not parse back: {line!r}")
            if rule.allow:
                exceptions.append(rule.domain)
            else:
                (tree if rule.tree else exact).add(rule.domain)
        if (exact, tree, sorted(exceptions)) != (set(rules.exact), set(rules.tree), sorted(rules.exceptions)):
            raise GateError("output file does not match the rules that were validated")
