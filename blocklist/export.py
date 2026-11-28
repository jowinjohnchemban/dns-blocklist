"""CSV export for integration into other systems (SIEM, threat-intelligence platforms, scripts).

The plain-text lists are for DNS software. The CSV adds what a pipeline needs to *decide* things:
which categories and sources list a name, how many agree, and a score.

Columns
-------
``domain``        the name
``match``         ``wildcard`` = the name and every subdomain, ``exact`` = that name only
``categories``    ``;``-separated: ads, malware, trackers, analytics, general
``sources``       ``;``-separated names of the upstream lists that contain it
``source_count``  how many distinct upstream lists contain it
``score``         0-100, see :meth:`Provenance.score`
``severity``      ``high`` (score >= 80), ``medium`` (>= 50), else ``low``
``in_default``    ``true`` if the default list (list.txt) blocks this entry too
``tld``           last label of the name

Scoring is deliberately simple and explainable, not a probability: a base score from the most
serious category that lists the name, plus a small bonus per additional source that agrees.
Sources are not independent (several republish each other), so agreement raises confidence only a
little, and the bonus is capped.
"""

from __future__ import annotations

import csv
import io

from .models import Category, RuleSet, Source

HEADER = ("domain", "match", "categories", "sources", "source_count", "score", "severity", "in_default", "tld")

# Base score by the most serious category that lists a name.
CATEGORY_RISK = {
    Category.MALWARE: 80,
    Category.TRACKERS: 50,
    Category.GENERAL: 40,
    Category.ADS: 35,
    Category.ANALYTICS: 30,
}
AGREEMENT_BONUS = 5  # per additional source
MAX_BONUS = 20
HIGH, MEDIUM = 80, 50


class Provenance:
    """Which upstream sources listed each name, before any merging or pruning."""

    def __init__(self, fetched: list[tuple[Source, RuleSet]]) -> None:
        self._by_name: dict[str, list[Source]] = {}
        for source, rules in fetched:
            for name in rules.exact | rules.tree:
                self._by_name.setdefault(name, []).append(source)

    def sources(self, name: str) -> list[Source]:
        return self._by_name.get(name, [])

    def categories(self, name: str) -> list[Category]:
        found = {s.category for s in self.sources(name)}
        return [c for c in Category if c in found]  # stable, declared order

    def score(self, name: str) -> int:
        """Base risk of the most serious category, plus a capped bonus per extra source."""
        sources = self.sources(name)
        if not sources:
            return 0
        base = max(CATEGORY_RISK[s.category] for s in sources)
        bonus = min(MAX_BONUS, AGREEMENT_BONUS * (len({s.name for s in sources}) - 1))
        return min(100, base + bonus)

    @staticmethod
    def severity(score: int) -> str:
        return "high" if score >= HIGH else "medium" if score >= MEDIUM else "low"


class CsvExporter:
    """Renders a list's rules, with provenance, as CSV."""

    def __init__(self, provenance: Provenance, default_rules: RuleSet) -> None:
        self._provenance = provenance
        self._default = default_rules

    def render(self, rules: RuleSet) -> str:
        out = io.StringIO()
        writer = csv.writer(out, lineterminator="\n")
        writer.writerow(HEADER)
        entries = [(d, "wildcard") for d in rules.tree] + [(d, "exact") for d in rules.exact]
        for name, match in sorted(entries):
            sources = self._provenance.sources(name)
            score = self._provenance.score(name)
            in_default = name in (self._default.tree if match == "wildcard" else self._default.exact)
            writer.writerow(
                (
                    name,
                    match,
                    ";".join(c.value for c in self._provenance.categories(name)),
                    ";".join(sorted({s.name for s in sources})),
                    len({s.name for s in sources}),
                    score,
                    self._provenance.severity(score),
                    "true" if in_default else "false",
                    name.rsplit(".", 1)[-1],
                )
            )
        return out.getvalue()
