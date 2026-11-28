"""Build the lists: ``python -m blocklist.build``.

The pipeline, one class per concern:

1. :class:`Config`   reads sources.txt, allow.txt, never-block.txt and reviewed-blocked.txt.
2. :class:`SourceFetcher` downloads and parses every source. If ANY source fails the run fails and
   nothing is published: a partial list is never released.
3. :class:`Builder`  drops public suffixes, merges per category, prunes redundancy, applies
   allow.txt, renders every format, then runs the gates (gates.py).
4. The files land in dist/. The workflow publishes them as a GitHub release; lists are never
   committed to git. The previous release is read only to compare sizes and detect "no change".
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import sys
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import formats
from .export import CsvExporter, Provenance
from .gates import (
    BuildContext,
    Gate,
    NeverBlockGate,
    PopularNamesGate,
    PublishedList,
    RoundTripGate,
    SizeGate,
    SourceShrinkGate,
)
from .models import Category, GateError, RuleSet, Source
from .net import HttpClient, ReferenceData, ReleaseHistory, SourceFetcher
from .oracle import DnsOracle
from .parse import ListParser

ROOT = Path(__file__).resolve().parent.parent
REPO = os.environ.get("GITHUB_REPOSITORY", "jowinjohnchemban/dns-blocklist")
OWNER, _, NAME = REPO.partition("/")
HOMEPAGE = f"https://{OWNER}.github.io/{NAME}/"
USER_AGENT = f"dns-blocklist-builder (+https://github.com/{REPO})"
TOP_SITES = 10_000  # popular names fetched per ranking
REVIEW_BAND = 1_000  # of those, the most popular: if blocked, a person must have reviewed them
CSV_KEY = "csv"  # extra output for integrators, see export.py
CSV_SUFFIX = ".csv.gz"  # gzip keeps the large CSVs small; mtime is fixed so the checksum is stable
# Names from wildcard-block.txt enter the pipeline as one more source, so provenance, statistics and the
# CSV treat them like any other (see Builder._load).
MAINTAINER_SOURCE = Source(
    Category.ADS,
    "dns-blocklist wildcard-block.txt",
    f"https://github.com/{REPO}/blob/main/wildcard-block.txt",
    "GPL-3.0-or-later",
    f"https://github.com/{REPO}",
)
DEFAULT = "default"  # the recommended list: safe for a household
STRICT = "strict"  # everything, including analytics and telemetry


class Config:
    """The files that configure a build, parsed and validated."""

    def __init__(self, root: Path = ROOT) -> None:
        self._root = root

    def sources(self) -> list[Source]:
        """Lines of ``category | name | url | license | homepage``; '#' starts a comment."""
        out: list[Source] = []
        path = self._root / "sources.txt"
        for raw in path.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            parts = [p.strip() for p in line.split("|")]
            if len(parts) != 5:
                raise SystemExit(f"{path.name}: expected 'category | name | url | license | homepage', got {line!r}")
            try:
                category = Category(parts[0])
            except ValueError:
                raise SystemExit(f"{path.name}: unknown category {parts[0]!r} in {line!r}") from None
            out.append(Source(category, *parts[1:]))
        for category in Category.members():
            if category.has_own_list and not any(s.category is category for s in out):
                raise SystemExit(f"{path.name} has no source for category {category.value!r}")
        return out

    def names(self, filename: str) -> frozenset[str]:
        """One domain per line; '#' starts a comment. Invalid names are ignored."""
        path = self._root / filename
        if not path.exists():
            return frozenset()
        found = set()
        for raw in path.read_text(encoding="utf-8").splitlines():
            line = raw.split(" #", 1)[0].strip().lower()
            if line and not line.startswith("#") and ListParser.valid_domain(line):
                found.add(line)
        return frozenset(found)


@dataclass
class Outputs:
    """What a successful build wrote."""

    changed: bool
    stats: dict[str, Any]


class Builder:
    """Runs one build from configuration to files in the output directory."""

    def __init__(self, config: Config, client: HttpClient, history: ReleaseHistory, oracle: DnsOracle | None) -> None:
        self._config = config
        self._client = client
        self._history = history
        self._oracle = oracle
        self._fetcher = SourceFetcher(client)

    def run(self, out: Path) -> Outputs:
        sources = self._config.sources()
        wildcard = self._config.names("wildcard-block.txt")
        if wildcard:
            sources = [*sources, MAINTAINER_SOURCE]
        allow = self._config.names("allow.txt")

        by_category, source_stats, fetched = self._fetch_all(sources, wildcard)
        reference = ReferenceData(self._client)
        suffixes = reference.public_suffixes()
        by_category, dropped = self._drop_public_suffixes(by_category, suffixes)
        by_category, bad_tld = self._drop_unknown_tlds(by_category, suffixes)

        lists = self._assemble(sources, by_category, allow, self._config.names("recommended-allow.txt"))
        for published in lists.values():
            for fmt in formats.FORMATTERS:
                published.rendered[fmt.key] = fmt.render(published.title, HOMEPAGE, published.sources, published.rules)

        exporter = CsvExporter(Provenance(fetched), lists[DEFAULT].rules)
        for published in lists.values():
            published.rendered[CSV_KEY] = exporter.render(published.rules)

        top_sites, review_sites = self._popular_names(reference)
        ctx = BuildContext(
            lists=lists,
            allow=allow,
            never=self._config.names("never-block.txt"),
            reviewed=self._config.names("reviewed-blocked.txt"),
            source_stats=source_stats,
            top_sites=top_sites,
            review_sites=review_sites,
            previous_texts={k: self._history.text(p.stem + formats.REFERENCE.suffix) or "" for k, p in lists.items()},
            previous_stats=self._history.stats(),
        )
        for gate in self._gates():
            gate.check(ctx)

        return self._write(out, ctx, dropped, bad_tld)

    @staticmethod
    def _popular_names(reference: ReferenceData) -> tuple[list[str], frozenset[str]]:
        """Names worth a second look: Tranco (a blend of several rankings) plus Cisco Umbrella
        (real DNS traffic). The most popular of each must be reviewed; the rest get an oracle check."""
        rankings = [reference.top_sites(TOP_SITES)]
        umbrella = reference.umbrella_top(TOP_SITES)
        if umbrella is None:
            print("warning: Cisco Umbrella ranking unavailable today; using Tranco only")
        else:
            rankings.append(umbrella)
        ordered: list[str] = []
        seen: set[str] = set()
        for rank in range(TOP_SITES):  # interleave so neither ranking dominates
            for ranking in rankings:
                name = ranking[rank]
                if ListParser.valid_domain(name) and name not in seen:
                    seen.add(name)
                    ordered.append(name)
        review = frozenset(n for ranking in rankings for n in ranking[:REVIEW_BAND] if ListParser.valid_domain(n))
        return ordered, review

    # --- steps -------------------------------------------------------------------------------

    def _fetch_all(
        self, sources: list[Source], wildcard: frozenset[str] = frozenset()
    ) -> tuple[dict[Category, RuleSet], list[dict[str, Any]], list[tuple[Source, RuleSet]]]:
        by_category = {c: RuleSet() for c in Category}
        stats = []
        fetched: list[tuple[Source, RuleSet]] = []
        for src in sources:
            rules = self._load(src, wildcard)
            fetched.append((src, rules))
            before = by_category[src.category]
            new = len((rules.exact | rules.tree) - before.exact - before.tree)
            by_category[src.category] = before.union(rules)
            stats.append(
                {
                    "category": src.category.value,
                    "name": src.name,
                    "license": src.license,
                    "home": src.home,
                    "exact": len(rules.exact),
                    "domain_rules": len(rules.tree),
                    "new": new,
                }
            )
            print(
                f"{src.category.value:<9} {src.name:<42} {len(rules.exact):>8} exact {len(rules.tree):>8} domain rules"
            )
        # How many names only this source provides: its real contribution, independent of order.
        seen = Counter(name for _, rules in fetched for name in rules.exact | rules.tree)
        for entry, (_, rules) in zip(stats, fetched, strict=True):
            entry["unique"] = sum(1 for name in rules.exact | rules.tree if seen[name] == 1)
        return by_category, stats, fetched

    def _load(self, source: Source, wildcard: frozenset[str]) -> RuleSet:
        """The rules of one source: downloaded, or the maintainers' own wildcard list."""
        if source is MAINTAINER_SOURCE:
            return RuleSet((), wildcard)
        return self._fetcher.fetch(source)

    @staticmethod
    def _drop_public_suffixes(
        by_category: dict[Category, RuleSet], suffixes: frozenset[str]
    ) -> tuple[dict[Category, RuleSet], list[str]]:
        """A source that lists a public suffix (``firm.in``) would block every site beneath it."""
        dropped: set[str] = set()
        cleaned = {}
        for category, rules in by_category.items():
            cleaned[category], removed = rules.without(suffixes)
            dropped.update(removed)
        if dropped:
            print(f"dropped {len(dropped)} public suffixes listed by sources: {', '.join(sorted(dropped))}")
        return cleaned, sorted(dropped)

    @staticmethod
    def _drop_unknown_tlds(
        by_category: dict[Category, RuleSet], suffixes: frozenset[str]
    ) -> tuple[dict[Category, RuleSet], int]:
        """Drop names whose last label is not a real top-level domain.

        Filter lists contain file-name patterns (``-adobedatalayer_bridge.js``) that look like
        domains. IDN TLDs appear in the Public Suffix List in Unicode, so ``xn--`` labels are kept.
        """
        tlds = {s for s in suffixes if "." not in s}

        def real(name: str) -> bool:
            tld = name.rsplit(".", 1)[-1]
            return tld in tlds or tld.startswith("xn--")

        cleaned = {}
        removed: set[str] = set()
        for category, rules in by_category.items():
            cleaned[category], gone = rules.keeping(real)
            removed.update(gone)
        if removed:
            print(f"dropped {len(removed)} names whose last label is not a real top-level domain")
        return cleaned, len(removed)

    @staticmethod
    def _assemble(
        sources: list[Source],
        by_category: dict[Category, RuleSet],
        allow: frozenset[str],
        relaxed: frozenset[str],
    ) -> dict[str, PublishedList]:
        """One list per category, the default list and the strict list.

        * default = ads + malware + trackers + the mixed-purpose source, minus ``relaxed`` names
          (recommended-allow.txt): things that are legitimately tracking-related but that real apps
          and sites depend on, such as deep-link and tag-manager services. Analytics and
          telemetry are left out entirely; they are opt-in.
        * strict  = every category, with only allow.txt applied.
        """

        def finish(rules: RuleSet, exempt: frozenset[str] = frozenset()) -> RuleSet:
            return rules.pruned().with_allow(allow | exempt)

        lists = {}
        for category in Category.members():
            if category.has_own_list:
                srcs = [s for s in sources if s.category is category]
                lists[category.value] = PublishedList(
                    category.value, category.value, category.value, srcs, finish(by_category[category])
                )
        safe = (Category.ADS, Category.MALWARE, Category.TRACKERS, Category.GENERAL)
        lists[DEFAULT] = PublishedList(
            DEFAULT,
            "list",
            "default (ads, malware, trackers)",
            [s for s in sources if s.category in safe],
            finish(RuleSet().union(*(by_category[c] for c in safe)), relaxed),
        )
        lists[STRICT] = PublishedList(
            STRICT,
            "strict",
            "strict (everything, including analytics and telemetry)",
            sources,
            finish(RuleSet().union(*by_category.values())),
        )
        return lists

    def _gates(self) -> list[Gate]:
        return [
            NeverBlockGate(),
            SourceShrinkGate(),
            PopularNamesGate(oracle=self._oracle),
            SizeGate(),
            RoundTripGate(formats.REFERENCE.key),
        ]

    @staticmethod
    def _write(out: Path, ctx: BuildContext, dropped: list[str], bad_tld: int) -> Outputs:
        out.mkdir(parents=True, exist_ok=True)
        files: dict[str, dict[str, Any]] = {}
        sums: list[str] = []
        changed = False
        for key, published in ctx.lists.items():
            rules = published.rules
            entry: dict[str, Any] = {
                "entries": rules.total,
                "domain_rules": len(rules.tree),
                "exact_entries": len(rules.exact),
                "exceptions": len(rules.exceptions),
                "top_tlds": [
                    {"tld": tld, "count": count}
                    for tld, count in Counter(n.rsplit(".", 1)[-1] for n in rules.exact | rules.tree).most_common(12)
                ],
                "formats": {},
            }
            outputs = [(f.key, f.suffix) for f in formats.FORMATTERS] + [(CSV_KEY, CSV_SUFFIX)]
            for fmt_key, suffix in outputs:
                name = published.stem + suffix
                text = published.rendered[fmt_key]
                data = text.encode("utf-8")
                if fmt_key == CSV_KEY:
                    data = gzip.compress(data, compresslevel=9, mtime=0)
                digest = hashlib.sha256(data).hexdigest()
                (out / name).write_bytes(data)
                sums.append(f"{digest}  {name}\n")
                entry["formats"][fmt_key] = {"file": name, "size_bytes": len(data), "sha256": digest}
            entry["changed"] = published.rendered[formats.REFERENCE.key] != ctx.previous_texts[key]
            changed = changed or entry["changed"]
            files[key] = entry
            print(f"{published.stem:<10} {rules.total:>8} entries  changed={entry['changed']}")

        (out / "SHA256SUMS").write_text("".join(sorted(sums)), encoding="utf-8", newline="\n")
        stats = {
            "generated": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "changed": changed,
            "lists": files,
            "sources": ctx.source_stats,
            "validation": {"public_suffixes_dropped": dropped, "unknown_tld_dropped": bad_tld, **ctx.report},
        }
        (out / "stats.json").write_text(json.dumps(stats, indent=2) + "\n", encoding="utf-8", newline="\n")
        return Outputs(changed, stats)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build the dns-blocklist files.")
    parser.add_argument("--out", default=str(ROOT / "dist"), help="output directory (default: dist)")
    parser.add_argument("--previous", default="latest", help="'latest' (last release), a directory, or 'none'")
    parser.add_argument("--no-oracle", action="store_true", help="skip the public-resolver second opinions")
    args = parser.parse_args(argv)

    client = HttpClient(USER_AGENT)
    builder = Builder(
        Config(),
        client,
        ReleaseHistory(args.previous, REPO, client),
        None if args.no_oracle else DnsOracle(),
    )
    try:
        builder.run(Path(args.out))
    except GateError as exc:
        print(f"safety gate failed, nothing will be published: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
