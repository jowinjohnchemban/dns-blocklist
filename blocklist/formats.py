"""Output formats. Every list is published in each of these, rendered from the same rules.

Fidelity differs, and each file says so in its header:

=========  ====================  ==========================
format     file                  subdomains of ``||d^`` rules
=========  ====================  ==========================
adblock    ``<name>.txt``        covered (full fidelity)
rpz        ``<name>.rpz``        covered (full fidelity)
hosts      ``<name>.hosts``      NOT covered (name only)
domains    ``<name>.domains``    NOT covered (name only)
=========  ====================  ==========================

A hosts file or a plain domain list has no way to say "and everything below it", so those two list
the name itself only. They are for software that cannot read the richer formats; prefer adblock or
RPZ wherever the consumer supports them.
"""

from __future__ import annotations

import time
from abc import ABC, abstractmethod

from .models import RuleSet, Source


class Formatter(ABC):
    """Renders a :class:`RuleSet` as one file format. Subclasses supply the body and the notes."""

    key: str  # short identifier used in stats.json
    suffix: str  # file name suffix
    comment: str  # comment prefix of the format

    def render(self, title: str, homepage: str, sources: list[Source], rules: RuleSet) -> str:
        lines = [
            f"{self.comment} Title: dns-blocklist: {title} [{self.key}]",
            f"{self.comment} Homepage: {homepage}",
            f"{self.comment} License: GPL-3.0-or-later, see ATTRIBUTION.md in the repository for the sources",
            f"{self.comment} Sources:",
            *(f"{self.comment}   {s.describe()}" for s in sources),
            self.comment,
            *(f"{self.comment} {note}" for note in self.notes()),
            *self.preamble(),
            *self.body(rules),
        ]
        return "\n".join(lines) + "\n"

    @abstractmethod
    def notes(self) -> list[str]:
        """Header lines explaining the syntax and its limits."""

    def preamble(self) -> list[str]:
        """Lines between the header and the rules (zone header for RPZ)."""
        return []

    @abstractmethod
    def body(self, rules: RuleSet) -> list[str]:
        """The rule lines."""


class AdblockFormatter(Formatter):
    key, suffix, comment = "adblock", ".txt", "!"

    def notes(self) -> list[str]:
        return [
            "Syntax: '||domain^' blocks the domain and all of its subdomains.",
            "        '0.0.0.0 domain' blocks that exact name only.",
            "        '@@||domain^' is an exception that wins over the rules above.",
        ]

    def body(self, rules: RuleSet) -> list[str]:
        return [
            *(f"||{d}^" for d in sorted(rules.tree)),
            *(f"0.0.0.0 {d}" for d in sorted(rules.exact)),
            *(f"@@||{d}^" for d in rules.exceptions),
        ]


class HostsFormatter(Formatter):
    key, suffix, comment = "hosts", ".hosts", "#"

    def notes(self) -> list[str]:
        return [
            "Hosts format cannot express subdomains: whole-domain rules are listed as the name",
            "itself only. Use the .txt (adblock) or .rpz file where your software supports it.",
        ]

    def body(self, rules: RuleSet) -> list[str]:
        return [f"0.0.0.0 {d}" for d in sorted(rules.tree | rules.exact)]


class DomainsFormatter(Formatter):
    key, suffix, comment = "domains", ".domains", "#"

    def notes(self) -> list[str]:
        return [
            "One name per line. Subdomains are NOT covered: whole-domain rules appear as the name",
            "itself only. Use the .txt (adblock) or .rpz file where your software supports it.",
        ]

    def body(self, rules: RuleSet) -> list[str]:
        return sorted(rules.tree | rules.exact)


class RpzFormatter(Formatter):
    """DNS Response Policy Zone (BIND, Knot Resolver, PowerDNS Recursor).

    ``CNAME .`` answers NXDOMAIN, ``CNAME rpz-passthru.`` is an explicit exception. The wildcard
    owner ``*.d`` covers subdomains, so exact and whole-domain rules keep their meaning.
    """

    key, suffix, comment = "rpz", ".rpz", ";"

    def __init__(self, serial: int | None = None) -> None:
        self._serial = serial

    def notes(self) -> list[str]:
        return ["Response Policy Zone: 'd CNAME .' blocks the name, '*.d CNAME .' its subdomains."]

    def preamble(self) -> list[str]:
        serial = int(time.time()) if self._serial is None else self._serial
        return ["$TTL 300", f"@ IN SOA localhost. root.localhost. ({serial} 3600 600 86400 300)", "  IN NS localhost."]

    def body(self, rules: RuleSet) -> list[str]:
        lines: list[str] = []
        for d in sorted(rules.tree):
            lines += [f"{d} CNAME .", f"*.{d} CNAME ."]
        lines += [f"{d} CNAME ." for d in sorted(rules.exact)]
        for d in rules.exceptions:
            lines += [f"{d} CNAME rpz-passthru.", f"*.{d} CNAME rpz-passthru."]
        return lines


# Published formats, in a stable order. The first one is the reference used by the gates.
FORMATTERS: tuple[Formatter, ...] = (AdblockFormatter(), RpzFormatter(), HostsFormatter(), DomainsFormatter())
REFERENCE = FORMATTERS[0]
