"""Parsing of source list lines into DNS-expressible rules.

Only what a DNS filter can express is kept. Everything else (cosmetic filters, URL paths, rule
options that narrow a rule) is dropped rather than guessed at or widened.

The published format is documented in README.md; consumers must apply the same meaning:

* ``||example.com^``          the domain and all of its subdomains
* ``0.0.0.0 ads.example.com`` that exact name only
* ``@@||example.com^``        exception, always wins
"""

from __future__ import annotations

import re
from typing import NamedTuple


class Rule(NamedTuple):
    domain: str
    allow: bool  # exception rule (@@||...)
    tree: bool  # covers subdomains too (||...^)


class ListParser:
    """Turns source list lines into :class:`Rule` objects."""

    # Lowercase letters, digits, '-', '_' and '.'. Anything else (wildcards, paths, ports,
    # non-ASCII) is not a plain hostname.
    _NAME = re.compile(r"[a-z0-9_.-]+")
    _IPV4_LIKE = re.compile(r"[0-9.]+")
    _SINKHOLES = ("0.0.0.0", "127.0.0.1")  # noqa: S104  hosts-file addresses, not binds
    _MAX_LABEL = 63

    @classmethod
    def valid_domain(cls, name: str) -> bool:
        """A plausible DNS name: 3-253 characters, at least one dot, not an IP address."""
        if not 3 <= len(name) <= 253 or "." not in name:
            return False
        if name.startswith(".") or name.endswith(".") or ".." in name:
            return False
        if not cls._NAME.fullmatch(name):
            return False
        for label in name.split("."):
            if len(label) > cls._MAX_LABEL or label[0] == "-" or label[-1] == "-":
                return False  # over-long label, or one that cannot be a host name label
        return not cls._IPV4_LIKE.fullmatch(name)  # a bare IPv4 address is not a domain

    @classmethod
    def parse_line(cls, line: str) -> Rule | None:
        """Parse one source line; None for anything that is not a plain DNS rule.

        Hosts-file lines and bare domains match that exact name only (as in Pi-hole). The only
        option accepted on a ``||`` rule is ``$all`` (every request type), which is the same as a
        plain domain block. Every other option narrows the rule in a way DNS cannot express, so
        the rule is skipped. Exceptions never take options.
        """
        line = line.strip().lower()
        if not line or line[0] in "#![":
            return None
        if " #" in line:  # trailing comment, common in hosts files
            line = line.split(" #", 1)[0].strip()

        allow = False
        if line.startswith("@@||"):
            allow, line = True, line[2:]
        if line.startswith("||"):
            return cls._parse_tree(line[2:], allow)
        return cls._parse_plain(line)

    @classmethod
    def _parse_tree(cls, body: str, allow: bool) -> Rule | None:
        if body.endswith("^$all") and not allow:
            body = body[: -len("$all")]
        if not body.endswith("^"):
            return None
        name = body[:-1]
        return Rule(name, allow, True) if cls.valid_domain(name) else None

    @classmethod
    def _parse_plain(cls, line: str) -> Rule | None:
        fields = line.split()
        if len(fields) >= 2 and fields[0] in cls._SINKHOLES:
            name = fields[1]
        elif len(fields) == 1:
            name = fields[0]
        else:
            return None
        return Rule(name, False, False) if cls.valid_domain(name) else None
