"""Everything that touches the network over HTTP: sources, reference data and previous releases."""

from __future__ import annotations

import csv
import io
import json
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

from .models import GateError, RuleSet, Source
from .parse import ListParser


class HttpClient:
    """Minimal HTTPS client with a size cap and retries."""

    def __init__(self, user_agent: str, timeout: float = 180.0, max_bytes: int = 128 << 20) -> None:
        self._user_agent = user_agent
        self._timeout = timeout
        self._max_bytes = max_bytes

    def get(self, url: str) -> bytes:
        if not url.startswith("https://"):  # never file:, ftp: or plain http, whatever the config says
            raise ValueError(f"refusing non-https URL: {url}")
        request = urllib.request.Request(url, headers={"User-Agent": self._user_agent})  # noqa: S310  https only, checked above
        with urllib.request.urlopen(request, timeout=self._timeout) as response:  # noqa: S310  https only, checked above
            data: bytes = response.read(self._max_bytes + 1)
        if len(data) > self._max_bytes:
            raise ValueError(f"larger than {self._max_bytes >> 20} MiB")
        return data

    def get_with_retries(self, url: str, tries: int = 3, backoff: float = 5.0) -> bytes:
        last: Exception | None = None
        for attempt in range(1, tries + 1):
            try:
                return self.get(url)
            except Exception as exc:  # network, HTTP or size problem: retry, then fail
                last = exc
                time.sleep(attempt * backoff)
        raise RuntimeError(f"{url}: {last}")


class SourceFetcher:
    """Downloads a source list and keeps only its plain DNS blocking rules."""

    def __init__(self, client: HttpClient, parser: type[ListParser] = ListParser) -> None:
        self._client = client
        self._parser = parser

    def fetch(self, source: Source) -> RuleSet:
        """Source exceptions are discarded on purpose: the published exceptions come from
        allow.txt only, so each one traces back to a decision recorded in this repository."""
        try:
            text = self._client.get_with_retries(source.url).decode("utf-8", errors="replace")
        except RuntimeError as exc:
            raise SystemExit(f"source {source.name!r} failed: {exc}") from exc
        exact: set[str] = set()
        tree: set[str] = set()
        for line in text.splitlines():
            rule = self._parser.parse_line(line)
            if rule and not rule.allow:
                (tree if rule.tree else exact).add(rule.domain)
        if not exact and not tree:
            raise SystemExit(f"source {source.name!r} failed: no usable entries (did the format change?)")
        return RuleSet(exact, tree)


class ReferenceData:
    """Public data used to validate the lists: the Public Suffix List and the Tranco ranking."""

    PSL_URL = "https://publicsuffix.org/list/public_suffix_list.dat"
    TRANCO_URL = "https://tranco-list.eu/top-1m.csv.zip"
    # Cisco Umbrella's free popularity list, built from real DNS traffic (so it also ranks the
    # subdomains and tracker hosts that matter to a DNS filter). Supplementary: see umbrella_top.
    UMBRELLA_URL = "https://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip"

    def __init__(self, client: HttpClient) -> None:
        self._client = client

    def public_suffixes(self) -> frozenset[str]:
        return self.parse_public_suffixes(self._client.get_with_retries(self.PSL_URL).decode("utf-8"))

    def top_sites(self, count: int) -> list[str]:
        return self._ranking(self.TRANCO_URL, count)

    def umbrella_top(self, count: int) -> list[str] | None:
        """Cisco Umbrella's ranking, or None if it cannot be fetched. It only adds names to review,
        so its absence weakens the check slightly but must never stop a build."""
        try:
            return self._ranking(self.UMBRELLA_URL, count)
        except Exception:  # supplementary data: any failure means "not available today"
            return None

    def _ranking(self, url: str, count: int) -> list[str]:
        raw = self._client.get_with_retries(url)
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            return self.parse_tranco(archive.read(archive.namelist()[0]).decode("utf-8"), count)

    @staticmethod
    def parse_public_suffixes(text: str) -> frozenset[str]:
        """ICANN-section suffixes of the Public Suffix List (plain entries only).

        Private-section entries (``github.io``, ``blogspot.com``) are deliberately excluded: they
        are real hosting domains that blocklists legitimately target.
        """
        try:
            section = text.split("// ===BEGIN ICANN DOMAINS===", 1)[1].split("// ===END ICANN DOMAINS===", 1)[0]
        except IndexError:
            raise GateError("public suffix list has an unexpected layout (ICANN section not found)") from None
        found = frozenset(
            ln.strip() for ln in section.splitlines() if ln.strip() and not ln.startswith("//") and ln[0] not in "*!"
        )
        if len(found) < 1000:
            raise GateError(f"public suffix list looks truncated ({len(found)} suffixes)")
        return found

    @staticmethod
    def parse_tranco(csv_text: str, count: int) -> list[str]:
        """The ``count`` most popular names from a Tranco ``rank,domain`` CSV."""
        names: list[str] = []
        for row in csv.reader(io.StringIO(csv_text)):
            if len(row) >= 2 and row[0].isdigit():
                names.append(row[1].strip().lower())
                if len(names) == count:
                    return names
        raise GateError(f"popularity list looks truncated ({len(names)} names)")


class ReleaseHistory:
    """The previous published files, for the size gates and for change detection.

    ``spec`` is ``latest`` (the last GitHub release), a directory holding earlier files, or
    ``none``. A missing release (HTTP 404, i.e. the very first build) is fine; any other failure
    aborts the build rather than silently skipping a safety gate.
    """

    def __init__(self, spec: str, repo: str, client: HttpClient) -> None:
        self._spec = spec
        self._repo = repo
        self._client = client

    def text(self, filename: str) -> str | None:
        if self._spec == "none":
            return None
        if self._spec != "latest":
            path = Path(self._spec) / filename
            return path.read_text(encoding="utf-8") if path.exists() else None
        url = f"https://github.com/{self._repo}/releases/latest/download/{filename}"
        try:
            return self._client.get(url).decode("utf-8")
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return None
            raise SystemExit(f"could not read the previous release ({filename}): HTTP {exc.code}") from exc
        except Exception as exc:
            raise SystemExit(f"could not read the previous release ({filename}): {exc}") from exc

    def stats(self) -> dict[str, Any] | None:
        text = self.text("stats.json")
        return json.loads(text) if text else None
