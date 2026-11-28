"""Rolling build history for the analytics page.

Lists are release assets and never committed, so there is no git history to chart. Instead the
Pages workflow keeps ``history.json`` on the site itself: each deploy reads the previous file from
the live site, appends the newest build's summary and the recent workflow results, and publishes
the result again. Run as ``python -m blocklist.history``.
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
from pathlib import Path
from typing import Any

from .net import HttpClient

KEEP_BUILDS = 120  # roughly a season of daily builds
KEEP_RUNS = 60


class BuildHistory:
    """The summaries of past builds plus the recent pipeline results."""

    def __init__(self, builds: list[dict[str, Any]] | None = None, runs: list[dict[str, Any]] | None = None) -> None:
        self.builds: list[dict[str, Any]] = builds or []
        self.runs: list[dict[str, Any]] = runs or []

    @classmethod
    def from_json(cls, text: str | None) -> BuildHistory:
        """Parse a previous history file; anything unreadable starts a fresh history."""
        if not text:
            return cls()
        try:
            data = json.loads(text)
            return cls(list(data.get("builds", [])), list(data.get("runs", [])))
        except (ValueError, AttributeError, TypeError):
            return cls()

    @staticmethod
    def summarize(stats: dict[str, Any]) -> dict[str, Any]:
        """The small part of a build's stats worth keeping for trends."""
        return {
            "generated": stats["generated"],
            "lists": {
                key: {
                    "entries": entry["entries"],
                    "domain_rules": entry["domain_rules"],
                    "exact_entries": entry["exact_entries"],
                }
                for key, entry in stats["lists"].items()
            },
            "sources": {s["name"]: s["exact"] + s["domain_rules"] for s in stats["sources"]},
            "validation": stats.get("validation", {}),
        }

    def add_build(self, stats: dict[str, Any], keep: int = KEEP_BUILDS) -> bool:
        """Append a build unless it is already recorded; return whether it was added."""
        summary = self.summarize(stats)
        if any(b.get("generated") == summary["generated"] for b in self.builds):
            return False
        self.builds = sorted([*self.builds, summary], key=lambda b: b["generated"])[-keep:]
        return True

    def set_runs(self, runs: list[dict[str, Any]], keep: int = KEEP_RUNS) -> None:
        """Replace the pipeline results with the latest ones (oldest first).

        Each run is ``{"at": ISO time, "result": "success" | "failure" | ..., "event": ...}``.
        """
        cleaned = [
            {
                "at": r["createdAt"],
                "result": r.get("conclusion") or r.get("status") or "unknown",
                "event": r.get("event", ""),
            }
            for r in runs
            if r.get("createdAt")
        ]
        self.runs = sorted(cleaned, key=lambda r: r["at"])[-keep:]

    def to_json(self) -> str:
        return json.dumps({"builds": self.builds, "runs": self.runs}, indent=1) + "\n"


def _read_previous(spec: str, client: HttpClient) -> str | None:
    """The previous history: an http(s) URL (a missing file is fine) or a local path."""
    if spec.startswith("https://"):
        try:
            return client.get(spec).decode("utf-8")
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return None
            raise
    path = Path(spec)
    return path.read_text(encoding="utf-8") if path.exists() else None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Update the rolling build history.")
    parser.add_argument("--stats", required=True, help="stats.json of the latest build (may be missing)")
    parser.add_argument("--previous", required=True, help="URL or path of the previous history.json")
    parser.add_argument("--runs", help="JSON from `gh run list --json createdAt,conclusion,status,event`")
    parser.add_argument("--out", required=True, help="where to write the new history.json")
    args = parser.parse_args(argv)

    client = HttpClient("dns-blocklist-history")
    history = BuildHistory.from_json(_read_previous(args.previous, client))
    stats_path = Path(args.stats)
    if stats_path.exists():
        history.add_build(json.loads(stats_path.read_text(encoding="utf-8")))
    if args.runs and Path(args.runs).exists():
        history.set_runs(json.loads(Path(args.runs).read_text(encoding="utf-8")))
    Path(args.out).write_text(history.to_json(), encoding="utf-8", newline="\n")
    print(f"history: {len(history.builds)} builds, {len(history.runs)} runs")
    return 0


if __name__ == "__main__":
    sys.exit(main())
