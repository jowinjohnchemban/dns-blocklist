# Contributing

## A site or app is broken by a blocked name

Open a **false-positive** issue (template provided) with the exact domain and what stopped working.
The fix is one of:

- `allow.txt` when the name is plainly not an ad, tracker or threat; it is then unblocked in every list.
- `recommended-allow.txt` when blocking is legitimate but too disruptive for the default list
  (`list.txt`); it stays in `strict.txt` and the category lists.
- `wildcard-block.txt` when an ad network is only partly covered (for example `doubleclick.net` listed as an
  exact name, so unlisted subdomains get through). Pure advertising infrastructure only, never whole company lists.
- `reviewed-blocked.txt` when a popular name is blocked **on purpose** and a person has looked at it.

Say what broke in the commit message: these files are the project's decision log.

## Adding a source

1. Check its licence is compatible with GPL-3.0-or-later and record it in `ATTRIBUTION.md`.
2. Add one line to `sources.txt` with the right category.
3. Run the build locally (below) and read the gates' output before opening the pull request.

## Code standards

The builder is object-oriented, one class per concern, standard library only (no dependencies, on purpose).

- Types everywhere; `mypy --strict` must pass.
- `ruff check` and `ruff format` must pass; the rule set includes security checks.
- Explain *why* in comments and docstrings, not *what*.
- Every behaviour has a unit test. Network access stays in `net.py` and `oracle.py`, so everything
  else is testable offline.

```
pip install -r requirements-dev.txt
ruff check . && ruff format --check . && mypy
python -m unittest discover -s tests -t .
python -m blocklist.build --previous none --no-oracle   # writes dist/
```

Commits: small, one logical change each, imperative subject line.
