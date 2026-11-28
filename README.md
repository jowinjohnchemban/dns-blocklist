# dns-blocklist

[![Daily build](https://img.shields.io/github/actions/workflow/status/jowinjohnchemban/dns-blocklist/update.yml?label=daily%20build&logo=githubactions&logoColor=white)](https://github.com/jowinjohnchemban/dns-blocklist/actions/workflows/update.yml)
[![Tests](https://img.shields.io/github/actions/workflow/status/jowinjohnchemban/dns-blocklist/ci.yml?label=tests%20%2B%20lint&logo=github)](https://github.com/jowinjohnchemban/dns-blocklist/actions/workflows/ci.yml)
[![CodeQL](https://img.shields.io/github/actions/workflow/status/jowinjohnchemban/dns-blocklist/codeql.yml?label=CodeQL&logo=github)](https://github.com/jowinjohnchemban/dns-blocklist/actions/workflows/codeql.yml)
[![Latest release](https://img.shields.io/github/v/release/jowinjohnchemban/dns-blocklist?label=release&sort=date&logo=github)](https://github.com/jowinjohnchemban/dns-blocklist/releases/latest)
[![Provenance](https://img.shields.io/badge/provenance-attested-brightgreen?logo=githubactions&logoColor=white)](https://github.com/jowinjohnchemban/dns-blocklist/blob/main/SECURITY.md)
[![Default list entries](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fjowinjohnchemban.github.io%2Fdns-blocklist%2Fstats.json&query=%24.lists.default.entries&label=default%20list&color=blue&suffix=%20entries)](https://jowinjohnchemban.github.io/dns-blocklist/)
[![Strict list entries](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fjowinjohnchemban.github.io%2Fdns-blocklist%2Fstats.json&query=%24.lists.strict.entries&label=strict%20list&color=blueviolet&suffix=%20entries)](https://jowinjohnchemban.github.io/dns-blocklist/)
[![Last build](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fjowinjohnchemban.github.io%2Fdns-blocklist%2Fstats.json&query=%24.generated&label=last%20build&color=informational)](https://jowinjohnchemban.github.io/dns-blocklist/analytics.html)
[![Formats](https://img.shields.io/badge/formats-adblock%20%C2%B7%20rpz%20%C2%B7%20hosts%20%C2%B7%20domains%20%C2%B7%20csv-blue)](https://github.com/jowinjohnchemban/dns-blocklist#which-list)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue?logo=python&logoColor=white)](https://github.com/jowinjohnchemban/dns-blocklist/blob/main/pyproject.toml)
[![Code style: ruff](https://img.shields.io/badge/lint-ruff-261230?logo=ruff&logoColor=white)](https://github.com/jowinjohnchemban/dns-blocklist/blob/main/pyproject.toml)
[![Types: mypy strict](https://img.shields.io/badge/types-mypy%20strict-2a6db2)](https://github.com/jowinjohnchemban/dns-blocklist/blob/main/pyproject.toml)
[![No dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)](https://github.com/jowinjohnchemban/dns-blocklist/blob/main/pyproject.toml)
[![Licence](https://img.shields.io/github/license/jowinjohnchemban/dns-blocklist)](https://github.com/jowinjohnchemban/dns-blocklist/blob/main/LICENSE)
[![Last commit](https://img.shields.io/github/last-commit/jowinjohnchemban/dns-blocklist?logo=git&logoColor=white)](https://github.com/jowinjohnchemban/dns-blocklist/commits/main)
[![Stars](https://img.shields.io/github/stars/jowinjohnchemban/dns-blocklist?style=flat&logo=github)](https://github.com/jowinjohnchemban/dns-blocklist/stargazers)

DNS blocklists for **ads, malware, trackers and analytics**, rebuilt every day from well-known open
sources, deduplicated, checked against false positives, and published as GitHub releases. Use them in
a router, Pi-hole, AdGuard Home, Unbound, BIND, Knot Resolver or any DNS filter.

**Website:** <https://jowinjohnchemban.github.io/dns-blocklist/>

```
https://github.com/jowinjohnchemban/dns-blocklist/releases/latest/download/list.txt
```

## Which list?

| List | File | For |
|---|---|---|
| **default** | `list.txt` | **Start here.** Ads, malware and trackers. Tuned not to interrupt things people rely on. |
| strict | `strict.txt` | Everything, including analytics and device telemetry. More blocking, more chance of breakage. |
| ads | `ads.txt` | Advertising only. |
| malware | `malware.txt` | Malware, phishing and scams only. |
| trackers | `trackers.txt` | Cross-site tracking only. |
| analytics | `analytics.txt` | Analytics services and device telemetry only. |

Combine category lists yourself, or use `list.txt`.

Every list comes in four formats; replace `.txt` with the suffix. Download URL pattern:
`https://github.com/jowinjohnchemban/dns-blocklist/releases/latest/download/<name><suffix>`

| Suffix | Format | Subdomains of whole-domain rules |
|---|---|---|
| `.txt` | adblock syntax (AdGuard Home, uBlock-style DNS filters) | covered |
| `.rpz` | DNS Response Policy Zone (BIND, Unbound, Knot Resolver, PowerDNS) | covered |
| `.hosts` | hosts file (Pi-hole, dnsmasq-style tools) | **not** covered |
| `.domains` | one name per line | **not** covered |

| `.csv.gz` | CSV with categories, sources and a score, for systems that decide things | per row |

Hosts files and plain lists cannot say "and everything below it", so they list the name itself only.
Prefer `.txt` or `.rpz` wherever your software supports them.

### CSV for integrations

`list.csv.gz` and `strict.csv.gz` (and one per category) give each entry as a row, for SIEMs,
threat-intelligence platforms and scripts. Gzipped, UTF-8, header row, comma-separated.

| Column | Meaning |
|---|---|
| `domain` | the name |
| `match` | `wildcard` (the name and all subdomains) or `exact` (that name only) |
| `categories` | `;`-separated: `ads`, `malware`, `trackers`, `analytics`, `general` |
| `sources` | `;`-separated upstream lists that contain it |
| `source_count` | how many distinct upstream lists contain it |
| `score` | 0-100: the base risk of the most serious category (malware 80, trackers 50, general 40, ads 35, analytics 30) plus 5 per extra agreeing source, capped at +20 |
| `severity` | `high` (score 80+), `medium` (50+), else `low` |
| `in_default` | `true` if the default list (`list.txt`) also blocks this entry |
| `tld` | last label of the name |

The score is explainable, not a probability: it ranks how serious the *category* is and how many sources
agree. Upstream lists often republish each other, so agreement adds only a little. Severity describes the
kind of threat (malware is high, advertising is low), not how sure the project is that blocking is right.

```
curl -sL https://github.com/jowinjohnchemban/dns-blocklist/releases/latest/download/strict.csv.gz | gunzip | head
```

### Rule meaning

| Line | Meaning |
|---|---|
| `\|\|example.com^` | block `example.com` **and all of its subdomains** |
| `0.0.0.0 ads.example.com` | block **that exact name only** |
| `@@\|\|example.com^` | exception: never block this name or its subdomains (wins over the rules above) |

## Not too aggressive, on purpose

A list that breaks things gets turned off. Besides the usual deduplication, every build:

- **drops public suffixes** (`co.uk`, `firm.in`, ...) that sources list by mistake, since blocking one
  would block every site beneath it;
- **refuses to publish** if any name in `never-block.txt` (operating-system updates, push notifications,
  certificate checks, time servers, payments, sign-in, package registries, popular sites) would be blocked;
- **makes a person review** every popular site (top 1,000 of the [Tranco](https://tranco-list.eu/)
  and Cisco Umbrella rankings) that ends up blocked, and for ranks 1,000-10,000 asks free filtering
  resolvers run by established operators (AdGuard DNS, Control D, Cloudflare, Quad9, CleanBrowsing, Comodo,
  DNS0.eu, Cisco OpenDNS): a live, popular name that none of them blocks needs a decision before it ships;
- **keeps the default list lighter**: analytics and telemetry are only in `strict.txt`, and services that
  apps depend on (deep links, tag-manager CDNs, shared hosting) are listed in `recommended-allow.txt`;
- **fails closed**: if any source is unreachable or shrinks sharply, or the size swings, nothing is
  published and the previous release stays current;
- **skips what DNS cannot express** (URL paths, cosmetic rules, options such as `$third-party`) instead of
  widening it to a whole domain.

Details: [`blocklist/gates.py`](blocklist/gates.py). False positive? See [CONTRIBUTING.md](CONTRIBUTING.md).

## Verify a download

Each release has `SHA256SUMS` and a signed build-provenance attestation:

```
sha256sum -c --ignore-missing SHA256SUMS
gh attestation verify list.txt -R jowinjohnchemban/dns-blocklist
```

## Sources

See [ATTRIBUTION.md](ATTRIBUTION.md) and [`sources.txt`](sources.txt): StevenBlack, HaGeZi, uBlock Origin
(uAssets), EasyList and EasyPrivacy, AdGuard, URLhaus. Only the DNS-expressible part of each is used.

## How it is built

A small, dependency-free Python program (`python -m blocklist.build`), object-oriented with one class per
concern: `ListParser`, `RuleSet`, `Formatter`s, `Gate`s, `HttpClient`, `DnsOracle`, `Builder`. A GitHub
Actions workflow runs it daily and publishes the files as a release; **lists are never committed to git.**
Linted with ruff, type-checked with `mypy --strict`, unit-tested, analysed by CodeQL and scanned by OSV-Scanner.

```
python -m unittest discover -s tests -t .
python -m blocklist.build --previous none --no-oracle   # writes dist/
```

## Licence

The code and the lists are under **GPL-3.0-or-later** ([LICENSE](LICENSE)), because some sources are
GPL-3.0. Each source keeps its own licence and attribution ([ATTRIBUTION.md](ATTRIBUTION.md)). This is
a compilation of other people's work; the attribution matters. Not legal advice.

No warranty. Blocklists are opinionated and occasionally wrong; keep an easy way to turn filtering off.
