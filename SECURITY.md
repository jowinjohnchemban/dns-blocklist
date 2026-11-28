# Security policy

## What matters here

These lists are consumed automatically by routers and DNS filters, so the worst failures are:

- a list that blocks something people depend on (an outage for every user), and
- a tampered list (the maintainer's account or the build being compromised).

## Reporting

Please report problems **privately** through
[GitHub security advisories](https://github.com/jowinjohnchemban/dns-blocklist/security/advisories/new).
A name that is blocked by mistake is not a security issue: use the false-positive issue template.

## How the project defends itself

- Lists are built only by the GitHub Actions workflow and published as releases; nothing is committed.
- Every release has a build-provenance attestation. Verify a download:
  `gh attestation verify list.txt -R jowinjohnchemban/dns-blocklist`
- `SHA256SUMS` is published with every release.
- The builder has **no third-party dependencies**; workflow actions are pinned to commit SHAs and
  updated through reviewed pull requests.
- A build that fails any safety gate publishes nothing (see `blocklist/gates.py`).
- CodeQL analyses the code and the workflows weekly and on every change.
- [OSV-Scanner](https://google.github.io/osv-scanner/) checks the dependency manifests (the pinned development
  tools) against the OSV vulnerability database on every pull request and weekly.
