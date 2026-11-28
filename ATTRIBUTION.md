# Attribution

The lists are compilations of the sources below, filtered to the rules a DNS filter can apply. Thanks to
all of their maintainers. The lists are distributed under GPL-3.0-or-later; each source remains under its
own licence. `sources.txt` is the authoritative list of what is fetched.

| Source | Used from | Feeds | Licence | Notes |
|---|---|---|---|---|
| [StevenBlack/hosts](https://github.com/StevenBlack/hosts) | unified `hosts` | ads | MIT | The file header also credits upstream lists under other terms (for example CC BY 3.0); attribution is given here. Exact names only. |
| [HaGeZi DNS Blocklists](https://github.com/hagezi/dns-blocklists) | `popupads`, `tif.mini`, `native.*` (Amazon, Apple, Huawei, LG webOS, Roku, Samsung, Xiaomi), `multi` | ads, malware, analytics, general | GPL-3.0 | Copyright its authors. |
| [uBlock Origin uAssets](https://github.com/uBlockOrigin/uAssets) | `filters`, `badware`, `privacy` | ads, malware, trackers | GPL-3.0 | Copyright Raymond Hill and contributors. Only plain `\|\|domain^` and `\|\|domain^$all` rules are taken. |
| [EasyList and EasyPrivacy](https://easylist.to/) | `easylist.txt`, `easyprivacy.txt` | ads, trackers | GPL-3.0-or-later, dual-licensed with CC BY-SA 3.0 ([licence](https://easylist.to/pages/licence.html)) | Used under the GPL option. Only plain domain rules are taken. |
| [AdGuard filters](https://github.com/AdguardTeam/AdguardFilters) | Tracking Protection filter | analytics | GPL-3.0 | Copyright AdGuard. Only plain domain rules are taken. |
| [malware-filter / URLhaus filter](https://gitlab.com/malware-filter/urlhaus-filter) | `urlhaus-filter-hosts.txt` | malware | MIT (code); data from [abuse.ch URLhaus](https://urlhaus.abuse.ch/), CC0 | Copyright Ming Di Leom. Exact names only. |

## Maintainers' own list

`wildcard-block.txt` is maintained in this repository (GPL-3.0-or-later). Disconnect's tracker-protection list
and public ad-network documentation were consulted when choosing entries; nothing is copied from them.

## Reference data (not redistributed)

Used during the build only, to validate the lists; never included in them:

- [Public Suffix List](https://publicsuffix.org/) (MPL-2.0): to drop public suffixes.
- [Tranco](https://tranco-list.eu/) ranking and the free [Cisco Umbrella popularity list](https://umbrella.cisco.com/blog/cisco-umbrella-1-million): to find popular names that need review.
- Free public filtering resolvers (AdGuard DNS, Control D, Cloudflare, Quad9, CleanBrowsing, Comodo, DNS0.eu,
  Cisco OpenDNS): queried for second opinions on popular names only, never used as a source of entries.

Not used: Fortinet FortiGuard and Cisco Talos reputation data. They are lookup services or licensed feeds
whose terms do not allow bulk, automated use, and abuse.ch ThreatFox, whose exports now need an account key.

## Notes

- Only domain names are taken from each source; comments, cosmetic rules and anything else are discarded.
- To add a source, record its licence here first. If a rights holder objects to its inclusion, open an issue
  and it will be removed.
- This file is a good-faith attribution record, not legal advice.
