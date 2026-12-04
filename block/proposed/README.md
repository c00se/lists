# Proposed lists

Extra UniFi lists to try **on top of** the live files. The live files are `block/host.txt`, `block/ip.txt`, `allow/hosts.txt` and `allow/ip.txt`, and nothing here changes them. Each file holds at most 9,000 entries. Started 2026-12-04 (Task 6 in `c00se/projects`).

| Contents | |
|---|---|
| [1](#1) | Status |
| [2](#2) | Files |
| [3](#3) | Why the filters |
| [4](#4) | Rebuild |

&nbsp;

## 1

**Status, 2026-12-04 (handover).**

| Item | State |
|---|---|
| `allow/proposed/hosts-01-infra-media.txt` | **Done.** 47 names not yet covered by `allow/hosts.txt` |
| `make.py` | Written. Its first run was still doing DNS lookups when the session closed, so **no block or IP files exist yet**. Rerun it ([4](#4)) |
| PR | Open on branch `claude/intelligent-brahmagupta-hzv2p5`. Merge once the five files are in |
| UniFi | Nothing added. All E-00, E-03a and E-03b policies have been **paused** since 2026-12-04 08:10 UTC. The live `c00se/lists` Network Lists are in no policy |

&nbsp;

## 2

**Files.** Try them in this order, one step at a time.

| Step | File | Source |
|---|---|---|
| Allow 1 | `allow/proposed/hosts-01-infra-media.txt` | GitHub, Docker Hub, UniFi cloud, Cloudflare DNS and WARP, Tailscale, OS mirrors, Let's Encrypt, CrowdSec, Anthropic, the R-01 AU media and Brightcove names |
| Block 1 | `host-01-curated.txt` | `c00se/blocklist` `list-hostnames*.txt`: the ~3,000-name list from 2026-12-03, before the 95k switch |
| Block 2 | `host-02-ads-consensus.txt` | Ad and tracker names on 3 or more of 11 lists (hagezi pro.mini, AdGuard DNS, anudeepND, EasyList, EasyPrivacy, Prigent-Ads, yoyo, d3ward, StevenBlack, frogeye, plus your own lists), most-listed first |
| Block 3 | `host-03-threats.txt` | Stalkerware indicators, Prigent-Crypto, hagezi TIF mini |
| IP 1 | `ip-01-firehol-l1.txt` | FireHOL level 1 (Spamhaus DROP and EDROP, DShield, Feodo …) |
| IP 2 | `ip-02-curated.txt` | `c00se/blocklist` `list-ips.txt` (houseofbugs `udm-ips`): the IP list from 2026-12-03, minus what IP 1 already covers |

Each file is a separate Network List. Because UniFi takes one list per policy, each file also needs its own 13 policies.

The raw URL pattern is `https://raw.githubusercontent.com/c00se/lists/refs/heads/main/block/proposed/<file>`. Before the PR merges, use `refs/heads/claude/intelligent-brahmagupta-hzv2p5` in place of `refs/heads/main`.

&nbsp;

## 3

**Why the filters.** A UniFi firewall Domain list blocks every IP a listed name resolves to, and blocks the name's subdomains too. The Task 6 records for 2026-12-03 and 2026-12-04 show this breaking Plex, iCloud, Google Play, 7plus, Docker Hub and `unifi.ui.com`.

A hostname is kept only if all of the following hold:

| # | Check |
|---|---|
| 1 | It is a valid UniFi name (no `_`). It is not under a protected suffix and not a parent of one. The protected suffixes are GitHub, Docker, Cloudflare, UniFi, Tailscale, Apple, Google, Microsoft, Amazon, Netflix, Disney, Spotify, Plex, the AU media services, the CDNs, `shared-hosting.txt` in `c00se/blocklist`, and the whitelist |
| 2 | It resolves (Cloudflare DoH, IPv4) to public IPs. A name that resolves to nothing blocks nothing |
| 3 | None of its IPs is in the Cloudflare, CloudFront, S3, Fastly, Google front-end or Apple `17.0.0.0/8` ranges |
| 4 | No CNAME in its chain points to Akamai, Fastly, Azure, Edgecast, `apple-dns.net`, Shopify, WP Engine or similar. Akamai publishes no IP ranges, so this is the only check that catches it |
| 5 | None of its IPs is shared with a protected service's live address: Docker Hub, `unifi.ui.com`, GitHub, Plex, 7plus/Brightcove and others in `PROTECTED_HOSTS` |

IP entries are dropped if they are reserved, wider than a /8, overlap a CDN range, cover a protected IP, or cover a public DNS resolver. Single IPs are written without `/32`, because UniFi drops that form.

**Not covered:**

- Lookups are IPv4 only, but E-03b also blocks over IPv6.
- The lookups use Cloudflare's resolver, not an AU one.
- A name that moves onto a CDN after the build is not caught, because these files don't rebuild daily.
- A shared IP that isn't listed in the checks above gets through.
- The total UniFi will take across all lists is untested.

&nbsp;

## 4

**Rebuild.** About 10–30 min, mostly DNS lookups. With `c00se/blocklist` and `c00se/whitelist` cloned beside this repo; source lists are downloaded into the scratch folder if missing:

```bash
python3 -I block/proposed/make.py . ../blocklist ../whitelist <scratch folder>
```

It writes the five files and `stats.json` (the count dropped by each check) into `block/proposed/`.
