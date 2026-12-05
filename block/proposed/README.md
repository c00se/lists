# Proposed lists

Extra UniFi lists to try **on top of** the live files. The live files are `block/host.txt`, `block/ip.txt`, `allow/hosts.txt` and `allow/ip.txt`, and nothing here changes them. Each file holds at most 9,000 entries. Started 2026-12-04 (Task 6 in `c00se/projects`).

| Contents | |
|---|---|
| [1](#1) | Status |
| [2](#2) | Files |
| [3](#3) | Why the filters |
| [4](#4) | Rebuild |
| [5](#5) | VPN traffic |

&nbsp;

## 1

**Status, 2026-12-05.** A second pass, `filter_shared.py`, dropped every name on a shared or CDN IP, on Cloudflare DNS (`1.1.1.1`), or on a service's IP or /24. The first build still had 9 threat names on `1.1.1.1` and 6 ad names on Quay's Akamai IPs. Later the same day it also dropped Microsoft edge rings (`msedge.net`), names under shared platforms (Azure, cloud storage, page hosts, tunnels: `SHARED_SUFFIXES`), and any name whose parent site or a made-up sibling name resolves to the same IP (wildcard or shared front). Kept: `host-01` 1,423, `host-02` 3,295, `host-03` 3,356; the 10,926 dropped names, each with its reason, are in `shared-ip-dropped.txt` (DNS-level blocking only). In UniFi: `ip-01` as `IP-BLOCKLIST-2` (E-03d); `ip-02` not attached, since every entry is already in `c00se/blocklist` `all-ips.txt` (E-03a); the three host files as `DOM-BLOCK-01` to `-03` (Task 6 record 2026-12-05).

**Status, 2026-12-04 (handover).**

| File | Entries | Kept of | Main drops |
|---|---|---|---|
| `allow/proposed/hosts-01-infra-media.txt` | 47 | – | Names already in `allow/hosts.txt` |
| `host-01-curated.txt` | 1,645 | 3,133 | 638 CNAME to a CDN, 434 protected suffix, 197 don't resolve, 59 CDN range |
| `host-02-ads-consensus.txt` | 8,357 | 20,608 (18,500 looked up) | 4,749 CDN range (4,244 Cloudflare), 3,704 don't resolve, 653 CNAME to a CDN |
| `host-03-threats.txt` | 8,998 | 160,478 (25,966 looked up) | 9,470 don't resolve, 5,538 CDN range, 3,752 protected or shared-hosting suffix, 1,290 CNAME to a CDN |
| `ip-01-firehol-l1.txt` | 4,628 | 4,640 | 12 reserved or wider than /8 |
| `ip-02-curated.txt` | 7,775 | 9,500 | 1,725 already covered by `ip-01` |

Rebuilt 2026-12-04 at about 10:30 UTC. Every IP of every allowed name (whitelist, `allow/hosts.txt`, `allow/proposed`) now counts as protected. A cross-check after the rebuild found 0 overlaps in `host-01` and live `host.txt`; 5 found in `host-02` and `host-03` (rotating IPs on Facebook, eBay/Akamai, GeForce, Microsoft) were removed by hand. `host-02` holds 8,357 because no more names had 3 votes. Every count per check is in `stats.json`. None of these lists is in UniFi. All E-00, E-03a and E-03b policies have been **paused** since 2026-12-04 08:10 UTC, and the live `c00se/lists` Network Lists are in no policy.

Name checks after the build: the only matches for big brands were look-alikes (`icloud.com.auth-id.us`, `apple.analnoe24.com`, `google.he.cn`) and Apple China telemetry `feedbackws.icloud.com.cn`, which is not on Apple's `17.0.0.0/8`. No `/32` entries, and no private IPs or public resolvers.

&nbsp;

## 2

**Live list cleaned (2026-12-04, your call).** `block/host.txt` lost 158 names (161 lines with duplicates) that sit on shared CDN IPs, CNAME to a CDN, or sit under a service you use. They are now in `block/host-shared-cdn.txt`, grouped by reason, to block at DNS (Technitium, UniFi ad blocking), never in a firewall policy.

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

Then always run the shared-IP pass (about 5 min), or the host files go back to holding shared IPs:

```bash
python3 -I block/proposed/filter_shared.py
```

&nbsp;

## 5

**VPN traffic (2026-12-04).** Each zone needs its own list policies, because UniFi takes one source zone per policy.

| Exit | List policies | IP lists | Domain lists |
|---|---|---|---|
| UniFi WireGuard server (Vpn zone, `10.100.100.0/24`) | E-00, E-03a, E-03b exist (paused with the rest) | Work | Work only if the client sends all traffic through the tunnel (`AllowedIPs = 0.0.0.0/0`) and uses the gateway `10.100.100.1` for DNS |
| 201–203 (VPN-Out, provider tunnels) | **None** | Add `E-03a Blocklist IPs VPN-Out→External` (Block, `IP-BLOCK`, syslog on), plus one per extra IP list. Reorder it above the zone default | **Can't work.** G-08 stops VPN-Out using the gateway's DNS, on purpose, so a domain list never learns IPs. Use the provider's blocking (Proton NetShield on VPN3) |
| Media 190 through WARP | Media's E-00, E-03a, E-03b | Work | Work: E-02 and E-02b keep Media's lookups on the gateway |

**Unproven:**

- That UniFi applies these External-zone policies to traffic leaving through a VPN client tunnel (WARP, 201–203).
- Which zone Teleport (`192.168.2.0/24`) is in.
- Whether DNS over HTTPS from the Vpn zone gets past the domain lists, since E-02b covers Media only.
