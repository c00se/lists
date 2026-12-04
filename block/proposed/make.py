#!/usr/bin/env python3
"""Build the proposed UniFi lists in block/proposed/ and allow/proposed/.

Usage: python3 -I make.py <lists repo> <blocklist repo> <whitelist repo> <sources dir>
<sources dir> caches the third-party lists (downloaded if missing), named by the first
8 hex chars of md5(url + newline). Written 2026-12-04, Task 6. Run once by the agent; not on CI.

Every file holds at most CAP entries. Nothing here touches the live files
(block/host.txt, block/ip.txt, allow/hosts.txt, allow/ip.txt).

Why the filters: a UniFi firewall Domain list blocks the IPs a name resolves to, and the
name's subdomains (Task 6 records, 2026-12-03 and -04). So one name on a shared IP blocks
every site on that IP. A name is kept only if ALL of these hold:
  1. Valid for UniFi (no '_'), not under a protected suffix, and not a parent of one.
  2. It resolves (Cloudflare DoH, IPv4) to public IPs: a dead name blocks nothing.
  3. No address in a shared CDN's published ranges: Cloudflare, CloudFront, S3, Fastly,
     Google front ends, Apple 17.0.0.0/8.
  4. No CNAME in its chain under a shared CDN or hosting name (Akamai, Fastly, Azure
     Front Door, Edgecast, apple-dns ...). Akamai publishes no ranges: this is how it's caught.
  5. No address shared with any allowed name: whitelist, allow/hosts.txt, allow/proposed,
     PROTECTED_HOSTS (resolved at run time).
"""
import hashlib, ipaddress, json, os, random, re, sys, urllib.parse, urllib.request
from concurrent.futures import ThreadPoolExecutor

CAP = 9_000
lists_repo, bl_repo, wl_repo, src = sys.argv[1:5]
LABEL = re.compile(r'^(?!-)[a-z0-9-]{1,63}(?<!-)$')

def src_file(url):
    """Local copy of a source list; downloaded into <sources dir> if missing."""
    p = os.path.join(src, hashlib.md5((url + '\n').encode()).hexdigest()[:8])
    if not os.path.exists(p):
        os.makedirs(src, exist_ok=True)
        open(p, 'w').write(fetch(url))
    return p

def read(p):
    return open(p, encoding='utf-8', errors='replace').read() if os.path.exists(p) else ''

def fetch(url):
    with urllib.request.urlopen(urllib.request.Request(url, headers={'User-Agent': 'lists-proposed'}), timeout=60) as r:
        return r.read().decode()

def host(s):
    h = s.lower().strip().rstrip('.')
    return h if '.' in h and all(LABEL.match(x) for x in h.split('.')) else None

def names(text):
    """Plain, hosts (0.0.0.0 x), adblock (||x^) and RPZ (x CNAME .) -> names in file order."""
    out = []
    for raw in text.splitlines():
        s = raw.split('#', 1)[0].strip()
        if not s or s[0] in '!;[$@':
            continue
        p = s.split()
        if p[0].startswith('||'):
            c = p[0][2:].split('^')[0]
        elif len(p) >= 2 and p[0] in ('0.0.0.0', '127.0.0.1', '::', '::1'):
            c = p[1]
        elif len(p) >= 2 and p[1].upper() == 'CNAME':
            c = p[0]
            if c.startswith('*.'):
                continue                      # RPZ wildcard line duplicates the apex line
        else:
            c = p[0]
        if (h := host(c)) and h not in ('localhost', 'localhost.localdomain', 'broadcasthost'):
            out.append(h)
    return list(dict.fromkeys(out))

def file_names(p):
    return names(read(p))

# ---------- protected names ----------
# Never block these or anything under them; never block a parent of them.
PROTECTED = set('''
github.com githubusercontent.com githubassets.com githubapp.com ghcr.io github.io
docker.com docker.io dockerhub.com
cloudflare.com cloudflare.net cloudflare-dns.com cloudflareclient.com cloudflarewarp.com one.one.one.one
ui.com ubnt.com ubnt.co unifi-ai.com svc.ui.com
tailscale.com tailscale.io ts.net
debian.org ubuntu.com proxmox.com letsencrypt.org lencr.org crowdsec.net
anthropic.com claude.ai claude.com
apple.com icloud.com icloud-content.com mzstatic.com apple-dns.net aaplimg.com cdn-apple.com apple.news itunes.com
google.com googleapis.com gstatic.com googleusercontent.com googlevideo.com youtube.com ytimg.com ggpht.com
android.com gvt1.com gvt2.com
microsoft.com live.com microsoftonline.com office.com office365.com windows.com windowsupdate.com msftconnecttest.com msftncsi.com xboxlive.com
amazon.com amazon.com.au amazonaws.com primevideo.com aiv-cdn.net aiv-delivery.net media-amazon.com
netflix.com netflix.net nflxvideo.net nflxso.net nflxext.com nflximg.net
disneyplus.com bamgrid.com dssott.com disney-plus.net
spotify.com scdn.co spotifycdn.com
plex.tv plex.direct plex.bz plexapp.com
7plus.com.au swm.digital swmdigital.com.au 7vodcloud.io abc.net.au sbs.com.au 9now.com.au nine.com.au 10play.com.au
kayosports.com.au streamotion.com.au binge.com.au foxtel.com.au stan.com.au
brightcove.com brightcove.net boltdns.net oztam.com.au
fastly.net fastlylb.net akamai.net akamaiedge.net akamaized.net akamaihd.net edgekey.net edgesuite.net akadns.net akamaitechnologies.com
cloudfront.net azureedge.net azurefd.net
proton.me protonmail.com protonvpn.com mullvad.net
facebook.com fbcdn.net instagram.com whatsapp.net whatsapp.com
'''.split())

# Concrete names whose IPs must never be blocked (resolved at run time).
PROTECTED_HOSTS = '''
github.com api.github.com codeload.github.com objects.githubusercontent.com raw.githubusercontent.com ghcr.io pkg-containers.githubusercontent.com
registry-1.docker.io auth.docker.io production.cloudfront.docker.com download.docker.com hub.docker.com
unifi.ui.com account.ui.com sso.ui.com fw-download.ubnt.com
tailscale.com login.tailscale.com controlplane.tailscale.com derp1.tailscale.com
deb.debian.org security.debian.org archive.ubuntu.com download.proxmox.com acme-v02.api.letsencrypt.org
api.anthropic.com claude.ai
plex.tv clients.plex.tv app.plex.tv metadata.provider.plex.tv
7plus.com.au location.swmdigital.com.au videoservice.swm.digital manifest.prod.boltdns.net 7plus.cdn03.7vodcloud.io
iview.abc.net.au www.sbs.com.au www.9now.com.au 10play.com.au kayosports.com.au
gateway.icloud.com play.googleapis.com android.googleapis.com
www.netflix.com www.youtube.com www.google.com
'''.split()

# A CNAME under one of these means the name lives on shared CDN or hosting IPs.
SHARED_CNAME = set('''
akamai.net akamaiedge.net akamaized.net akamaihd.net edgekey.net edgesuite.net akadns.net akamaitechnologies.com
fastly.net fastlylb.net cloudfront.net amazonaws.com
azureedge.net azurefd.net msedge.net t-msedge.net trafficmanager.net
apple-dns.net aaplimg.com cdn-apple.com
googlehosted.com ghs.googlehosted.com google.com googleusercontent.com
cloudflare.net cdn.cloudflare.net
edgecastcdn.net systemcdn.net llnwd.net llnw.net footprint.net cdngc.net cdn77.org b-cdn.net kxcdn.com
stackpathdns.com stackpathcdn.com incapdns.net impervadns.net
wpengine.com wpenginepowered.com omtrdc.net 2o7.net myshopify.com shops.myshopify.com squarespace.com wixdns.net
github.io github.com netlify.app netlify.com vercel-dns.com vercel.app pages.dev
'''.split())

def under(h, suffixes):
    parts = h.split('.')
    return any('.'.join(parts[i:]) in suffixes for i in range(len(parts)))

# ---------- CDN ranges ----------
def cdn_ranges():
    nets = [('Cloudflare', s) for s in json.loads(fetch('https://api.cloudflare.com/client/v4/ips'))['result']['ipv4_cidrs']]
    aws = json.loads(fetch('https://ip-ranges.amazonaws.com/ip-ranges.json'))
    nets += [('CloudFront', p['ip_prefix']) for p in aws['prefixes'] if p['service'] == 'CLOUDFRONT']
    nets += [('S3', p['ip_prefix']) for p in aws['prefixes'] if p['service'] == 'S3']
    nets += [('Fastly', s) for s in json.loads(fetch('https://api.fastly.com/public-ip-list'))['addresses']]
    v4 = lambda u: [p['ipv4Prefix'] for p in json.loads(fetch(u))['prefixes'] if 'ipv4Prefix' in p]
    cloud = [ipaddress.ip_network(s) for s in v4('https://www.gstatic.com/ipranges/cloud.json')]
    goog = [ipaddress.ip_network(s) for s in v4('https://www.gstatic.com/ipranges/goog.json')]
    for g in goog:                         # Google front ends = goog.json minus cloud.json
        rest = [g]
        for c in cloud:
            rest = [x for r in rest for x in (r.address_exclude(c) if c.subnet_of(r) else ([] if r.subnet_of(c) else [r]))]
        nets += [('Google', str(x)) for x in rest]
    nets.append(('Apple', '17.0.0.0/8'))
    return [(k, ipaddress.ip_network(n)) for k, n in nets if ':' not in n]

def cdn_of_ip(ip, ranges):
    a = ipaddress.ip_address(ip)
    return next((k for k, n in ranges if a in n), None)

# ---------- DNS ----------
def resolve(h):
    """-> (ipv4 list, cname list) or None on failure."""
    req = urllib.request.Request('https://cloudflare-dns.com/dns-query?type=A&name=' + urllib.parse.quote(h),
                                 headers={'accept': 'application/dns-json'})
    for _ in range(3):
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                d = json.load(r)
            ans = d.get('Answer', [])
            return ([a['data'] for a in ans if a.get('type') == 1],
                    [a['data'].rstrip('.').lower() for a in ans if a.get('type') == 5])
        except Exception:
            pass
    return None

def resolve_all(hs):
    with ThreadPoolExecutor(64) as ex:
        return dict(zip(hs, ex.map(resolve, hs)))

# ---------- selection ----------
STATS = {}

def verdict(h, r, ranges, protected_ips):
    if r is None:
        return 'lookup failed'
    ips, cnames = r
    if not ips:
        return 'no A record'
    if any(not ipaddress.ip_address(i).is_global for i in ips):
        return 'private or sinkhole IP'
    for c in cnames:
        if under(c, SHARED_CNAME) or under(c, PROTECTED):
            return 'CNAME to shared CDN'
    for i in ips:
        if (k := cdn_of_ip(i, ranges)):
            return f'CDN range ({k})'
        if i in protected_ips:
            return 'IP shared with a protected service'
    return None

def pick(label, candidates, taken, ranges, protected_ips, max_lookups=120_000):
    """Static filters, then resolve in priority order until CAP are kept."""
    st = STATS.setdefault(label, {})
    pre = []
    for h in candidates:
        if h in taken:
            st['already listed'] = st.get('already listed', 0) + 1
        elif under(h, PROTECTED) or under(h, SHARED_SUFFIXES):
            st['protected or shared-hosting suffix'] = st.get('protected or shared-hosting suffix', 0) + 1
        elif h in PARENTS:
            st['parent of a protected name'] = st.get('parent of a protected name', 0) + 1
        else:
            pre.append(h)
    kept, i, looked = [], 0, 0
    while len(kept) < CAP and i < len(pre) and looked < max_lookups:
        batch = pre[i:i + (CAP - len(kept)) * 2 + 500]
        i += len(batch); looked += len(batch)
        res = resolve_all(batch)
        for h in batch:
            v = verdict(h, res[h], ranges, protected_ips)
            if v:
                st[v] = st.get(v, 0) + 1
            elif len(kept) < CAP:
                kept.append(h)
    st['candidates'] = len(candidates); st['looked up'] = looked; st['kept'] = len(kept)
    taken.update(kept)
    return kept

def write(path, header, items):
    with open(path, 'w') as f:
        f.write(''.join(f'# {l}\n' for l in header))
        f.write(''.join(x + '\n' for x in items))
    print(f'{path}: {len(items)}')

def stable_shuffle(xs):
    return sorted(xs, key=lambda h: hashlib.md5(h.encode()).hexdigest())

# ---------- main ----------
SHARED_SUFFIXES = {l.split('#', 1)[0].strip() for l in read(os.path.join(bl_repo, 'shared-hosting.txt')).splitlines()} - {''}
WHITELIST = set(file_names(os.path.join(wl_repo, 'whitelist.txt'))) | set(file_names(os.path.join(lists_repo, 'allow/hosts.txt')))
PROTECTED_LITERAL = set(PROTECTED_HOSTS) | WHITELIST
# Whitelisted names are allow-listed in UniFi already: treat them as protected too.
PROTECTED |= WHITELIST

PARENTS = {'.'.join(x.split('.')[i:]) for x in PROTECTED | PROTECTED_LITERAL for i in range(1, len(x.split('.')) - 1)}
ranges = cdn_ranges()
# Every allowed name's IPs are protected too (2026-12-04: Adobe 66.117.20.x = om.cbsi.com,
# WP Engine 141.193.213.x = oztam.com.au, GitHub Pages custom domains, Netlify = letsencrypt.org).
ALLOWED = PROTECTED_LITERAL | set(file_names(os.path.join(lists_repo, 'allow/proposed/hosts-01-infra-media.txt')))
ALLOWED |= {'www.' + h for h in ALLOWED if h.count('.') == 1}
pres = resolve_all(sorted(ALLOWED))
protected_ips = {i for r in pres.values() if r for i in r[0]}
print('protected IPs:', len(protected_ips), 'from', len(ALLOWED), 'allowed names')

live_block = set(file_names(os.path.join(lists_repo, 'block/host.txt')))
taken = set(live_block)
out = os.path.join(lists_repo, 'block/proposed')

# H1: the curated lists in c00se/blocklist (DOM-BLOCKLIST of 2026-12-03, ~3,000 names).
curated = []
for fn in ('list-hostnames.txt', 'list-hostnames-1.txt', 'list-hostnames-2.txt'):
    curated += file_names(os.path.join(bl_repo, fn))
h1 = pick('host-01', list(dict.fromkeys(curated)), taken, ranges, protected_ips)

# H2: ad and tracker names listed by at least 3 of 11 independent lists, most-listed first.
ADS = ['https://raw.githubusercontent.com/hagezi/dns-blocklists/refs/heads/main/adblock/pro.mini.txt',
       'https://v.firebog.net/hosts/AdguardDNS.txt',
       'https://raw.githubusercontent.com/anudeepND/blacklist/master/adservers.txt',
       'https://v.firebog.net/hosts/Easylist.txt',
       'https://v.firebog.net/hosts/Easyprivacy.txt',
       'https://v.firebog.net/hosts/Prigent-Ads.txt',
       'https://pgl.yoyo.org/adservers/serverlist.php?hostformat=hosts&showintro=0&mimetype=plaintext',
       'https://raw.githubusercontent.com/d3ward/toolz/master/src/d3host.txt',
       'https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts',
       'https://hostfiles.frogeye.fr/firstparty-trackers-hosts.txt']
score = {}
for u in ADS:
    for h in file_names(src_file(u)):
        score[h] = score.get(h, 0) + 1
for h in curated:                       # your own lists count as one more vote
    score[h] = score.get(h, 0) + 1
ads = sorted((h for h, s in score.items() if s >= 3), key=lambda h: (-score[h], h))
h2 = pick('host-02', ads, taken, ranges, protected_ips)

# H3: threats: stalkerware, crypto-miners, then hagezi TIF mini (malware, phishing, scam).
THREATS = ['https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/generated/hosts',
           'https://v.firebog.net/hosts/Prigent-Crypto.txt']
thr = []
for u in THREATS:
    thr += file_names(src_file(u))
thr += stable_shuffle(file_names(src_file('https://raw.githubusercontent.com/hagezi/dns-blocklists/main/rpz/tif.mini.txt')))
h3 = pick('host-03', list(dict.fromkeys(thr)), taken, ranges, protected_ips, max_lookups=60_000)

# ---------- IPs ----------
def ip_ok(n, st):
    if not n.is_global or n.prefixlen < 8:
        st['reserved or too wide'] = st.get('reserved or too wide', 0) + 1; return False
    for k, r in ranges:
        if n.overlaps(r):
            st[f'overlaps CDN ({k})'] = st.get(f'overlaps CDN ({k})', 0) + 1; return False
    if any(ipaddress.ip_address(p) in n for p in protected_ips):
        st['covers a protected IP'] = st.get('covers a protected IP', 0) + 1; return False
    if any(ipaddress.ip_address(d) in n for d in ('1.1.1.1', '1.0.0.1', '8.8.8.8', '8.8.4.4', '9.9.9.9', '9.9.9.11', '149.112.112.112')):
        st['covers a public resolver'] = st.get('covers a public resolver', 0) + 1; return False
    return True

def ip_entries(text):
    out = []
    for raw in text.splitlines():
        s = raw.split('#', 1)[0].strip()
        if not s:
            continue
        try:
            out.append(ipaddress.ip_network(s.split()[0], strict=False))
        except ValueError:
            pass
    return [n for n in dict.fromkeys(out) if n.version == 4]

def fmt(n):
    return str(n.network_address) if n.prefixlen == 32 else str(n)   # UniFi drops x.x.x.x/32

live_ip = ip_entries(read(os.path.join(lists_repo, 'block/ip.txt')))
ip_taken = list(live_ip)

def pick_ip(label, cands):
    st = STATS.setdefault(label, {})
    kept = []
    for n in cands:
        if len(kept) >= CAP:
            st['over cap'] = st.get('over cap', 0) + 1
        elif any(n.subnet_of(t) for t in ip_taken):
            st['already covered'] = st.get('already covered', 0) + 1
        elif ip_ok(n, st):
            kept.append(n)
    st['candidates'] = len(cands); st['kept'] = len(kept)
    ip_taken.extend(kept)
    return kept

# I1: FireHOL level 1 (Spamhaus DROP/EDROP, DShield, Feodo, ...), minus reserved ranges.
i1 = pick_ip('ip-01', ip_entries(read(src_file('https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset'))))
# I2: c00se/blocklist list-ips.txt (IP-BLOCKLIST of 2026-12-03, houseofbugs udm-ips).
i2 = pick_ip('ip-02', ip_entries(read(os.path.join(bl_repo, 'list-ips.txt'))))

hdr = lambda what: [what, f'Built 2026-12-04 by block/proposed/make.py. At most {CAP:,} entries. See block/proposed/README.md.']
write(os.path.join(out, 'host-01-curated.txt'), hdr('Proposed step 1: your curated blocklist names (c00se/blocklist list-hostnames*.txt), filtered safe.'), sorted(h1))
write(os.path.join(out, 'host-02-ads-consensus.txt'), hdr('Proposed step 2: ad/tracker names on 3+ independent lists, most-listed first, filtered safe.'), h2)
write(os.path.join(out, 'host-03-threats.txt'), hdr('Proposed step 3: stalkerware, crypto-miners, hagezi TIF mini; filtered safe.'), sorted(h3))
write(os.path.join(out, 'ip-01-firehol-l1.txt'), hdr('Proposed IP step 1: FireHOL level 1 minus reserved, CDN and protected ranges.'), [fmt(n) for n in i1])
write(os.path.join(out, 'ip-02-curated.txt'), hdr('Proposed IP step 2: c00se/blocklist list-ips.txt minus CDN ranges and what ip-01 covers.'), [fmt(n) for n in i2])
json.dump(STATS, open(os.path.join(out, 'stats.json'), 'w'), indent=1, sort_keys=True)
print(json.dumps(STATS, indent=1, sort_keys=True))
