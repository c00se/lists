#!/usr/bin/env python3
"""Second pass over the proposed host lists, after make.py (2026-12-05, Task 6).

A UniFi firewall Domain list blocks every IP a listed name resolves to. This drops
names whose IPs are shared, so blocking them would hit other sites:

  1. it doesn't resolve (IPv4, Cloudflare DoH): it blocks nothing
  2. an IP is shared by 3 or more registrable domains across the three lists
     (shared hosting, parking, ad servers on shared fronts)
  3. an IP's reverse name is a CDN or shared host (Akamai, Fastly, Microsoft edge ...);
     Google Cloud VMs (googleusercontent) are single tenant and stay
  4. the name is under a shared platform (SHARED_SUFFIXES: Microsoft edge, Azure, cloud storage, page hosts,
     tunnels), or a made-up sibling name or the parent site resolves to the same IP (wildcard or shared front),
     or an IP is in WP Engine's shared range or Cloudflare DNS (1.1.1.0/24, 1.0.0.0/24)
  5. an IP, or its /24, is the live IP of a service in use (PROTECTED_NAMES)

Rewrites host-0*.txt in place and writes shared-ip-dropped.txt with the reason
for each dropped name. Run from the repo root after make.py:

    python3 -I block/proposed/filter_shared.py
"""
import collections, concurrent.futures as cf, ipaddress, json, pathlib, urllib.request

HERE = pathlib.Path(__file__).resolve().parent
FILES = ['host-01-curated.txt', 'host-02-ads-consensus.txt', 'host-03-threats.txt']

PROTECTED_NAMES = '''7plus.com.au www.7plus.com.au swm.digital redirector.playback.ap-southeast-2.prod.eks.brightcove.com
redirector.playback.ap-southeast-2.api.prod.brightcove.com manifest.prod.boltdns.net n.sni.global.fastly.net
dualstack.brightcove.map.fastly.net edge.api.brightcove.com players.brightcove.net 7vodcloud.io abc.net.au iview.abc.net.au
9now.com.au 10play.com.au sbs.com.au kayosports.com.au oztam.com.au
engage.cloudflareclient.com api.cloudflareclient.com connectivity.cloudflareclient.com
hub.docker.com registry-1.docker.io auth.docker.io production.cloudflare.docker.com index.docker.io download.docker.com
github.com api.github.com ghcr.io pkg-containers.githubusercontent.com objects.githubusercontent.com raw.githubusercontent.com
codeload.github.com quay.io cdn01.quay.io gcr.io lscr.io
unifi.ui.com sso.ui.com fw-update.ubnt.com fw-download.ubnt.com
plex.tv clients.plex.tv app.plex.tv pubsub.plex.tv
controlplane.tailscale.com login.tailscale.com log.tailscale.io derp10.tailscale.com derp21.tailscale.com
api.anthropic.com claude.ai deb.debian.org security.debian.org archive.ubuntu.com download.proxmox.com
acme-v02.api.letsencrypt.org api.crowdsec.net pypi.org files.pythonhosted.org registry.npmjs.org
www.google.com www.youtube.com www.apple.com icloud.com api.protonvpn.ch account.proton.me netflix.com www.netflix.com
www.bing.com outlook.office.com outlook.office365.com login.microsoftonline.com login.live.com www.microsoft.com teams.microsoft.com
graph.microsoft.com update.microsoft.com dl.delivery.mp.microsoft.com onedrive.live.com www.office.com mcr.microsoft.com
management.azure.com vscode.download.prss.microsoft.com marketplace.visualstudio.com edge.microsoft.com config.edge.skype.com'''.split()
FIXED_IPS = ['162.159.192.1', '162.159.192.2', '162.159.193.0', '1.1.1.1', '1.0.0.1', '8.8.8.8', '8.8.4.4', '9.9.9.9']
# Names under these suffixes sit on fronts shared by many tenants or services: blocking one name's IP blocks
# the whole platform (Microsoft edge rings, Azure, AWS and Google storage, app and page hosts, tunnels)
SHARED_SUFFIXES = '''msedge.net windows.net trafficmanager.net azurewebsites.net cloudapp.net cloudapp.azure.com azureedge.net
azurefd.net amazonaws.com cloudfront.net googleapis.com appspot.com googleusercontent.com web.app firebaseapp.com
google.com blogspot.com github.io pages.dev workers.dev r2.dev vercel.app netlify.app herokuapp.com onrender.com fly.dev
surge.sh glitch.me repl.co replit.app lovable.app tumblr.com wordpress.com wixsite.com weebly.com 000webhostapp.com
myshopify.com webflow.io framer.app framer.website notion.site carrd.co square.site edgeone.dev edgeone.app
ngrok.io ngrok.app ngrok-free.app trycloudflare.com loca.lt arweave.net ipfs.io dweb.link aliyuncs.com myqcloud.com
webwave.dev inbrowser.link b-cdn.net translate.goog'''.split()
SHARED_NETS = [ipaddress.ip_network(n) for n in ['141.193.213.0/24', '1.1.1.0/24', '1.0.0.0/24']]
CDN_PTR = ['akamai', 'wpengine', 'fastly', 'cloudfront', 'edgecast', 'edgekey', 'cloudflare', 'azure', 'msedge',
           'incapsula', 'imperva', 'stackpath', 'cdn77', 'bunny', 'shopify', 'squarespace', 'wix', 'netlify', 'vercel',
           'github', 'herokuapp', 'pantheon', 'kinsta', 'sucuri', 'cachefly', 'limelight', 'llnw', 'gcore', 'cdnetworks']


def doh(name, rtype):
    try:
        req = urllib.request.Request(f'https://cloudflare-dns.com/dns-query?name={name}&type={rtype}',
                                     headers={'accept': 'application/dns-json'})
        j = json.load(urllib.request.urlopen(req, timeout=10))
        code = 1 if rtype == 'A' else 12
        return name, [x['data'].lower() for x in j.get('Answer', []) if x['type'] == code]
    except Exception:
        return name, None


def reg(n):
    p = n.split('.')
    return '.'.join(p[-3:]) if len(p) >= 3 and len(p[-2]) <= 3 and len(p[-1]) == 2 else '.'.join(p[-2:])


def read(f):
    lines = (HERE / f).read_text().splitlines()
    head = [l for l in lines if l.startswith('#')]
    body = [l.strip().lower() for l in lines if l.strip() and not l.startswith('#')]
    return head, body


def main():
    data = {f: read(f) for f in FILES}
    names = sorted({n for _, b in data.values() for n in b})
    with cf.ThreadPoolExecutor(64) as ex:
        res = dict(ex.map(lambda n: doh(n, 'A'), names))
        prot = dict(ex.map(lambda n: doh(n, 'A'), PROTECTED_NAMES))
    pip = {ip for v in prot.values() for ip in v or []} | set(FIXED_IPS)
    p24 = {ipaddress.ip_network(ip + '/24', strict=False) for ip in pip}
    ip_regs = collections.defaultdict(set)
    for n, ips in res.items():
        for ip in ips or []:
            ip_regs[ip].add(reg(n))
    # Wildcard or parent-shared fronts: a made-up sibling name, or the parent site, on the same IP
    subs = [n for n in names if n != reg(n) and res.get(n)]
    probes = {n: ('zq7x3k9-probe.' + n.split('.', 1)[1], reg(n)) for n in subs}
    with cf.ThreadPoolExecutor(64) as ex:
        pres = dict(ex.map(lambda q: doh(q, 'A'), sorted({q for v in probes.values() for q in v})))
    uniq = sorted({ip for v in res.values() for ip in v or []})
    with cf.ThreadPoolExecutor(64) as ex:
        ptr = dict(ex.map(lambda ip: (ip, doh('.'.join(reversed(ip.split('.'))) + '.in-addr.arpa', 'PTR')[1]), uniq))

    def why(n):
        if any(n == x or n.endswith('.' + x) or n.endswith('-' + x) for x in SHARED_SUFFIXES):
            return 'shared-edge-name'
        ips = res.get(n)
        if not ips:
            return 'no-ipv4'
        for q, label in zip(probes.get(n, ()), ('wildcard-front', 'parent-shared')):
            same = set(ips) & set(pres.get(q) or [])
            if same:
                return f'{label} {sorted(same)[0]} ({q})'
        for ip in ips:
            a = ipaddress.ip_address(ip)
            if ip in pip or ipaddress.ip_network(ip + '/24', strict=False) in p24:
                return f'protected-ip {ip}'
            if any(a in s for s in SHARED_NETS):
                return f'shared-net {ip}'
            p = ' '.join(ptr.get(ip) or [])
            hit = [c for c in CDN_PTR if c in p]
            if hit:
                return f'cdn-{hit[0]} {ip}'
            if len(ip_regs[ip]) >= 3:
                return f'shared-ip {ip} ({len(ip_regs[ip])} domains)'
        return None

    dropped = []
    for f, (head, body) in data.items():
        keep = []
        for n in body:
            w = why(n)
            if w:
                dropped.append(f'{n}  # {f}: {w}')
            else:
                keep.append(n)
        note = '# Shared-IP pass 2026-12-05 (filter_shared.py): dropped names are in shared-ip-dropped.txt.'
        head = [h for h in head if not h.startswith('# Shared-IP pass')] + [note]
        (HERE / f).write_text('\n'.join(head + keep) + '\n')
        print(f, len(body), '->', len(keep))
    kept = {n for _, (_, b) in data.items() for n in b} - {d.split()[0] for d in dropped}
    old = HERE / 'shared-ip-dropped.txt'
    if old.exists():  # keep earlier drops (a rerun reads lists already filtered)
        seen = {d.split()[0] for d in dropped}
        dropped += [l for l in old.read_text().splitlines()
                    if l and not l.startswith('#') and l.split()[0] not in seen and l.split()[0] not in kept]
    (HERE / 'shared-ip-dropped.txt').write_text(
        '# Names dropped from host-0*.txt by filter_shared.py (2026-12-05): blocking their IPs would hit other sites.\n'
        '# Block these at DNS level only, never in a firewall Domain list.\n' + '\n'.join(sorted(dropped)) + '\n')
    print('dropped', len(dropped))


if __name__ == '__main__':
    main()
