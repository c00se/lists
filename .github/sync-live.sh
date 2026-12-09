#!/usr/bin/env bash
# .github/sync-live.sh: write live/block/ and live/allow/, one file per UniFi Network List, named for it (ADR 0017).
# During the changeover each live/ file is a byte-for-byte copy of the source UniFi reads today, so both URLs give
# the same list. Run by .github/workflows/live.yml; safe to run by hand from the repo root.
# Guard: a new copy that is empty, or under half the lines of the file it replaces, is not written (a broken
# fetch must never blank a live list); the script then exits 1 so the run shows red.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
RAW=https://raw.githubusercontent.com/c00se
bad=0
put() { # put <dest> <source: a path in this repo, or a URL>
  local dest=live/$1 src=$2 tmp; tmp=$(mktemp)
  if [[ $src == https://* ]]; then curl -fsSL --retry 3 "$src" -o "$tmp" || { echo "FAIL fetch $src"; bad=1; rm -f "$tmp"; return; }
  else cp "$src" "$tmp"; fi
  local new old=0; new=$(wc -l <"$tmp"); [[ -f $dest ]] && old=$(wc -l <"$dest")
  if (( new == 0 || new * 2 < old )); then echo "KEPT $dest: new copy has $new lines, current $old"; bad=1; rm -f "$tmp"; return; fi
  mkdir -p "$(dirname "$dest")"; mv "$tmp" "$dest"; chmod 644 "$dest"; echo "ok   $dest ($new lines) <- $src"
}
put allow/dom-whitelist.txt  "$RAW/whitelist/refs/heads/main/whitelist.txt"   # E-00
put block/ip-blocklist.txt   "$RAW/blocklist/dist/all-ips.txt"                # E-03a
put block/dom-blocklist.txt  "$RAW/blocklist/dist/hostnames-01.txt"           # E-03b (paused in UniFi)
put block/dom-block.txt      block/host.txt                                   # E-03c
put block/ip-blocklist-2.txt block/proposed/ip-01-firehol-l1.txt              # E-03d
put block/dom-block-01.txt   block/proposed/host-01-curated.txt               # E-03e
put block/dom-block-03.txt   block/proposed/host-03-threats.txt               # E-03f
put block/dom-block-02.txt   block/proposed/host-02-ads-consensus.txt         # E-03g
exit $bad
