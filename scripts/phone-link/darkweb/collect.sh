#!/usr/bin/env bash
# Collect the phone's dark-web reading for the website (pm2 "darkweb-phone", every six hours).
#
# The laptop never talks to a leak site. It checks over USB that the phone's whole-device Tor lockdown is on, asks the
# phone to read the sites, and copies back out/export.json (structured fields only) into the website's private inbox.
# Any failed check stops the run before the phone reads anything. Exit 0 on "phone not connected" so pm2 stays quiet.
set -euo pipefail

SERIAL="RFCT809ZG9N"
ORBOT="org.torproject.android"
INBOX="${DARKWEB_DIRECT_DIR:-$HOME/.greynoc-chat/data/darkweb-direct}"
KEY="$HOME/.ssh/gnoc-phone"
SSH=(ssh -p 8022 -i "$KEY" -o IdentitiesOnly=yes -o ConnectTimeout=10 -o ServerAliveInterval=15 -o BatchMode=yes 127.0.0.1)
log() { echo "darkweb-phone: $(date -u +%FT%TZ) $*"; }

if ! adb -s "$SERIAL" get-state >/dev/null 2>&1; then log "phone not connected, skipped"; exit 0; fi

app="$(adb -s "$SERIAL" shell settings get secure always_on_vpn_app | tr -d '\r')"
lock="$(adb -s "$SERIAL" shell settings get secure always_on_vpn_lockdown | tr -d '\r')"
if [ "$app" != "$ORBOT" ] || [ "$lock" != "1" ]; then
  log "REFUSED: lockdown is not on (always-on VPN app '$app', block-without-VPN '$lock'); nothing was read"
  exit 1
fi
# The VPN must be up right now, not just configured: Android lists an active VPN as a network with transport VPN.
if ! adb -s "$SERIAL" shell dumpsys connectivity 2>/dev/null | grep -q "VPN CONNECTED"; then
  if ! adb -s "$SERIAL" shell dumpsys connectivity 2>/dev/null | grep -qE "Transports: VPN|transports=VPN|VPN\b.*CONNECTED"; then
    log "REFUSED: Orbot's VPN is not connected right now; nothing was read"
    exit 1
  fi
fi

adb -s "$SERIAL" forward tcp:8022 tcp:8022 >/dev/null
refresh=""
# The site list is rebuilt once a day (RansomLook's view of which sites answer), the sites read every run.
if "${SSH[@]}" 'test -z "$(find ~/gnoc-darkweb/sites.json -mmin -1380 2>/dev/null)"'; then refresh=1; fi
if [ -n "$refresh" ]; then "${SSH[@]}" 'cd ~/gnoc-darkweb && node scrape.mjs --refresh-sites --top 15' | sed 's/^/phone: /'; fi
# Hourly runs: a read is capped at 45 minutes on the phone itself, so one can never still be going when the next starts.
log "run starting"
"${SSH[@]}" 'cd ~/gnoc-darkweb && timeout 2700 node scrape.mjs --all --export' | sed 's/^/phone: /'

install -d -m 700 "$INBOX"
tmp="$(mktemp "$INBOX/.export.XXXXXX")"
trap 'rm -f "$tmp"' EXIT
"${SSH[@]}" 'cat ~/gnoc-darkweb/out/export.json' > "$tmp"
size=$(stat -c %s "$tmp")
if [ "$size" -lt 20 ] || [ "$size" -gt 2000000 ]; then log "REFUSED: export is $size bytes"; exit 1; fi
# An address however it is written (a dot with spaces round it, [.] or "dot", a spaced scheme), or a hidden character.
if grep -qiE '[a-z2-7]{16,56}[[:space:]]*(\.|\[\.\]|\(dot\)|[[:space:]]dot[[:space:]])[[:space:]]*onion|h[[:space:]]*t[[:space:]]*t[[:space:]]*p[[:space:]]*s?[[:space:]]*:[[:space:]]*/[[:space:]]*/' "$tmp" \
  || LC_ALL=C.UTF-8 grep -qP '[\x{200b}-\x{200f}\x{202a}-\x{202e}\x{2060}-\x{206f}\x{feff}]' "$tmp"; then
  log "REFUSED: export carries an address or a hidden character; not handed to the website"; exit 1
fi
python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d.get("format")==1 and isinstance(d.get("sites"),list)' "$tmp"
chmod 600 "$tmp"
mv "$tmp" "$INBOX/export.json"
trap - EXIT
log "collected $(python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); print(len(d["sites"]), "sites,", sum(len(s["victims"]) for s in d["sites"]), "victims")' "$INBOX/export.json")"
