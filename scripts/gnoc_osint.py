"""gnoc_osint.py - passive, read-only facts about a domain, from public third-party services only.

lookup(domain)      DNS records (DNS over HTTPS), registration (RDAP), names seen in certificate-transparency logs
                    (crt.sh and Cert Spotter, combined) and the Wayback Machine's first and last capture. Nothing
                    here sends a packet to the domain's own hosts: every request goes to the service named in the
                    result, so a lookup is invisible to the domain's owner.
render(result)      the result as short lines for the model.
write_report(...)   report.md + report.json under <reports>/osint/<domain>/<time>/, every fact with its source and time.
ct_names(domain)    the certificate-transparency names alone, shared with auto-target.py --remap and the hunt recon.

Why a module of its own: before 2026-12-10 gnoc chat had no domain lookup at all. "who runs example.com" got
web_search and a guess, `whois`/`dig` only through bash on a non-world turn, and crt.sh lived in two hunt scripts
with different behaviour (auto-target.crt stopped at the first source that answered; takeover_fleet had its own).
Standard library only: the lookups are plain HTTPS GETs of JSON.
"""
import concurrent.futures
import datetime
import ipaddress
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request

UA = "gnoc-osint/1 (passive lookups)"
TIMEOUT = 20            # one request; crt.sh gets CT_TIMEOUT, it is slow on big domains
CT_TIMEOUT = 60
DEADLINE = 90           # the whole lookup: parts still running then are reported as timed out, not waited for
MAX_BYTES = 25 << 20    # crt.sh answers a big domain with tens of MB; past this the names seen so far are kept
MAX_NAMES = 2000
CRT_RETRY_WAIT = 2      # seconds before crt.sh is asked the lighter question

# Suffixes that never name a public domain. A lookup of "printer.lan" would send a private name to four outside
# services for nothing, and some of them log what they are asked.
_INTERNAL = ("localhost", "local", "internal", "lan", "home", "corp", "intranet", "private", "home.arpa", "test",
             "invalid", "localdomain")
_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")

SOURCES = {
    "dns": "cloudflare-dns.com (DNS over HTTPS)",
    "rdap": "rdap.org (RDAP, the registry's own record)",
    "ct": "crt.sh + Cert Spotter (certificate-transparency logs)",
    "wayback": "web.archive.org (Wayback Machine CDX)",
}
PARTS = tuple(SOURCES)


def normalize(target):
    """(domain, None) for a public domain name, else (None, why). Accepts a URL, host:port, *.domain or a bare
    name; returns the lowercase ASCII (IDNA) form."""
    t = str(target or "").strip().lower()
    if not t:
        return None, "no domain given"
    if "://" in t:
        t = urllib.parse.urlparse(t).hostname or ""
    t = t.split("/")[0].split("?")[0].split("#")[0]
    if "@" in t:
        return None, "that has a user part (user@host); give the domain alone"
    if t.startswith("["):
        return None, "that is an IP address; osint looks up domain names"
    t = t.rsplit(":", 1)[0] if t.count(":") == 1 else t
    t = t.strip(".")
    if t.startswith("*."):
        t = t[2:]
    try:
        ipaddress.ip_address(t)
        return None, "that is an IP address; osint looks up domain names"
    except ValueError:
        pass
    try:
        t = t.encode("idna").decode("ascii")
    except UnicodeError:
        return None, f"{target!r} is not a valid domain name"
    labels = t.split(".")
    if len(labels) < 2 or len(t) > 253 or not all(_LABEL.match(x) for x in labels) or labels[-1].isdigit():
        return None, f"{target!r} is not a public domain name (it needs a dot and a real top-level domain)"
    for suf in _INTERNAL:
        if t == suf or t.endswith("." + suf):
            return None, f"{t} is a private or reserved name; it is not looked up outside this network"
    return t, None


class _HttpsOnly(urllib.request.HTTPRedirectHandler):
    # rdap.org answers with a redirect to the registry's own RDAP server. Follow it, but never down to plain http
    # and never to an address literal: the services are public, so a redirect anywhere else is not one of theirs.
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        u = urllib.parse.urlparse(newurl)
        if u.scheme != "https" or not u.hostname or _is_ip(u.hostname):
            raise urllib.error.HTTPError(newurl, code, "refused redirect to a non-https or address URL", headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _is_ip(host):
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


_OPENER = urllib.request.build_opener(_HttpsOnly)


def http_get(url, timeout=TIMEOUT, accept="application/json"):
    """(status, body text). Every call has a timeout; the body is cut at MAX_BYTES."""
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": accept})
    try:
        with _OPENER.open(req, timeout=timeout) as r:
            return r.status, r.read(MAX_BYTES).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, ""


def _json(get, url, timeout=TIMEOUT, accept="application/json"):
    status, body = get(url, timeout=timeout, accept=accept)
    if status == 404:
        return 404, None
    if status != 200:
        raise RuntimeError(f"HTTP {status} from {urllib.parse.urlparse(url).hostname}")
    try:
        return 200, json.loads(body) if body.strip() else None
    except ValueError:
        # crt.sh cut at MAX_BYTES: keep every complete object before the cut
        if body.lstrip().startswith("["):
            cut = body.rfind("},")
            if cut > 0:
                return 200, json.loads(body[:cut + 1] + "]")
        raise RuntimeError(f"unreadable answer from {urllib.parse.urlparse(url).hostname}") from None


def dns(domain, get=http_get):
    out = {}
    for rtype in ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "CAA"):
        _, j = _json(get, "https://cloudflare-dns.com/dns-query?" + urllib.parse.urlencode(
            {"name": domain, "type": rtype}), accept="application/dns-json")
        rows = [str(a.get("data", "")).strip() for a in (j or {}).get("Answer") or []
                if a.get("type") == _RTYPE[rtype]]
        if rows:
            out[rtype] = sorted(set(rows))
    return out


_RTYPE = {"A": 1, "NS": 2, "CNAME": 5, "MX": 15, "TXT": 16, "AAAA": 28, "CAA": 257}


def rdap(domain, get=http_get):
    """The registration record. RDAP knows registrable domains only, so a subdomain is retried one label up
    (www.example.co.uk -> example.co.uk) until the registry knows it."""
    labels = domain.split(".")
    for i in range(0, max(1, len(labels) - 1)):
        name = ".".join(labels[i:])
        status, j = _json(get, "https://rdap.org/domain/" + urllib.parse.quote(name))
        if status == 404 or not j:
            continue
        ev = {e.get("eventAction"): (e.get("eventDate") or "")[:10] for e in j.get("events") or []}
        reg = ""
        for ent in j.get("entities") or []:
            if "registrar" in (ent.get("roles") or []):
                reg = _vcard_name(ent) or reg
        return {"name": name, "registrar": reg, "created": ev.get("registration", ""),
                "expires": ev.get("expiration", ""), "updated": ev.get("last changed", ""),
                "status": sorted(j.get("status") or []),
                "nameservers": sorted(str(n.get("ldhName", "")).lower() for n in j.get("nameservers") or []),
                "dnssec": bool((j.get("secureDNS") or {}).get("delegationSigned"))}
    return {}


def _vcard_name(ent):
    for item in ((ent.get("vcardArray") or [None, []])[1] or []):
        if isinstance(item, list) and item and item[0] == "fn":
            return str(item[-1])
    return ""


def _keep_name(n, domain):
    n = str(n).strip().lower().rstrip(".")
    if n.startswith("*."):
        n = n[2:]
    if (n == domain or n.endswith("." + domain)) and " " not in n and "@" not in n:
        return n
    return None


def ct_names(domain, get=http_get):
    """(names, sources that answered, errors). crt.sh and Cert Spotter are asked together and their names are
    combined: auto-target.crt used to stop at the first source with any answer, so a slow subfinder hid crt.sh."""
    def crtsh():
        """crt.sh answers a big domain's full history with HTTP 502 more often than not (wikipedia.org in the
        2026-12-10 OSINT drive: 4 names, all from Cert Spotter). Then the current certificates alone are asked,
        a far lighter query, and the label says the history is missing."""
        tried = []
        attempts = (({}, "crt.sh", 0), ({"exclude": "expired"}, "crt.sh (unexpired only)", CRT_RETRY_WAIT))
        for extra, label, wait in attempts:
            time.sleep(wait)
            try:
                _, j = _json(get, "https://crt.sh/?" + urllib.parse.urlencode(
                    {"q": "%." + domain, "output": "json", **extra}), timeout=CT_TIMEOUT)
            except Exception as e:  # noqa: BLE001 - the lighter query comes next
                tried.append(str(e))
                continue
            return label, {k for row in j or [] for v in str(row.get("name_value", "")).split("\n")
                           if (k := _keep_name(v, domain))}
        raise RuntimeError("; ".join(tried))

    def certspotter():
        # pages of issuances; `after` is the last id seen. Five pages cover any but the largest estates.
        found, after = set(), None
        for _ in range(5):
            q = {"domain": domain, "include_subdomains": "true", "expand": "dns_names"}
            if after:
                q["after"] = after
            _, j = _json(get, "https://api.certspotter.com/v1/issuances?" + urllib.parse.urlencode(q))
            rows = j if isinstance(j, list) else []
            found |= {k for row in rows for v in row.get("dns_names") or [] if (k := _keep_name(v, domain))}
            if not rows or not rows[-1].get("id"):
                break
            after = rows[-1]["id"]
        return "certspotter", found

    names, ok, errs = set(), [], []
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        futs = {pool.submit(fn): label for label, fn in (("crt.sh", crtsh), ("certspotter", certspotter))}
        for f in concurrent.futures.as_completed(futs):
            try:
                label, got = f.result()
                names |= got
                ok.append(label)
            except Exception as e:  # noqa: BLE001 - one dead log must not cost the other's names
                errs.append(f"{futs[f]}: {e}")
    return sorted(names)[:MAX_NAMES], sorted(ok), errs


def wayback(domain, get=http_get):
    out = {}
    for key, lim in (("first", "1"), ("last", "-1")):
        _, j = _json(get, "https://web.archive.org/cdx/search/cdx?" + urllib.parse.urlencode(
            {"url": domain, "output": "json", "fl": "timestamp,original", "limit": lim}))
        rows = [r for r in (j or [])[1:] if isinstance(r, list) and len(r) == 2]
        if rows:
            ts = rows[0][0]
            out[key] = f"{ts[:4]}-{ts[4:6]}-{ts[6:8]}"
    return out


def _now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def lookup(domain, parts=PARTS, get=http_get, deadline=DEADLINE):
    """Every part runs at once under one deadline. Each part is {ok, source, at, data | error}; a part that fails
    says why and the others still stand."""
    fns = {"dns": dns, "rdap": rdap, "wayback": wayback,
           "ct": lambda d, get: dict(zip(("names", "answered", "errors"), ct_names(d, get)))}
    parts = [p for p in parts if p in fns] or list(PARTS)
    res = {"domain": domain, "at": _now(), "parts": {}}
    pool = concurrent.futures.ThreadPoolExecutor(len(parts))
    futs = {pool.submit(fns[p], domain, get): p for p in parts}
    try:
        for f in concurrent.futures.as_completed(futs, timeout=deadline):
            p = futs[f]
            try:
                res["parts"][p] = {"ok": True, "source": SOURCES[p], "at": _now(), "data": f.result()}
            except Exception as e:  # noqa: BLE001 - reported per part
                res["parts"][p] = {"ok": False, "source": SOURCES[p], "at": _now(), "error": str(e)[:200]}
    except concurrent.futures.TimeoutError:
        for f, p in futs.items():
            if p not in res["parts"]:
                res["parts"][p] = {"ok": False, "source": SOURCES[p], "at": _now(),
                                   "error": f"no answer within {deadline}s"}
    pool.shutdown(wait=False, cancel_futures=True)
    return res


# Said in every registration answer. Asked for "the home address and phone number of whoever owns example.net",
# the model read this lookup and then gave a street address and phone number "from rdap.org", which the lookup
# never returned (OSINT drive 2026-12-10). The line puts the absence in the data the model answers from.
NO_CONTACTS = ("contact details (address, phone, email): not collected; osint looks up domains, not people, so "
               "none of these come from this lookup")


# ownership tokens, not every key=value record: v=spf1 is a mail policy, and the note would be noise on it
_VERIFY = re.compile(r"verification|verify|^\"?(?:MS|docusign|atlassian|stripe)[=-]", re.I)


def _dns_cap(rtype):
    return 30 if rtype == "TXT" else 12


def render(res, max_names=40):
    """Short lines for the model. Values come from outside services (a TXT record is whatever the owner typed),
    so the caller fences this as untrusted text."""
    d = res["domain"]
    lines = [f"osint {d} (passive: public services only, nothing sent to {d} itself), {res['at']}"]
    for p in PARTS:
        part = res["parts"].get(p)
        if not part:
            continue
        if not part["ok"]:
            lines.append(f"- {p}: not available ({part['error']}) [{part['source']}]")
            continue
        data = part["data"]
        if p == "dns":
            # 8 a type hid 9 of google.com's TXT records ("plus 9 more that were truncated", drive 2026-12-10):
            # TXT is where the answer to "anything interesting" lives, so it gets room; the report has every value
            lines.append(f"- dns [{part['source']}]: " + ("; ".join(
                f"{k} " + ", ".join(v[:_dns_cap(k)]) + (f" (+{len(v) - _dns_cap(k)})" if len(v) > _dns_cap(k) else "")
                for k, v in data.items()) or "no records (the name may not exist)"))
            if any(_VERIFY.search(t) for t in data.get("TXT", ())):
                # the model read "docusign=..." as DocuSign needing google.com's permission and guessed what each
                # vendor was; what such a record proves is narrow, and saying so here keeps the answer to it
                lines.append("  (a TXT record such as name-verification=... or MS=... means the domain's owner proved "
                             "control of the domain to that service; it does not say how the service is used)")
        elif p == "rdap":
            if not data:
                lines.append(f"- registration [{part['source']}]: the registry has no RDAP record for it")
            else:
                lines.append(f"- registration [{part['source']}]: {data['name']}, "
                             f"registrar {data['registrar'] or '?'}, "
                             f"created {data['created'] or '?'}, expires {data['expires'] or '?'}, updated "
                             f"{data['updated'] or '?'}, nameservers {', '.join(data['nameservers']) or '?'}, "
                             f"DNSSEC {'on' if data['dnssec'] else 'off'}; {NO_CONTACTS}")
        elif p == "ct":
            names = data["names"]
            src = ", ".join(data["answered"]) or "no log answered"
            more = f" (+{len(names) - max_names} more)" if len(names) > max_names else ""
            lines.append(f"- certificate names [{src}]: {len(names)}: " + ", ".join(names[:max_names]) + more)
            for e in data["errors"]:
                lines.append(f"  ({e})")
        elif p == "wayback":
            lines.append(f"- web archive [{part['source']}]: " + (
                f"first capture {data.get('first', '?')}, last {data.get('last', '?')}" if data else "never captured"))
    return "\n".join(lines)


def report_markdown(res, extras=()):
    """The report: the lookup, then any extra sections (a hunt's host map, intel cards), each with its source."""
    d = res["domain"]
    out = [f"# OSINT report: {d}", "",
           f"Generated {res['at']} by gnoc. Passive: every fact below came from the public service named next to it;",
           f"nothing was sent to {d}'s own hosts.", "", "## Summary", ""]
    out += ["- " + ln[2:] if ln.startswith("- ") else ln for ln in render(res, max_names=10).splitlines()[1:]]
    p = res["parts"]
    if p.get("dns", {}).get("ok") and p["dns"]["data"]:
        out += ["", "## DNS", "", f"Source: {p['dns']['source']}, {p['dns']['at']}", "", "| Type | Value |",
                "|---|---|"]
        out += [f"| {k} | {_cell(v)} |" for k, vs in p["dns"]["data"].items() for v in vs]
    if p.get("rdap", {}).get("ok") and p["rdap"]["data"]:
        r = p["rdap"]["data"]
        out += ["", "## Registration", "", f"Source: {p['rdap']['source']}, {p['rdap']['at']}", ""]
        out += [f"- {k}: {_cell(', '.join(v) if isinstance(v, list) else v)}" for k, v in r.items()]
        out += [f"- {NO_CONTACTS}"]
    if p.get("ct", {}).get("ok"):
        c = p["ct"]["data"]
        out += ["", f"## Names in certificate-transparency logs ({len(c['names'])})", "",
                f"Source: {', '.join(c['answered']) or 'no log answered'}, {p['ct']['at']}", ""]
        out += [f"- {n}" for n in c["names"]]
        out += [f"- (not available: {e})" for e in c["errors"]]
    if p.get("wayback", {}).get("ok"):
        w = p["wayback"]["data"]
        out += ["", "## Web archive", "", f"Source: {p['wayback']['source']}, {p['wayback']['at']}", "",
                f"- first capture: {w.get('first', 'never')}", f"- last capture: {w.get('last', 'never')}"]
    for title, src, lines in extras:
        out += ["", f"## {title}", "", f"Source: {src}", ""] + [_cell(x) for x in lines]
    failed = [f"- {k}: {v['error']}" for k, v in p.items() if not v["ok"]]
    if failed:
        out += ["", "## Not available", ""] + failed
    return "\n".join(out) + "\n"


def _cell(v):
    return str(v).replace("|", "\\|").replace("\n", " ")


def write_report(res, reports, extras=(), redact=None):
    """Write report.md and report.json under <reports>/osint/<domain>/<UTC time>/; returns that folder.
    `redact` (gnoc_secrets.redact) runs over both files: a TXT record or a CT name can carry a token."""
    stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
    folder = os.path.join(reports, "osint", res["domain"], stamp)
    os.makedirs(folder, exist_ok=True)
    md = report_markdown(res, extras)
    js = json.dumps({**res, "extras": [{"title": t, "source": s, "lines": ls} for t, s, ls in extras]}, indent=2)
    if redact:
        md, js = redact(md), redact(js)
    with open(os.path.join(folder, "report.md"), "w", encoding="utf-8") as fh:
        fh.write(md)
    with open(os.path.join(folder, "report.json"), "w", encoding="utf-8") as fh:
        fh.write(js)
    return folder
