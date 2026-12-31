"""gnoc_vuln.py - on-demand vulnerability intelligence from public, keyless sources.

The `vuln` tool answers three kinds of cyber-research question:
  * a CVE id (CVE-2024-1234): NVD details (CVSS, CWE, affected CPE ranges, references), OSV's record for the same
    id (aliases and fixed versions), the FIRST EPSS exploit-probability estimate, and whether CISA's Known
    Exploited Vulnerabilities catalogue lists it (with the federal due date and required action);
  * a package and version in an ecosystem (pypi:requests@2.31.0, or ecosystem=PyPI query=requests version=...):
    OSV's exact affected-package query, with fixed versions and aliases, plus KEV/EPSS for the CVE aliases;
  * words (an Apache Struts RCE, an OpenSSL bug): NVD's keyword search, and matching entries from the CISA KEV
    cache so actively exploited issues stand out.

Every request goes to a public service with a timeout and a response-size cap. Nothing about the user or this
machine is sent: only the CVE id, package name/version or search words the caller asked about. Like the stock
OSINT lookups, feeds are third-party text: callers fence the rendered output as untrusted data. The KEV
catalogue (about 1.5 MB) is cached for a day beside other gnoc caches; the other answers are live.

Standard library only. The HTTP callable is injectable so the tests run offline.
"""
import concurrent.futures
import html
import ipaddress
import json
import os
import re
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

UA = "gnoc-vuln/1.0 (vulnerability lookup)"
TIMEOUT = 15
DEADLINE = 28
MAX_BYTES = 12 << 20
MAX_VULNS = 12
MAX_REFS = 8
KEV_TTL = 24 * 3600
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
OSV_VULN = "https://api.osv.dev/v1/vulns/"
OSV_QUERY = "https://api.osv.dev/v1/query"
EPSS_URL = "https://api.first.org/data/v1/epss"

_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_PKG = re.compile(r"^@?[A-Za-z0-9_.][A-Za-z0-9_.\-/]{0,127}$")

# OSV's ecosystem names, with the everyday spellings a person or model may use.
_ECOSYSTEMS = {
    "pypi": "PyPI", "pip": "PyPI", "python": "PyPI", "python3": "PyPI",
    "npm": "npm", "node": "npm", "nodejs": "npm", "javascript": "npm",
    "go": "Go", "golang": "Go",
    "maven": "Maven", "java": "Maven", "gradle": "Maven",
    "crates.io": "crates.io", "crates": "crates.io", "cargo": "crates.io", "rust": "crates.io",
    "rubygems": "RubyGems", "gem": "RubyGems", "ruby": "RubyGems",
    "nuget": "NuGet", "dotnet": "NuGet",
    "packagist": "Packagist", "composer": "Packagist", "php": "Packagist",
    "hex": "Hex", "elixir": "Hex", "pub": "Pub", "dart": "Pub",
    "swifturl": "SwiftURL", "swift": "SwiftURL",
    "android": "Android", "apk": "Android", "debian": "Debian", "ubuntu": "Ubuntu",
    "alpine": "Alpine", "linux": "Linux", "oss-fuzz": "OSS-Fuzz", "github actions": "GitHub Actions",
}
_ECOSYSTEM_HELP = "PyPI, npm, Go, Maven, crates.io, RubyGems, NuGet, Packagist, Debian, Alpine, ..."

_gate = threading.Lock()
_last: dict[str, float] = {}


def _wait(name, gap):
    """Keeps each public service's request rate: one caller at a time, `gap` seconds apart."""
    with _gate:
        left = _last.get(name, -1e9) + gap - time.monotonic()
        if left > 0:
            time.sleep(left)
        _last[name] = time.monotonic()


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


class _HttpsOnly(urllib.request.HTTPRedirectHandler):
    """Public feeds only: a redirect down to plain http or to an address literal is refused."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        u = urllib.parse.urlparse(newurl)
        try:
            ipaddress.ip_address((u.hostname or "").strip("[]"))
            literal = True
        except ValueError:
            literal = False
        if u.scheme != "https" or not u.hostname or literal:
            raise urllib.error.HTTPError(newurl, code, "refused redirect to a non-https or address URL", headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_OPENER = urllib.request.build_opener(_HttpsOnly())


def _http_get(url, timeout=TIMEOUT, headers=None, data=None):
    """(status, body text) for a GET or POST. Every call has a timeout; the body is capped at MAX_BYTES."""
    if urllib.parse.urlsplit(url).scheme != "https":
        return 0, ""
    hdrs = {"User-Agent": UA, "Accept": "application/json"}
    hdrs.update({k: v for k, v in (headers or {}).items() if isinstance(k, str) and isinstance(v, str)})
    if data is not None:
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=hdrs, method="POST" if data is not None else "GET")
    try:
        with _OPENER.open(req, timeout=timeout) as r:
            return r.status, r.read(MAX_BYTES).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, ""
    except (urllib.error.URLError, OSError, ValueError):
        return 0, ""


def _json(get, url, timeout=TIMEOUT, headers=None, data=None, what="the service"):
    """(parsed JSON, note). Any failure is a note, never an exception."""
    status, text = get(url, timeout=timeout, headers=headers, data=data)
    if status == 0:
        return None, f"{what} could not be reached"
    if status != 200:
        return None, f"{what} answered HTTP {status}"
    try:
        return json.loads(text), ""
    except (TypeError, ValueError):
        return None, f"{what} sent unreadable JSON"


# ------------------------------------------------------------------ input forms
def normalize_cve(text):
    """A CVE id in upper case, or ''. Only the strict CVE-YYYY-NNNN... shape is accepted."""
    s = str(text or "").strip()
    return s.upper() if _CVE.fullmatch(s) else ""


def parse_package(query, ecosystem="", version=""):
    """(ecosystem, name, version) from the everyday forms, or (None, None, '') with the query left for keyword search.

    Accepts ecosystem=PyPI query=requests version=2.31.0, or pypi:requests@2.31.0, requests==2.31.0 with ecosystem
    named, and npm scoped names (@scope/pkg@1.2.3). A package without a known ecosystem stays a keyword query.
    """
    eco_in = str(ecosystem or "").strip().lower()
    q = str(query or "").strip()
    ver = str(version or "").strip()
    eco = _ECOSYSTEMS.get(eco_in, "") if eco_in else ""
    if ":" in q and not eco and not q.lower().startswith(("http:", "https:")):
        head, rest = q.split(":", 1)
        mapped = _ECOSYSTEMS.get(head.strip().lower(), "")
        if mapped and rest.strip():
            eco, q = mapped, rest.strip()
    if not eco:
        return None, None, ""
    if not ver:
        if "==" in q:
            q, ver = q.split("==", 1)
        else:
            at = q.rfind("@")
            if at > 0:
                q, ver = q[:at], q[at + 1:]
    name = q.strip()
    ver = ver.strip()
    if not name or not _PKG.fullmatch(name) or (ver and not re.fullmatch(r"[A-Za-z0-9_.:+~-]{1,64}", ver)):
        return None, None, ""
    return eco, name, ver


# ------------------------------------------------------------------ sources
def _cache_dir():
    return os.environ.get("GNOC_VULN_CACHE") or os.path.join(
        os.environ.get("XDG_CACHE_HOME") or os.path.expanduser("~/.cache"), "gnoc", "vuln")


def _kev_catalog(get, refresh=False):
    """(catalogue dict or None, note). Cached for a day; a stale copy is used when the fetch fails."""
    path = os.path.join(_cache_dir(), "kev.json")
    stale = None
    try:
        with open(path, encoding="utf-8") as fh:
            stale = json.load(fh)
        if not isinstance(stale, dict) or not isinstance(stale.get("vulnerabilities"), list):
            stale = None
        elif not refresh and time.time() - os.path.getmtime(path) < KEV_TTL:
            return stale, ""
    except (OSError, ValueError):
        stale = None
    _wait("kev", 0.5)
    data, note = _json(get, KEV_URL, timeout=25, what="CISA KEV")
    if not isinstance(data, dict) or not isinstance(data.get("vulnerabilities"), list):
        if stale:
            return stale, f"{note or 'CISA KEV could not be refreshed'}; using the cached catalogue"
        return None, note or "CISA KEV sent an unexpected answer"
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".kev-", dir=os.path.dirname(path))
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh)
        os.replace(tmp, path)
    except OSError:
        pass
    return data, ""


def _kev_record(kev, cve):
    if not isinstance(kev, dict):
        return None
    for v in kev.get("vulnerabilities") or []:
        if isinstance(v, dict) and str(v.get("cveID") or "").upper() == cve:
            return {"date_added": v.get("dateAdded") or "", "due_date": v.get("dueDate") or "",
                    "action": v.get("requiredAction") or "", "ransomware": v.get("knownRansomwareCampaignUse") or "",
                    "name": v.get("vulnerabilityName") or "", "vendor": v.get("vendorProject") or "",
                    "product": v.get("product") or ""}
    return None


def _kev_matches(kev, words, limit=8):
    """KEV entries whose vendor/product/name/description carry every search word of 3+ letters."""
    terms = [w for w in re.findall(r"[a-z0-9]{3,}", str(words or "").lower())]
    if not isinstance(kev, dict) or not terms:
        return []
    out = []
    for v in kev.get("vulnerabilities") or []:
        if not isinstance(v, dict):
            continue
        blob = " ".join(str(v.get(k) or "") for k in
                        ("vendorProject", "product", "vulnerabilityName", "shortDescription"))
        low = blob.lower()
        if all(t in low for t in terms):
            out.append({"cve": str(v.get("cveID") or "").upper(), "name": v.get("vulnerabilityName") or "",
                        "vendor": v.get("vendorProject") or "", "product": v.get("product") or "",
                        "date_added": v.get("dateAdded") or "", "due_date": v.get("dueDate") or "",
                        "ransomware": v.get("knownRansomwareCampaignUse") or "",
                        "action": v.get("requiredAction") or ""})
            if len(out) >= limit:
                break
    return out


def _nvd_headers():
    key = os.environ.get("NVD_API_KEY", "").strip()
    return {"apiKey": key} if key else {}


def _nvd_cve_row(obj):
    cve = obj.get("cve") if isinstance(obj, dict) else {}
    if not isinstance(cve, dict):
        return None
    desc = next((str(d.get("value") or "") for d in cve.get("descriptions") or []
                 if isinstance(d, dict) and d.get("lang") == "en"), "")
    metrics = cve.get("metrics") if isinstance(cve.get("metrics"), dict) else {}
    cvss = None
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        rows = metrics.get(key)
        if isinstance(rows, list) and rows:
            prim = next((r for r in rows if isinstance(r, dict) and r.get("type") == "Primary"),
                        next((r for r in rows if isinstance(r, dict)), {}))
            data = prim.get("cvssData") if isinstance(prim.get("cvssData"), dict) else {}
            try:
                score = float(data.get("baseScore"))
            except (TypeError, ValueError):
                score = None
            cvss = {"version": data.get("version") or "", "score": score,
                    "severity": str(data.get("baseSeverity") or prim.get("baseSeverity") or "").upper(),
                    "vector": data.get("vectorString") or ""}
            break
    weak = []
    for w in cve.get("weaknesses") or []:
        for d in (w.get("description") or []) if isinstance(w, dict) else []:
            if isinstance(d, dict) and d.get("value"):
                weak.append(str(d["value"]))
    affected = []
    for cfg in cve.get("configurations") or []:
        nodes = cfg.get("nodes") if isinstance(cfg, dict) else []
        for node in nodes or []:
            for m in (node.get("cpeMatch") or []) if isinstance(node, dict) else []:
                if not isinstance(m, dict) or not m.get("vulnerable"):
                    continue
                parts = str(m.get("criteria") or "").split(":")
                row = {"vendor": parts[3] if len(parts) > 3 else "", "product": parts[4] if len(parts) > 4 else ""}
                for k in ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding"):
                    if m.get(k):
                        row[k] = str(m[k])
                if row not in affected and row["product"]:
                    affected.append(row)
    refs = []
    for r in cve.get("references") or []:
        if isinstance(r, dict) and r.get("url"):
            refs.append(str(r["url"]))
    plain_desc = re.sub(r"<[^>]+>", " ", html.unescape(desc or ""))
    return {"id": str(cve.get("id") or "").upper(), "description": " ".join(plain_desc.split())[:2500],
            "published": cve.get("published") or "", "modified": cve.get("lastModified") or "",
            "cvss": cvss, "cwes": sorted(set(weak)), "affected": affected[:8], "references": refs[:MAX_REFS]}


def _nvd_lookup(params, get):
    _wait("nvd", 1.0)
    url = NVD_URL + "?" + urllib.parse.urlencode(params)
    data, note = _json(get, url, timeout=20, headers=_nvd_headers(), what="NVD")
    rows = data.get("vulnerabilities") if isinstance(data, dict) else None
    if not isinstance(rows, list):
        return None, note or "NVD sent an unexpected answer"
    out = []
    for row in rows:
        got = _nvd_cve_row(row)
        if got:
            out.append(got)
    return out, ""


def _osv_lookup(vid, get):
    _wait("osv", 0.15)
    data, note = _json(get, OSV_VULN + urllib.parse.quote(vid, safe=""), timeout=15, what="OSV")
    return (data if isinstance(data, dict) else None), note


def _osv_row(v):
    db = v.get("database_specific") if isinstance(v.get("database_specific"), dict) else {}
    fixed = set()
    for aff in v.get("affected") or []:
        for rng in (aff.get("ranges") or []) if isinstance(aff, dict) else []:
            for ev in (rng.get("events") or []) if isinstance(rng, dict) else []:
                if isinstance(ev, dict) and ev.get("fixed"):
                    fixed.add(str(ev["fixed"]))
    sevs = [str(s.get("score")) for s in v.get("severity") or [] if isinstance(s, dict) and s.get("score")]
    return {"id": str(v.get("id") or ""), "aliases": [str(a) for a in v.get("aliases") or [] if a][:12],
            "summary": " ".join(str(v.get("summary") or v.get("details") or "").split())[:900],
            "published": v.get("published") or "", "modified": v.get("modified") or "",
            "severity": str(db.get("severity") or "").upper(), "vectors": sevs[:4],
            "fixed": sorted(fixed)[:8],
            "references": [str(r.get("url")) for r in v.get("references") or []
                           if isinstance(r, dict) and r.get("url")][:MAX_REFS]}


def _epss_lookup(cve, get):
    _wait("epss", 0.15)
    data, note = _json(get, f"{EPSS_URL}?cve={urllib.parse.quote(cve)}", timeout=10, what="EPSS")
    rows = data.get("data") if isinstance(data, dict) else None
    if not isinstance(rows, list) or not rows or not isinstance(rows[0], dict):
        return None, note or f"no EPSS score for {cve}"
    try:
        return {"score": float(rows[0].get("epss")), "percentile": float(rows[0].get("percentile")),
                "date": str(rows[0].get("date") or "")}, ""
    except (TypeError, ValueError):
        return None, "EPSS sent an unexpected score"


def _settle(jobs, deadline=DEADLINE):
    """Results of parallel jobs as {key: value}; a job still running at the deadline gets (None, 'timed out').

    jobs: {key: callable returning (value, note)}. Each callable already catches transport errors. The pool is
    never waited on after the deadline: one slow public service does not hold the whole lookup.
    """
    out = {}
    done = set()
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=min(8, max(1, len(jobs))))
    futs = {pool.submit(fn): key for key, fn in jobs.items()}
    try:
        for f in concurrent.futures.as_completed(futs, timeout=deadline):
            key = futs[f]
            done.add(key)
            try:
                out[key] = f.result()
            except Exception as e:  # noqa: BLE001 - one source failing never fails the lookup
                out[key] = (None, f"{key} failed: {type(e).__name__}")
    except concurrent.futures.TimeoutError:
        pass
    finally:
        for f in futs:
            f.cancel()
        pool.shutdown(wait=False, cancel_futures=True)
    for f, key in futs.items():
        if key not in done:
            out[key] = (None, f"{key} timed out after {deadline}s")
    return out


def _vulnerability(cve, get, kev, notes):
    """One CVE enriched from NVD, OSV, EPSS and the KEV catalogue, all four asked at once."""
    res = {"id": cve, "description": "", "published": "", "modified": "", "cvss": None, "cwes": [],
           "affected": [], "references": [], "osv": None, "epss": None, "kev": None}
    jobs = {
        "nvd": lambda: _nvd_lookup({"cveId": cve}, get),
        "osv": lambda: _osv_lookup(cve, get),
        "epss": lambda: _epss_lookup(cve, get),
    }
    if kev is None:
        jobs["kev"] = lambda: _kev_catalog(get)
    got = _settle(jobs)
    nvd, note = got["nvd"]
    if nvd:
        row = nvd[0]
        res.update({k: row[k] for k in ("description", "published", "modified", "cvss", "cwes", "affected", "references")})
    elif note:
        notes.append(note)
    osv, note = got["osv"]
    if osv:
        res["osv"] = _osv_row(osv)
    elif note and not note.endswith("HTTP 404"):
        notes.append(note)
    epss, note = got["epss"]
    if epss:
        res["epss"] = epss
    elif note:
        notes.append(note)
    if kev is None:
        kev, why = got.get("kev", (None, ""))
        if why:
            notes.append(why)
    rec = _kev_record(kev, cve)
    if rec:
        res["kev"] = rec
    return res


def lookup_cve(cve, get=None, kev=None):
    """Structured vulnerability facts for one CVE id."""
    get = get or _http_get
    cve = normalize_cve(cve)
    if not cve:
        return {"kind": "error", "query": str(cve), "error": "that is not a CVE id (CVE-YYYY-NNNN)"}
    notes = []
    res = _vulnerability(cve, get, kev, notes)
    res.update({"kind": "cve", "at": _now(), "notes": notes, "sources": ["NVD", "OSV", "FIRST EPSS", "CISA KEV"]})
    return res


def lookup_package(ecosystem, name, version="", get=None, kev=None):
    """OSV's exact affected-package lookup, with fixed versions and KEV/EPSS enrichment for CVE aliases."""
    get = get or _http_get
    eco = _ECOSYSTEMS.get(str(ecosystem or "").strip().lower(), "")
    if not eco:
        return {"kind": "error", "error": f"unknown ecosystem {ecosystem!r}; use one of: {_ECOSYSTEM_HELP}"}
    if not _PKG.fullmatch(str(name or "")):
        return {"kind": "error", "error": "that package name is not valid (letters, digits, _ . - / only)"}
    if version and not re.fullmatch(r"[A-Za-z0-9_.:+~-]{1,64}", str(version)):
        return {"kind": "error", "error": "that version string is not valid"}
    body = {"package": {"name": name, "ecosystem": eco}}
    if version:
        body["version"] = version
    _wait("osv", 0.15)
    data, note = _json(get, OSV_QUERY, timeout=20, what="OSV",
                       data=json.dumps(body).encode("utf-8"))
    notes = [note] if note else []
    raw = data.get("vulns") if isinstance(data, dict) else None
    vulns = [_osv_row(v) for v in (raw or []) if isinstance(v, dict)][:MAX_VULNS]
    del raw
    if not isinstance(data, dict) or (not isinstance(data.get("vulns"), list) and data.get("vulns") is not None):
        return {"kind": "error", "error": note or "OSV sent an unexpected answer"}
    # KEV/EPSS for the CVE aliases of the first few findings (bounded so one lookup stays quick)
    cves = []
    for v in vulns[:5]:
        for a in [v["id"]] + v["aliases"]:
            if normalize_cve(a) and normalize_cve(a) not in cves:
                cves.append(normalize_cve(a))
    enrich = {}
    if cves:
        if kev is None:
            kev, why = _kev_catalog(get)
            if why:
                notes.append(why)
        jobs = {f"epss:{c}": (lambda c=c: _epss_lookup(c, get)) for c in cves[:5]}
        got = _settle(jobs, deadline=15)
        for c in cves[:5]:
            val, _why = got.get(f"epss:{c}", (None, ""))
            enrich[c] = {"epss": val, "kev": _kev_record(kev, c)}
    return {"kind": "package", "ecosystem": eco, "package": name, "version": str(version or ""),
            "vulns": vulns, "enrich": enrich, "notes": notes, "at": _now(),
            "sources": ["OSV", "FIRST EPSS", "CISA KEV"]}


def lookup_keyword(words, get=None, kev=None):
    """NVD keyword search plus matching entries from the CISA KEV catalogue."""
    get = get or _http_get
    q = " ".join(str(words or "").split())[:200]
    if len(q) < 2:
        return {"kind": "error", "error": "give at least two characters to search for"}
    notes = []
    jobs = {"nvd": lambda: _nvd_lookup({"keywordSearch": q, "resultsPerPage": "10"}, get)}
    if kev is None:
        jobs["kev"] = lambda: _kev_catalog(get)
    got = _settle(jobs)
    rows, why = got["nvd"]
    if why:
        notes.append(why)
    if kev is None:
        kev, why = got.get("kev", (None, ""))
        if why:
            notes.append(why)
    matches = _kev_matches(kev, q)
    return {"kind": "keyword", "query": q, "cves": rows or [], "kev": matches, "notes": notes, "at": _now(),
            "sources": ["NVD", "CISA KEV"]}


def lookup(query, ecosystem="", version="", get=None):
    """Dispatch: CVE id, package (with a known ecosystem), or keyword search. Never raises on bad input."""
    get = get or _http_get
    q = " ".join(str(query or "").split())[:300]
    if not q:
        return {"kind": "error", "error": "vuln needs a CVE id, a package (with ecosystem) or search words"}
    cve = normalize_cve(q)
    if cve:
        return lookup_cve(cve, get=get)
    eco, name, ver = parse_package(q, ecosystem, version)
    if eco:
        return lookup_package(eco, name, ver, get=get)
    if ecosystem:
        return {"kind": "error", "error": f"unknown ecosystem {ecosystem!r}; use one of: {_ECOSYSTEM_HELP}"}
    known_eco = "|".join(re.escape(x) for x in sorted(_ECOSYSTEMS, key=len, reverse=True))
    pkg_like = bool(re.search(r"(?i)@\d|==\d", q)) or bool(re.match(rf"(?i)^(?:{known_eco}):", q))
    if pkg_like:
        return {"kind": "error", "error": "a package needs its ecosystem (for example ecosystem=PyPI query=requests "
                                        "version=2.31.0, or pypi:requests@2.31.0). Known: " + _ECOSYSTEM_HELP}
    return lookup_keyword(q, get=get)


# ------------------------------------------------------------------ rendering
def _fmt_cvss(cvss):
    if not isinstance(cvss, dict) or cvss.get("score") is None:
        return ""
    sev = f" {cvss['severity']}" if cvss.get("severity") else ""
    vec = f" ({cvss['vector']})" if cvss.get("vector") else ""
    return f"{cvss['score']:.1f}{sev}{vec}" + (f" [CVSS {cvss['version']}]" if cvss.get("version") else "")


def _fmt_kev(rec):
    if not isinstance(rec, dict):
        return ""
    bits = []
    if rec.get("date_added"):
        bits.append("added " + str(rec["date_added"]))
    if rec.get("due_date"):
        bits.append("federal due " + str(rec["due_date"]))
    if rec.get("ransomware"):
        bits.append("ransomware: " + str(rec["ransomware"]))
    if rec.get("action"):
        bits.append("action: " + str(rec["action"]))
    return "; ".join(bits)


def _fmt_epss(epss):
    if not isinstance(epss, dict) or epss.get("score") is None:
        return ""
    return (f"{epss['score']:.4f} ({epss['score'] * 100:.1f}% chance exploited in 30 days), "
            f"percentile {epss.get('percentile', 0):.2f}" + (f" ({epss['date']})" if epss.get("date") else ""))


def _render_cve(r, lines):
    lines.append(f"- CVE: {r.get('id')}" + (f"  published {r['published']}" if r.get("published") else ""))
    if r.get("cvss"):
        lines.append(f"- CVSS: {_fmt_cvss(r['cvss'])}")
    if r.get("kev"):
        lines.append("- CISA KEV: YES, actively exploited (" + _fmt_kev(r["kev"]) + ")")
    else:
        lines.append("- CISA KEV: not listed")
    if r.get("epss"):
        lines.append("- EPSS: " + _fmt_epss(r["epss"]))
    if r.get("cwes"):
        lines.append("- CWE: " + ", ".join(r["cwes"]))
    if r.get("description"):
        lines.append("- description: " + r["description"])
    for a in r.get("affected") or []:
        bits = [a.get("vendor", ""), a.get("product", "")]
        rng = []
        for k, word in (("versionStartIncluding", ">="), ("versionStartExcluding", ">"),
                        ("versionEndIncluding", "<="), ("versionEndExcluding", "<")):
            if a.get(k):
                rng.append(word + a[k])
        lines.append("- affected: " + " ".join(x for x in bits if x) + (" (" + ", ".join(rng) + ")" if rng else ""))
    if r.get("osv"):
        o = r["osv"]
        tail = []
        if o.get("fixed"):
            tail.append("fixed versions: " + ", ".join(o["fixed"]))
        if o.get("aliases"):
            tail.append("aliases: " + ", ".join(o["aliases"][:6]))
        if tail:
            lines.append("- OSV " + o.get("id", "") + ": " + "; ".join(tail))
    for u in (r.get("references") or [])[:4]:
        lines.append("- ref: " + u)


def _render_package(r, lines):
    head = f"{r['ecosystem']} {r['package']}" + (f" {r['version']}" if r.get("version") else "")
    vulns = r.get("vulns") or []
    lines.append(f"- package: {head}")
    if not vulns:
        lines.append("- no vulnerabilities listed by OSV for this exact package/version")
        return
    lines.append(f"- {len(vulns)} vulnerability record(s) (OSV)")
    for v in vulns:
        sev = f" [{v['severity']}]" if v.get("severity") else ""
        lines.append(f"- {v.get('id')}{sev}: {v.get('summary') or '(no summary)'}")
        bits = []
        if v.get("fixed"):
            bits.append("fixed in " + ", ".join(v["fixed"]))
        if v.get("aliases"):
            bits.append("aliases " + ", ".join(v["aliases"][:6]))
        if v.get("references"):
            bits.append("ref " + v["references"][0])
        if bits:
            lines.append("    " + "; ".join(bits))
        for cve, info in (r.get("enrich") or {}).items():
            if cve in v.get("aliases") or cve == v.get("id"):
                extra = []
                if info.get("kev"):
                    extra.append("CISA KEV: YES (" + _fmt_kev(info["kev"]) + ")")
                if info.get("epss"):
                    extra.append("EPSS " + _fmt_epss(info["epss"]))
                if extra:
                    lines.append(f"    {cve}: " + "; ".join(extra))


def _render_keyword(r, lines):
    lines.append(f"- search: {r.get('query', '')}")
    cves = r.get("cves") or []
    kev = r.get("kev") or []
    kev_ids = {k.get("cve") for k in kev if isinstance(k, dict)}
    if cves:
        lines.append(f"- NVD returned {len(cves)} CVE(s)")
        for c in cves:
            score = _fmt_cvss(c.get("cvss"))
            mark = " [CISA KEV]" if c.get("id") in kev_ids else ""
            head = (f"- {c.get('id')}{mark}" + (f" [{score}]" if score else "")
                    + f": {c.get('description', '')[:260]}")
            lines.append(" ".join(head.split()))
            if c.get("cwes"):
                lines.append("    CWE: " + ", ".join(c["cwes"]))
    else:
        lines.append("- NVD returned no CVE for that search")
    if kev:
        lines.append(f"- in CISA KEV ({len(kev)}):")
        for k in kev:
            lines.append(f"    {k['cve']}: {k['vendor']} {k['product']} - {k['name']} "
                         f"(added {k.get('date_added') or '?'}, ransomware {k.get('ransomware') or '?'})")
    else:
        lines.append("- no matching entry in the CISA KEV catalogue")


def render(result, max_len=8000):
    """Short text for the model. Every line names its source; the caller fences it as untrusted data."""
    if not isinstance(result, dict):
        return "vuln: no answer"
    if result.get("kind") == "error":
        return "vuln refused: " + str(result.get("error") or "bad input")
    lines = [(f"vuln lookup ({', '.join(result.get('sources') or [])}; {result.get('at') or _now()}). "
              "Facts below come from public feeds; they can be incomplete or stale.")]
    if result["kind"] == "cve":
        _render_cve(result, lines)
    elif result["kind"] == "package":
        _render_package(result, lines)
    else:
        _render_keyword(result, lines)
    for n in result.get("notes") or []:
        lines.append("- note: " + str(n)[:300])
    text = "\n".join(lines)
    if len(text) > max_len:
        text = text[:max_len].rsplit("\n", 1)[0] + "\n(cut here; ask a narrower question for the rest)"
    return text
