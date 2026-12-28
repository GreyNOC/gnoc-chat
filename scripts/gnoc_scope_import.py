#!/usr/bin/env python3
"""gnoc_scope_import.py - intake a program from scope files a person downloaded, on any OS.

scripts/intake.sh fetches scope from a platform's API and is bash, so a native Windows install could not intake at
all: "please intake and begin hunting" with HackerOne's two exports attached (the scope CSV and the Burp project
JSON) ended in set_program's "no targets/acme/SCOPE.txt; intake it first: ... scripts/intake.sh", every hunt tool
refused for want of a program, and the turn circled on web_fetch and curl (Windows drive, 2026-12-11).

This writes the same targets/<handle>/SCOPE.txt that h1-scope.sh writes, with the same rules:
- only assets eligible for submission go above the OUT OF SCOPE divider;
- the identifier's SHAPE decides what is a host (an OTHER-typed URL is a host; prose and app ids are not);
- only WILDCARD rows cover subdomains (the gate reads every other row as that exact host);
- a path-restricted asset keeps its path in the tag (PATH-ONLY), because the gate matches hostnames only.
A SCOPE.txt that already exists is never overwritten: the new one is written beside it as SCOPE.txt.new.
"""
import csv
import json
import os
import re
import time

HOST_TYPES = re.compile(r"URL|WILDCARD|DOMAIN|IP_ADDRESS|CIDR|API")
NON_HOST_TYPES = re.compile(r"APP_ID|HARDWARE|SOURCE_CODE|CPE|EXECUTABLE|AI_MODEL|SMART_CONTRACT|OTHER_ASSET")
SUBDIRS = ("recon", "poc", "evidence", "hunts")


def host_like(atype, ident):
    """h1-scope.sh's host_like(): is this asset a host the scope gate can match?"""
    t, i = str(atype or "").upper(), str(ident or "").strip()
    if not i or " " in i:
        return False                     # prose under a host type must never widen scope
    if HOST_TYPES.search(t):
        return True
    if NON_HOST_TYPES.search(t):
        return False                     # com.paypal.merchant is host-shaped and is not a host
    if re.match(r"^https?://[^/]+\.", i):
        return True
    if re.match(r"^(com|org|net|io|co|app|dev)\.", i):
        return False
    return bool(re.match(r"^[A-Za-z0-9*][A-Za-z0-9*._-]*\.[A-Za-z]{2,}(/|$)", i))


def _truthy(v):
    return str(v or "").strip().lower() in ("true", "yes", "1", "y")


def read_h1_csv(path):
    """Rows of a HackerOne scope export (scopes_for_<handle>_at_<date>.csv): identifier, asset_type, instruction,
    eligible_for_bounty, eligible_for_submission, ..., max_severity, ..."""
    with open(path, encoding="utf-8-sig", errors="replace", newline="") as fh:
        rows = list(csv.DictReader(fh))
    out = []
    for r in rows:
        r = {str(k or "").strip().lower(): (v or "").strip() for k, v in r.items()}
        ident = r.get("identifier") or r.get("asset_identifier") or ""
        if not ident:
            continue
        out.append({"type": (r.get("asset_type") or "OTHER").upper(), "id": ident,
                    "bounty": _truthy(r.get("eligible_for_bounty")),
                    "submit": _truthy(r.get("eligible_for_submission", "true")),
                    "max": (r.get("max_severity") or "?").lower(),
                    "note": r.get("instruction") or ""})
    return out


def _burp_host(rx):
    """A Burp scope host regex as a host token: ^.*\\.example\\.com$ -> *.example.com, ^example\\.com$ ->
    example.com. Anything else (alternation, classes) -> None: it cannot be read back into one host safely."""
    s = str(rx or "").strip()
    s = re.sub(r"^\^", "", re.sub(r"\$$", "", s))
    wild = False
    for pre in (r".*\.", r"(.*\.)?", r"([^.]+\.)*", r"[^.]*\.", r".+\."):
        if s.startswith(pre):
            s, wild = s[len(pre):], True
            break
    s = s.replace(r"\.", ".").replace(r"\-", "-")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z]{2,}", s):
        return None
    return ("*." if wild else "") + s.lower()


def _burp_path(rx):
    """A Burp 'file' regex as the path it restricts to, '' for the whole host, None when it cannot be read."""
    s = str(rx or "").strip()
    if s in ("", "^/.*", "^/.*$", "/.*", ".*", "^.*", "^.*$", "^/"):
        return ""
    s = re.sub(r"^\^", "", s)
    s = re.sub(r"(\.\*|\$)+$", "", s)
    s = s.replace(r"\.", ".").replace(r"\-", "-").replace(r"\/", "/")
    if not s.startswith("/") or re.search(r"[\\()\[\]{}|*+?^$]", s):
        return None
    return s


def read_burp_json(path):
    """(include [(host, path)], exclude hosts, unreadable regexes) from a Burp project options export
    (HackerOne's '<handle>-<date>.json' is one). path is '' for the whole host."""
    with open(path, encoding="utf-8-sig", errors="replace") as fh:
        data = json.load(fh)
    scope = ((data.get("target") or {}).get("scope") or {}) if isinstance(data, dict) else {}
    inc, exc, bad = [], [], []
    for key, dest in (("include", inc), ("exclude", exc)):
        for row in scope.get(key) or []:
            if not isinstance(row, dict) or row.get("enabled") is False:
                continue
            h = _burp_host(row.get("host"))
            pth = _burp_path(row.get("file"))
            if h is None or (key == "include" and pth is None):
                bad.append(f"{key}: {row.get('host')} {row.get('file') or ''}".strip())
                continue
            item = (h, pth) if key == "include" else h
            if item not in dest:
                dest.append(item)
    return inc, exc, bad


def handle_from_files(paths):
    """'scopes_for_acme_at_2026-12-12_00_12_19_UTC.csv' or 'acme-2026-12-12T00_12_26Z.json' -> 'acme'."""
    for p in paths:
        name = os.path.basename(str(p))
        m = re.match(r"scopes?_for_(.+?)_at_\d{4}-", name, re.I) or re.match(r"(.+?)-\d{4}-\d{2}-\d{2}T", name)
        if m:
            h = re.sub(r"[^a-z0-9_.-]+", "-", m.group(1).lower()).strip("-.")
            if h:
                return h
    return ""


def _row(atype, host, tag):
    return f"{atype:<14} {host}\t{tag}"


def build_scope(handle, csv_rows, burp_inc, burp_exc, sources):
    """The SCOPE.txt text, and a summary dict."""
    hosts, below, paths, seen = [], [], [], set()
    burp_exc = list(burp_exc)
    for r in csv_rows:
        if not r["submit"]:
            below.append(f"# NOT ELIGIBLE {r['type']} {r['id']}")
            if host_like(r["type"], r["id"]):
                h = bare_host(r["id"])
                if h not in burp_exc:
                    burp_exc.append(h)     # ineligible under a wildcard above: NOSCOPE.txt makes the gate refuse it
            continue
        if not host_like(r["type"], r["id"]):
            below.append(f"# {r['type']} {r['id']}\t[{'bounty' if r['bounty'] else 'no-bounty'}; max={r['max']}]")
            continue
        ident = re.sub(r"^https?://", "", r["id"], flags=re.I)
        host, _, rest = ident.partition("/")
        path = "/" + rest if rest else ""
        tag = f"[{'bounty' if r['bounty'] else 'no-bounty'}; max={r['max']}"
        if path not in ("", "/", "/*"):
            tag += f"; PATH-ONLY: {path}"
            paths.append(f"https://{host}{path}")
        tag += "]"
        atype = r["type"] if HOST_TYPES.search(r["type"]) else "URL"
        if atype == "URL" and "URL" not in r["type"]:
            tag += f"  # filed by the programme as {r['type']}"
        key = (atype, host.lower(), tag)
        if key not in seen:
            seen.add(key)
            hosts.append(_row(atype, host.lower(), tag))
    from_csv = {ln.split()[1] for ln in hosts}
    for h, pth in burp_inc:
        if h in from_csv:
            continue     # the CSV row (with its bounty, severity and path) is the authority for this host
        tag = "[burp-config; bounty=?; max=?" + (f"; PATH-ONLY: {pth}" if pth else "") + "]"
        if pth:
            paths.append(f"https://{h.lstrip('*.')}{pth}")
        row = _row("WILDCARD" if h.startswith("*.") else "URL", h, tag)
        if row not in hosts:
            hosts.append(row)
    head = [f"# {handle} - intaken from downloaded scope files ({', '.join(sources)}) on "
            f"{time.strftime('%Y-%m-%d')}",
            "# VERIFY against the live policy page before probing. Only WILDCARD rows cover subdomains; every other",
            "# row is that exact host. Assets below the OUT OF SCOPE divider are not hosts the gate can match.",
            "#"]
    if paths:
        head += ["# !! PATH-RESTRICTED assets: in scope ONLY at these exact paths (the gate matches hostnames only,",
                 "#    so honour these yourself on every probe):"] + [f"#      {p}" for p in paths] + ["#"]
    if burp_exc:
        head += ["# !! EXCLUDED by the programme: listed in NOSCOPE.txt, which the gate checks first, so these",
                 "#    stay refused even under a wildcard above:"] + [f"#      {h}" for h in burp_exc] + ["#"]
    body = sorted(set(hosts))
    tail = ["", "# === OUT OF SCOPE (non-host asset types below; see PROGRAM.md) ==="] + sorted(set(below))
    return "\n".join(head + body + tail) + "\n", {"hosts": len(body), "below": len(below), "paths": paths,
                                                    "excluded": burp_exc}


def write_noscope(tdir, hosts):
    """Add the excluded hosts to targets/<handle>/NOSCOPE.txt (the gate's deny list, checked before SCOPE.txt).
    Rows already there are kept; nothing is ever removed from it."""
    path = os.path.join(tdir, "NOSCOPE.txt")
    old = open(path, encoding="utf-8", errors="replace").read() if os.path.isfile(path) else ""
    have = {ln.split()[1].lower() for ln in old.splitlines() if ln.strip() and not ln.lstrip().startswith("#")
            and len(ln.split()) > 1}
    new = [_row("WILDCARD" if h.startswith("*.") else "URL", h, "[excluded by the programme]")
           for h in hosts if h.lower() not in have]
    if not new:
        return 0
    with open(path, "a", encoding="utf-8", newline="\n") as fh:
        if not old:
            fh.write("# Hosts the programme excludes. The scope gate refuses these before it reads SCOPE.txt.\n")
        elif not old.endswith("\n"):
            fh.write("\n")
        fh.write("\n".join(new) + "\n")
    return len(new)


def program_md(handle, csv_rows, sources):
    lines = [f"# {handle} - program notes (intaken from {', '.join(sources)})", "",
             "The scope export does not carry the program policy: read the live program page for rules, testing",
             "limits, required headers and excluded vulnerability types before the first request.", "",
             "## Asset instructions (from the export)"]
    for r in csv_rows:
        if r["note"]:
            lines.append(f"- {r['id']} ({r['type']}): {' '.join(r['note'].split())[:600]}")
    if lines[-1].startswith("## "):
        lines.append("- (none)")
    return "\n".join(lines) + "\n"


def intake(ws, files, program=""):
    """Intake a program into ws/targets/<handle>/ from downloaded scope files. program names the handle when the
    file names do not carry it. Returns (handle, report text, ok)."""
    files = [os.path.expanduser(str(f).strip().strip('"').strip("'")) for f in files if str(f).strip()]
    missing = [f for f in files if not os.path.isfile(f)]
    if not files or missing:
        return "", ("not run: no scope file to read" if not files else
                    "not run: no such file: " + ", ".join(missing)), False
    if str(program or "").strip() and re.search(r"[/\\]|\.\.", str(program)):
        return "", f"not run: {program!r} is not a program handle (a bare name like the HackerOne handle)", False
    handle = re.sub(r"[^a-z0-9_.-]+", "-", str(program or "").strip().lower()).strip("-.") or handle_from_files(files)
    if not re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,80}", handle or "") or ".." in handle:
        return "", ("not run: name the program (program=<handle>, e.g. the HackerOne handle): it could not be read "
                    "from the file names"), False
    csv_rows, inc, exc, bad, sources, notes = [], [], [], [], [], []
    for f in files:
        low = f.lower()
        try:
            if low.endswith(".csv"):
                csv_rows += read_h1_csv(f)
                sources.append(os.path.basename(f))
            elif low.endswith(".json"):
                i, e, b = read_burp_json(f)
                inc += [h for h in i if h not in inc]
                exc += [h for h in e if h not in exc]
                bad += b
                sources.append(os.path.basename(f))
            else:
                notes.append(f"skipped {os.path.basename(f)}: not a .csv or .json scope export")
        except (OSError, ValueError, csv.Error) as e:
            notes.append(f"could not read {os.path.basename(f)}: {type(e).__name__}: {e}")
    if not csv_rows and not inc:
        return handle, "not run: no scope rows found in " + ", ".join(os.path.basename(f) for f in files) + (
            "\n" + "\n".join(notes) if notes else ""), False
    return _write_intake(ws, handle, csv_rows, inc, exc, bad, sources, notes)


def _write_intake(ws, handle, csv_rows, inc, exc, bad, sources, notes):
    text, summary = build_scope(handle, csv_rows, inc, exc, sources)
    tdir = os.path.join(ws, "targets", handle)
    for sub in SUBDIRS:
        os.makedirs(os.path.join(tdir, sub), exist_ok=True)
    dest = os.path.join(tdir, "SCOPE.txt")
    kept = os.path.isfile(dest) and os.path.getsize(dest) > 0
    with open(dest + ".new" if kept else dest, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    write_noscope(tdir, summary["excluded"])
    pmd = os.path.join(tdir, "PROGRAM.md")
    if not os.path.isfile(pmd):
        with open(pmd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(program_md(handle, csv_rows, sources))
    rep = [f"intaken {handle}: {summary['hosts']} in-scope host row(s), {summary['below']} non-host or ineligible "
           f"asset(s) below the divider" + (f", {len(summary['excluded'])} excluded host(s)" if summary["excluded"]
                                            else "") + f"  ->  targets/{handle}/SCOPE.txt"]
    if kept:
        rep.append(f"targets/{handle}/SCOPE.txt already existed and was kept; the new scope is SCOPE.txt.new "
                   "(compare them, then replace the old one by hand if the new one is right)")
    if summary["paths"]:
        rep.append("path-restricted: " + ", ".join(summary["paths"]))
    if bad:
        rep.append("Burp rows not read as one host (check them by hand): " + "; ".join(bad[:8]))
    rep += notes
    return handle, "\n".join(rep), True


# ---------------------------------------------------------------- intake with no token: HackerOne's public data
# A fresh install has no HackerOne token, and "hunt program-125" ended there: the lead found the program's public scope
# (*.app.example.com, in bounty) and could do nothing with it (2026-12-14, a customer's DGX Spark). HackerOne's public
# program scopes are published daily (arkadiyt/bounty-targets-data); this takes one program's rows from it, through
# the same build_scope rules as a downloaded export. Only a line the person typed calls it, never the model.
PUBLIC_H1 = "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/hackerone_data.json"
PUBLIC_MAX_AGE = 24 * 3600
PUBLIC_MAX_BYTES = 96 * 1024 * 1024


def _public_cache(ws):
    """Outside the workspace and the repo, where write_file cannot reach: the list BECOMES a SCOPE.txt, which the
    model may not write, so a copy the model could write would let it choose the scope (QAQC 2026-12-14)."""
    base = os.environ.get("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache")
    return os.path.join(base, "gnoc", "bounty-targets", "hackerone_data.json")


def bare_host(ident):
    """'https://Legacy.acme.example:8443/x' -> 'legacy.acme.example': the gate matches a bare hostname, and a port or a
    trailing dot left in an exclusion let the host it names stay in scope under a wildcard (QAQC 2026-12-14)."""
    h = re.sub(r"^[a-z][a-z0-9+.-]*://", "", str(ident or "").strip(), flags=re.I).split("/")[0].split("?")[0]
    h = h.rsplit("@", 1)[-1]
    if not h.startswith("["):
        h = h.split(":")[0]
    return h.strip().rstrip(".").lower()


def _download(url, timeout=180):
    import urllib.request
    req = urllib.request.Request(url, headers={"User-Agent": "gnoc-chat"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        data = r.read(PUBLIC_MAX_BYTES + 1)
    if len(data) > PUBLIC_MAX_BYTES:
        raise ValueError("the public scope file is larger than expected")
    return data


def public_programs(ws, fetch=None):
    """HackerOne's public programs (a list of dicts), from a cache under the workspace at most a day old."""
    path = _public_cache(ws)
    fresh = os.path.isfile(path) and time.time() - os.path.getmtime(path) < PUBLIC_MAX_AGE
    if not fresh:
        try:
            raw = (fetch or _download)(PUBLIC_H1)
            json.loads(raw)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path + ".tmp", "wb") as fh:
                fh.write(raw if isinstance(raw, bytes) else raw.encode())
            os.replace(path + ".tmp", path)
        except Exception:  # noqa: BLE001 - a stale cache is better than none; with none, the caller says why
            if not os.path.isfile(path):
                raise
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    return data if isinstance(data, list) else list(data.get("programs") or [])


def _norm_name(s):
    return re.sub(r"[^a-z0-9]", "", str(s or "").lower())


def find_public(programs, name):
    """The program whose handle is `name`, else the one whose name reads the same. None when neither."""
    want = str(name or "").strip().lower()
    for p in programs:
        if str(p.get("handle") or "").lower() == want:
            return p
    n = _norm_name(want)
    hits = [p for p in programs if n and _norm_name(p.get("name")) == n]
    return hits[0] if len(hits) == 1 else None


# ---- which published program covers a host
LOOKUP_S = 25          # a probe waits this long for the list, once a day
LOOKUP_RETRY_S = 600   # after a failed fetch, the next probes do not each wait again
_LOOKUP: dict = {"key": None, "programs": [], "failed": 0.0}


def _covers(ident, host, exclusion=False):
    """Does this published row name `host`? '*' stands for any label characters, as the platform writes it
    (*.acme.com, api.*.aws.acme.com). An in-scope row limited to a path does not cover the host; an exclusion counts
    whatever its path, and takes the names below it too, so a doubt always keeps the host out."""
    from gnoc_endpoint import _PUBLIC_SUFFIX_LOCAL
    raw = re.sub(r"^[a-z][a-z0-9+.-]*://", "", str(ident or "").strip(), flags=re.I)
    if raw.partition("/")[2] not in ("", "*") and not exclusion:
        return False
    h = bare_host(raw)
    if not re.fullmatch(r"[a-z0-9*][a-z0-9*._-]*", h):
        return False
    labels = h.split(".")
    need = 3 if ".".join(labels[-2:]) in _PUBLIC_SUFFIX_LOCAL else 2
    if len(labels) < need or any("*" in x or not x for x in labels[-need:]):
        return False                     # '*.com', '*.app.example.com' or 'acme.*' would cover other parties' names
    rx = "[a-z0-9._-]+".join(re.escape(x) for x in h.split("*"))
    return bool(re.fullmatch((r"(?:[a-z0-9._-]+\.)?" if exclusion else "") + rx, host))


def _lookup_programs(ws, fetch=None):
    """public_programs for a probe: kept in memory while the file is unchanged, a short wait, and no second wait soon
    after a failure. [] when the list cannot be had."""
    path = _public_cache(ws)
    if fetch is None:
        if os.environ.get("PYTEST_CURRENT_TEST"):
            return []                    # a test that wants a list passes one; none downloads 19 MB
        try:
            if __import__("gnoc_privacy").local_only():
                return []
        except Exception:  # noqa: BLE001 - no privacy module: nothing holds it
            pass
        if time.time() - _LOOKUP["failed"] < LOOKUP_RETRY_S:
            return []
        try:
            st = os.stat(path)
            if _LOOKUP["key"] == (path, st.st_mtime_ns) and time.time() - st.st_mtime < PUBLIC_MAX_AGE:
                return _LOOKUP["programs"]
        except OSError:
            pass
    try:
        progs = public_programs(ws, fetch or (lambda u: _download(u, LOOKUP_S)))
    except Exception:  # noqa: BLE001 - no list, no answer: the host stays out
        _LOOKUP["failed"] = time.time()
        return []
    if fetch is None:
        try:
            _LOOKUP.update(key=(path, os.stat(path).st_mtime_ns), programs=progs)
        except OSError:
            pass
    return progs


def program_covering(ws, hosts, fetch=None):
    """The open public program whose published scope covers EVERY one of `hosts` and excludes none, as
    {"handle", "name", "url"}, else None. This is how a hunt that began on one host of a program may go on to another:
    the program said so in public. A host that merely turned up in a page is covered by nothing."""
    names = [str(h or "").lower().rstrip(".") for h in hosts]
    if not names or not all(names):
        return None
    tails = {".".join(h.split(".")[-2:]) for h in names}
    for p in _lookup_programs(ws, fetch):
        if not isinstance(p, dict) or str(p.get("submission_state") or "open").lower() != "open":
            continue
        t = p.get("targets") or {}
        # _covers never lets '*' stand for the last two labels, so a program that does not write them cannot match
        rows = " ".join(str(a.get("asset_identifier")) for a in t.get("in_scope") or [] if isinstance(a, dict)).lower()
        if not all(x in rows for x in tails):
            continue
        yes, no = [], []
        for key in ("in_scope", "out_of_scope"):
            for a in t.get(key) or []:
                if isinstance(a, dict) and host_like(a.get("asset_type"), a.get("asset_identifier")):
                    ok = key == "in_scope" and a.get("eligible_for_submission") is not False
                    (yes if ok else no).append(a["asset_identifier"])
        if all(any(_covers(i, h) for i in yes) for h in names) \
                and not any(_covers(i, h, exclusion=True) for i in no for h in names):
            handle = str(p.get("handle") or "").strip().lower()
            if re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,80}", handle):
                return {"handle": handle, "name": " ".join(str(p.get("name") or handle).split())[:80],
                        "url": "https://hackerone.com/" + handle}
    return None


def intake_public(ws, program, fetch=None):
    """Intake `program` from HackerOne's public scope data. Returns (handle, report text, ok)."""
    name = str(program or "").strip().lower()
    if not re.fullmatch(r"[a-z0-9][a-z0-9_.-]{1,80}", name) or ".." in name:
        return "", f"not run: {program!r} is not a program handle", False
    try:
        if __import__("gnoc_privacy").local_only():
            return "", ("not run: local-only is on, so the public scope list cannot be fetched (/privacy local-only "
                        "off), or name a host instead: hunt <host>"), False
    except Exception:  # noqa: BLE001 - no privacy module: nothing holds it
        pass
    try:
        progs = public_programs(ws, fetch)
    except Exception as e:  # noqa: BLE001
        return "", (f"not run: HackerOne's public scope list could not be fetched ({type(e).__name__}). Name a host "
                    "instead: hunt <host>"), False
    p = find_public(progs, name)
    if not p:
        return "", (f"not run: no public HackerOne program named {program!r} (a private program is not in the public "
                    "list: put a HackerOne token in secrets.env, or name a host: hunt <host>)"), False
    handle = str(p.get("handle") or "").strip().lower()
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,80}", handle):
        return "", f"not run: the public list's handle for {program!r} is not a plain program name", False
    t = p.get("targets") or {}
    rows = []
    for a in t.get("in_scope") or []:
        if isinstance(a, dict) and a.get("asset_identifier"):
            rows.append({"type": str(a.get("asset_type") or "OTHER").upper(), "id": str(a["asset_identifier"]).strip(),
                         "bounty": bool(a.get("eligible_for_bounty")),
                         "submit": a.get("eligible_for_submission") is not False,
                         "max": str(a.get("max_severity") or "?").lower(), "note": str(a.get("instruction") or "")})
    exc = []
    for a in t.get("out_of_scope") or []:
        if isinstance(a, dict) and host_like(a.get("asset_type"), a.get("asset_identifier")):
            h = bare_host(a["asset_identifier"])
            if h and h not in exc:
                exc.append(h)
    if not rows:
        return handle, f"not run: the public list has no in-scope assets for {handle}", False
    src = f"HackerOne's public scope list for {handle}, {time.strftime('%Y-%m-%d')}"
    handle, report, ok = _write_intake(ws, handle, rows, [], exc, [], [src], [])
    pmd = os.path.join(ws, "targets", handle, "PROGRAM.md")
    try:
        with open(pmd, "a", encoding="utf-8", newline="\n") as fh:
            fh.write(f"\nProgram page: {p.get('url') or 'https://hackerone.com/' + handle}  (bounty: "
                     f"{'yes' if p.get('offers_bounties') else 'no'}; submissions: {p.get('submission_state') or '?'})\n")
    except OSError:
        pass
    return handle, report + (f"\nfrom HackerOne's public list: read the policy at "
                             f"{p.get('url') or 'https://hackerone.com/' + handle} before the first request"), ok


# ---------------------------------------------------------------- spotting an intake in a chat message
_PATHS = re.compile(r'''"([^"]+)"|'([^']+)'|@?([A-Za-z]:\\[^\s"'<>|]+)|@?((?:~|\.{0,2})?/[^\s"'<>|]+)|@(\S+)''')
_INTAKE_WORDS = re.compile(r"\b(intake|in-take|import|ingest|load|set ?up|workspace|scope|hunt(?:ing)?|program)\b", re.I)
_HUNT_WORDS = re.compile(r"\b(hunt(?:ing)?|begin|start|go|attack|test(?:ing)?|recon)\b", re.I)
_NOT_YET = re.compile(r"\b(don'?t|do not|never|without|no)\s+(?:\w+\s+){0,2}(hunt|start|begin|probe|test)", re.I)


def looks_like_scope_file(path):
    """A HackerOne scope CSV (identifier + asset_type columns) or a Burp project JSON with target.scope."""
    low = path.lower()
    try:
        if low.endswith(".csv"):
            with open(path, encoding="utf-8-sig", errors="replace") as fh:
                head = fh.readline().lower()
            return "identifier" in head and "asset_type" in head
        if low.endswith(".json") and os.path.getsize(path) < 5_000_000:
            with open(path, encoding="utf-8-sig", errors="replace") as fh:
                data = json.load(fh)
            return isinstance(data, dict) and isinstance((data.get("target") or {}).get("scope"), dict)
    except (OSError, ValueError):
        return False
    return False


def _file_spans(text):
    """(path, span) for each scope export file named in a message (bare Windows or POSIX paths, quoted, or
    @mentions) that exists. Only the head of the message: attached file content is not the message."""
    out, seen = [], set()
    for m in _PATHS.finditer(text):
        raw = next(g for g in m.groups() if g)
        p = os.path.expanduser(raw.rstrip(".,;:!?)"))
        if p not in seen and os.path.isfile(p) and looks_like_scope_file(p):
            seen.add(p)
            out.append((p, m.span()))
    return out


def scope_files(text):
    """Scope export files named in a message that exist."""
    return [p for p, _ in _file_spans(str(text or "").split("\n\n[attached @", 1)[0])]


_SETUP_ASK = re.compile(r"\b(intake|in-take|import|ingest|load|set(?:ting)? ?up|move|moving|copy|put|bring)\b", re.I)
_SCOPE_WORD = re.compile(r"\bscopes?\b|\btargets?\b", re.I)
EXPORT_NAME = re.compile(r"^(?:scopes?_for_.+_at_\d{4}-.*\.csv|.+-\d{4}-\d{2}-\d{2}T[\d_]+Z?\.json)$", re.I)
RECENT_DAYS = 7


def recent_exports(dirs, days=RECENT_DAYS):
    """The newest program's scope exports (its CSV and/or Burp JSON) downloaded in the last `days` days, looked for
    at the top of each folder in `dirs`. One program only: the one whose export is newest."""
    found = []
    cutoff = time.time() - days * 86400
    for d in dirs:
        try:
            names = os.listdir(d)
        except OSError:
            continue
        for n in names:
            p = os.path.join(d, n)
            if EXPORT_NAME.match(n) and os.path.isfile(p) and os.path.getmtime(p) >= cutoff \
                    and looks_like_scope_file(p):
                found.append((os.path.getmtime(p), p))
    if not found:
        return []
    found.sort(reverse=True)
    handle = handle_from_files([found[0][1]])
    out, kinds = [], set()
    for _, p in found:
        kind = os.path.splitext(p)[1].lower()
        if handle_from_files([p]) == handle and kind not in kinds:
            kinds.add(kind)
            out.append(p)
    return out


def default_dirs(cwd=None):
    home = os.path.expanduser("~")
    return [d for d in (cwd or os.getcwd(), os.path.join(home, "Downloads"), os.path.join(home, "Desktop")) if d]


def request(text, dirs=None):
    """(files, hunt_after, rest of the message) when a message hands over scope files to intake, else None.
    'C:\\...\\scopes_for_x.csv C:\\...\\x.json please intake and begin hunting' -> (both files, True, ...).
    A message that names no file but asks to set up or move the scope ("set up the targets folder and move the scope
    there, then begin hunting", Windows drive 2026-12-11) takes the newest program's exports from the working
    folder, Downloads or Desktop."""
    head = str(text or "").split("\n\n[attached @", 1)[0]
    found = _file_spans(head)
    if not found:
        if len(head) > 600 or not (_SETUP_ASK.search(head) and _SCOPE_WORD.search(head)) or "?" in head:
            return None
        files = recent_exports(dirs if dirs is not None else default_dirs())
        if not files:
            return None
        rest = " ".join(head.split())
        return files, bool(_HUNT_WORDS.search(rest)) and not _NOT_YET.search(rest), rest
    rest = head
    for a, b in sorted((sp for _, sp in found), reverse=True):
        rest = rest[:a] + " " + rest[b:]
    rest = " ".join(rest.split())
    if rest and not _INTAKE_WORDS.search(rest):
        return None      # "what does this csv say?" asks about the file; it does not hand over a program
    hunt = bool(_HUNT_WORDS.search(rest)) and not _NOT_YET.search(rest)
    return [p for p, _ in found], hunt, rest
