#!/usr/bin/env python3
"""gnoc_endpoint.py - endpoint hunts: an endpoint the OPERATOR names is its own scope.

A full bug-bounty program is not always what the user has. Sometimes the whole job is one endpoint -
"hunt https://api.acme.test/v1/users/42", a URL pasted out of a proxy history, a raw request the user is
allowed to test. Until now every tool refused it: http_request needs `program=<handle>` and
`targets/<handle>/SCOPE.txt`, so an endpoint with no program behind it was unreachable, and a bare
URL typed in the chat was answered with "no program named and none active".

This module turns the operator's own words into that missing scope, and nothing else:

    targets/endpoint-<host>/SCOPE.txt      =<host>          (EXACT host, no subdomain, no other asset)
    targets/endpoint-<host>/PROGRAM.md     who authorized it, when, and the line verbatim
    targets/endpoint-<host>/ENDPOINT.json  the profile: host, seed URL, path, consent, history

The engagement then flows through the gates that already exist - lib_scope, lib_policy, the bash
scope-gate hook, _send's capture/rate/header path - so an endpoint hunt is as captured, as rate
limited and as auditable as a program hunt. What it does NOT do is widen anything:

  * only the operator can mint one: the callers are the chat's own input handling (a line the user typed,
    /endpoint, /hunt-endpoint, `gnoc chat --endpoint`, `gnoc code --endpoint`). It is not a model
    tool, and SCOPE.txt/ENDPOINT.json stay in _GATE_OWNED, so the agent cannot write its own scope.
  * one exact host. `=host` means the host itself; subdomains are NOT in scope.
  * the safety floor is unchanged and checked here too: internal / private / loopback addresses,
    IP literals, third-party platform hosts, public suffixes, placeholder domains, credentials in
    the URL and NOSCOPE.txt rows are refused before any file is written.
  * a host that already belongs to an intaken program is not re-minted: the real program is
    returned, so the endpoint hunt can never shadow a program's own scope.

CLI: python3 scripts/gnoc_endpoint.py status|list|add <url>|revoke <handle>
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import sys
import tempfile
import time
from urllib.parse import urlsplit, urlunsplit

# The workspace root. GNOC_WORKSPACE is the switch the rest of gnoc reads (`gnoc` and gnoc_agent both honour
# it), so an alternate install must not have its engagements minted into the real tree; GNOC_WS stays for the
# older test harnesses. Callers inside the agent pass the facade's WS explicitly anyway.
WS = os.path.abspath(os.environ.get("GNOC_WORKSPACE") or os.environ.get("GNOC_WS")
                     or os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

PREFIX = "endpoint-"
META = "ENDPOINT.json"
SCOPE = "SCOPE.txt"
NOSCOPE = "NOSCOPE.txt"
PROGRAM = "PROGRAM.md"

MAX_URLS = 8            # one typed line never mints an unbounded arcade of engagements
HISTORY_MAX = 20        # consent lines kept per engagement
# the folders an intaken program has, so a program MADE FROM AN ENDPOINT behaves like one everywhere
# (recon writes here, the ledger and drafts live here, and the pickers/hunt phases expect them)
PROGRAM_SUBDIRS = ("recon", "poc", "evidence", "hunts")

# "set up a program from https://host/x": mint a real program (targets/<handle>/) out of the endpoint
_PROMOTE_ORDER = re.compile(r"(?i)\b(set\s*up|make|create|turn|promote|add)\b[^.\n]{0,40}\bprogram\b|"
                            r"\b(program|target)\b[^.\n]{0,20}\bfrom\b[^.\n]{0,40}https?://")
# "hunt https://x on auto": the operator asked for the loop WITHOUT approval prompts
_AUTO_ORDER = re.compile(r"(?i)\b(on\s+auto|auto[- ]?pilot|auto\s+mode|unattended|with\s+auto|auto[- ]?approve)\b")

# A line is an endpoint HUNT ORDER only when it both names an endpoint and says what to do with it.
# "what does https://x/y return?" is a question, "the docs live at https://x" is a sentence: neither
# mints scope. `gnoc chat --endpoint` / `/endpoint` bypass this and are explicit by construction.
_HUNT_WORD = re.compile(r"(?i)(?<![\w-])(auto[- ]?hunt|live[- ]?hunt|hunt|probe|probes|probing|fuzz|"
                        r"attack|pentest|pen-test|test|testing|check|scan|recon|look\s+at|go\s+after|"
                        r"poke|assess|try)(?![\w-])")
_NEGATED = re.compile(r"(?i)\b(don'?t|do\s+not|never|not\s+authori[sz]ed|unauthori[sz]ed|"
                      r"out[\s_-]*of[\s_-]*scope|not\s+in\s+scope|forbidden|no\s+testing)\b")

_URL = re.compile(r"https?://[^\s<>'\"`)\]]+", re.I)
# a bare host with an optional path: only accepted in an ORDER shape ("hunt acme.test/x"), never
# scraped out of prose, because "acme.test" in a sentence is a mention, not an instruction.
_HOSTISH = re.compile(r"(?<![\w@.-])((?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24})"
                      r"(?::\d{1,5})?(/[^\s'\"`<>)\]]*)?")
_ORDER = re.compile(r"(?i)^\s*(?:(?:ok(?:ay)?|cool|nice|great|thanks?|please|go|yes|now|then)[\s,.!;:-]+)*"
                    r"(?:auto[- ]?hunt|live[- ]?hunt|hunt|probe|fuzz|attack|pentest|pen-test|test|check|scan|"
                    r"recon|look\s+at|go\s+after|poke|assess|try)\b\s+(.+)$")

# A raw request pasted out of Burp / a proxy: the request line plus the Host header are enough.
_RAW_REQ = re.compile(r"(?m)^\s*(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(\S+)\s+HTTP/[\d.]+\s*$")
_HOST_HDR = re.compile(r"(?im)^\s*Host\s*:\s*([A-Za-z0-9][A-Za-z0-9.-]*)(?::\d{1,5})?\s*$")

_PLACEHOLDERS = {"example.com", "example.org", "example.net", "example.edu", "domain.com",
                 "yourdomain.com", "your-domain.com", "target.com", "acme.test",
                 "mycompany.com", "app.example.com", "website.com", "test.com", "foo.com", "bar.com"}
_INTERNAL_SUFFIX = (".localhost", ".local", ".internal", ".lan", ".home.arpa", ".in-addr.arpa")

_HANDLE_OK = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,80}$")


try:  # one scope parser for the whole workspace (host normalisation + the third-party platform list)
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from bbtools import lib_scope as _lib_scope  # noqa: E402
except Exception:  # noqa: BLE001 - a public install still mints; the floors below fall back to local copies
    _lib_scope = None


# ------------------------------------------------------------------ host / URL handling
def extract_host(url_or_host: str) -> str:
    """The host, through lib_scope when it is there (one normalisation for every gate)."""
    if _lib_scope is not None:
        return _lib_scope.extract_host(url_or_host or "")
    s = (url_or_host or "").strip()
    if re.search(r"[\s\x00-\x1f\x7f]", s):
        return ""
    if "://" not in s:
        s = s if s.startswith("//") else "//" + s
    try:
        netloc = urlsplit(s).netloc
    except ValueError:
        return ""
    if "@" in netloc:
        netloc = netloc.rsplit("@", 1)[1]
    h = netloc.split(":")[0].rstrip(".").lower()
    return h if re.fullmatch(r"[a-z0-9_.-]+", h) else ""


def _host_floor(host: str) -> str:
    """Why this host can never be an endpoint engagement ('' = it can). The safety floor, unchanged:
    it is checked BEFORE a file is written, so an engagement that exists is always a usable one."""
    h = (host or "").lower().rstrip(".")
    if not h:
        return "that is not a host (no hostname in the URL)"
    # local/ LAN names BEFORE the placeholder list: "localhost" is this machine, and saying
    # "placeholder" about it would send the operator looking for the wrong problem
    if h in ("localhost", "localhost.localdomain") or h.endswith(_INTERNAL_SUFFIX):
        return f"{h} is this machine or a local/LAN name, never an internet endpoint"
    if h in _PLACEHOLDERS or h.endswith(tuple("." + p for p in _PLACEHOLDERS if "." in p)):
        return f"{h} is a placeholder/documentation host, not a target"
    try:
        ip = ipaddress.ip_address(h.strip("[]"))
    except ValueError:
        ip = None
    if ip is not None:
        return f"{h} is an IP literal: an endpoint hunt names a host, and internal addresses are never one"
    if "." not in h:
        return f"{h} is not a hostname (no dot)"
    if h.rsplit(".", 1)[-1] in _PUBLIC_SUFFIX_LOCAL:
        return f"{h} is a public suffix, not a host"
    if _lib_scope is not None and _lib_scope.THIRD_PARTY.search(h):
        return (f"{h} is a third-party platform/infrastructure host (code hosting, CDN, the bounty "
                f"platform itself): it is never a target's asset")
    return ""


_PUBLIC_SUFFIX_LOCAL = {"app.example.com", "com.au", "com.co", "com.mx", "co.jp", "co.nz", "com.br", "co.in",
                        "com.sg", "com.hk", "co.za", "com.tr", "gov.uk", "org.uk", "net.au", "org.au",
                        "co.kr", "com.cn", "co.id", "com.ph", "com.my", "co.th", "com.tw", "ne.jp",
                        "or.jp"}


def _clean_url(raw: str) -> str:
    """A URL (or bare host[:port][/path]) as an absolute http(s) URL, without the decoration a paste
    carries (trailing punctuation, quotes)."""
    s = str(raw or "").strip().strip("<>\"'`,;")
    s = s.rstrip(").,;:!?")          # "https://x/y)." at the end of a sentence
    if not s:
        return ""
    if "://" not in s:
        s = "https://" + s.lstrip("/")
    return s


def _slug(host: str) -> str:
    """The engagement handle for a host: `endpoint-api.example.com`. A very long host is shortened
    with a digest suffix (the handle stays a valid `targets/` name and an obvious endpoint one)."""
    h = re.sub(r"[^a-z0-9.-]+", "-", (host or "").lower()).strip("-.")
    if not h:
        return ""
    handle = PREFIX + h
    if len(handle) > 80:
        handle = PREFIX + h[:60].rstrip("-.") + "-" + hashlib.sha1(h.encode("utf-8")).hexdigest()[:8]
    return handle if _HANDLE_OK.match(handle) else ""


def is_endpoint_handle(handle: str) -> bool:
    return bool(handle) and str(handle).startswith(PREFIX)


def _profile_dir(handle: str, ws: str) -> str:
    return os.path.join(ws, "targets", handle)


# ------------------------------------------------------------------ parsing the operator's line
def raw_request_endpoint(text: str) -> dict | None:
    """The endpoint of a pasted raw HTTP request (request line + Host header), or None."""
    m, h = _RAW_REQ.search(text or ""), _HOST_HDR.search(text or "")
    if not m or not h:
        return None
    host = h.group(1).lower().rstrip(".")
    path = m.group(2) if m.group(2).startswith("/") else "/" + m.group(2)
    return {"host": host, "url": "https://" + host + path, "path": path}


def endpoints(text: str, limit: int = MAX_URLS) -> list[dict]:
    """Every endpoint a line names, in order, de-duplicated by host+path. A URL is taken anywhere in
    the line; a bare host only when the line is shaped as an order ("hunt acme.test/x")."""
    out, seen = [], set()

    def add(host, url, path):
        host = (host or "").lower().rstrip(".")
        if not host or (host, path) in seen:
            return
        seen.add((host, path))
        out.append({"host": host, "url": url, "path": path})

    raw = raw_request_endpoint(text or "")
    if raw:
        add(raw["host"], raw["url"], raw["path"])
    for u in _URL.findall(text or ""):
        u = _clean_url(u)
        if not u:
            continue
        try:
            parts = urlsplit(u)
        except ValueError:
            continue
        host = extract_host(u)
        path = parts.path or "/"
        if host:
            add(host, u, path)
    if not out:
        m = _ORDER.match((text or "").strip())
        if m:
            for hm in _HOSTISH.finditer(m.group(1)):
                host = hm.group(1).lower()
                path = hm.group(2) or "/"
                add(host, "https://" + host + path, path)
    return out[:limit]


def is_hunt_order(text: str) -> bool:
    """Is this typed line an order to work an endpoint (rather than a question or a mention)?

    Three shapes mint: a hunt verb plus an endpoint ("hunt https://host/path", "test this ... for
    IDOR"), a line shaped as an order with a bare host ("probe host/login"), and a raw request
    pasted out of a proxy (request line + Host header) - that paste IS the instruction, even with
    no verb in front of it.
    """
    line = (text or "").strip()
    if not line or line.startswith("/") or "?" in line.rstrip()[-1:]:
        return False
    if _NEGATED.search(line):
        return False
    if not endpoints(line):
        return False
    if raw_request_endpoint(line):
        return True
    return bool(_HUNT_WORD.search(line[:120]) or _ORDER.match(line))


def wants_loop(text: str) -> bool:
    """A hunt ORDER runs the continuous loop, exactly as `hunt <program>` does; any other order
    mints the scope and leaves the turn interactive.

    Two shapes loop: a line that STARTS with hunt/live hunt/auto hunt, and a "set up a program from
    <url> ... hunt it" line - he asked for a program AND a hunt in one breath, and stopping after the
    setup would leave him to type /hunt. A plain "test this endpoint" still takes one turn.
    """
    line = (text or "").strip()
    if is_promote_order(line) and re.search(r"(?i)\bhunt\b", line):
        return True
    if not _ORDER.match(line):
        return False
    return bool(re.match(r"(?i)^\s*(?:(?:ok(?:ay)?|cool|nice|great|thanks?|please|go|yes|now|then)[\s,.!;:-]+)*"
                         r"(?:auto[- ]?hunt|live[- ]?hunt|hunt)\b", line))


def is_promote_order(text: str) -> bool:
    """'set up a program from https://host/x' / 'make https://host/x a program' -> True.

    He may want the endpoint to live as a real PROGRAM (targets/<handle>/, pickers, pay, recon dirs)
    rather than as a one-endpoint engagement. The line must name the endpoint; a bare "set up a
    program" (a platform handle, a folder of scope files) stays with the intake path.
    """
    line = str(text or "").strip()
    if not line or line.startswith("/"):
        return False
    if not endpoints(line):
        return False
    return bool(_PROMOTE_ORDER.search(line))


# a line that is ONLY a target (plus, at most, a short goal): point and shoot
_BARE_TARGET = re.compile(r"(?i)^\s*(?P<target>https?://\S+)\s*(?P<goal>.*)$")
# the same, written the way a shell user says it: "api.acme.test/v1/orders/7" (no scheme)
_BARE_HOST = re.compile(r"(?i)^\s*(?P<target>(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}"
                        r"(?::\d{1,5})?(?:/[^\s]*)?)\s*(?P<goal>.*)$")
# words that INTRODUCE a goal after a bare target ("https://x for the id parameter"); without one,
# a sentence like "api.acme.test is down" is a statement about a host, not an order to hunt it
_GOAL_LEAD = re.compile(r"(?i)^(for|focus|goal|check|test|hunt|probe|look|:|-|—|–)")


def bare_target(text: str) -> bool:
    """POINT AND SHOOT: the line is just the target - no verb at all.

    "https://api.acme.test/v1/orders/7" - or "api.acme.test/v1/orders/7" - is what a red team types
    when it means "go". A pasted raw request counts too. A question ("...?") and a negation do not,
    and neither does a long sentence that merely starts with a URL: the goal after the target is
    limited to a short phrase so a paragraph of prose is not silently turned into an order.
    """
    return _bare_endpoint(text) is not None


def _bare_endpoint(text: str) -> dict | None:
    """The endpoint of a bare-target line, or None (see bare_target)."""
    line = str(text or "").strip()
    if not line or line.startswith("/") or line.rstrip().endswith("?"):
        return None
    if _NEGATED.search(line):
        return None
    raw = raw_request_endpoint(line)
    if raw:
        return raw
    m = _BARE_TARGET.match(line) or _BARE_HOST.match(line)
    if not m:
        return None
    goal = m.group("goal").strip()
    if len(goal.split()) > 12:
        return None                     # a paragraph that happens to start with a host is prose
    if goal and not _GOAL_LEAD.match(goal):
        # "api.acme.test is down" is a STATEMENT about a host, not an order to hunt it: a bare
        # target with words after it only counts when the words are introduced as a goal
        return None
    url = _clean_url(m.group("target"))
    host = extract_host(url)
    if not host:
        return None
    try:
        path = urlsplit(url).path or "/"
    except ValueError:
        path = "/"
    return {"host": host.lower().rstrip("."), "url": url, "path": path}


def bare_endpoint(text: str) -> dict | None:
    """The endpoint a point-and-shoot line names, or None. Host-shaped lines are included."""
    return _bare_endpoint(text)


def asks_auto(text: str, bare_token: bool = False) -> bool:
    """'hunt https://x on auto' / '... unattended': the user asked for the hunt WITHOUT approval prompts.

    bare_token=True also accepts a trailing `auto` ("/hunt-endpoint https://x auto"), which is how the
    help spells the slash form. It is NOT on by default for a typed line, where "auto hunt" means the
    endless loop and nothing about approvals: turning skip-permissions on from that phrase would hand
    out a permission the operator did not ask for.
    """
    s = str(text or "")
    if _AUTO_ORDER.search(s):
        return True
    return bool(bare_token and re.search(r"(?i)(?:^|\s)auto\s*$", s))


# ------------------------------------------------------------------ writing / reading the engagement
def _atomic_write(path: str, text: str) -> None:
    """Private (0600 in a 0700 folder) and race-free (one tmp file per writer)."""
    d = os.path.dirname(path)
    os.makedirs(d, mode=0o700, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except OSError:
        pass
    fd, tmp = tempfile.mkstemp(dir=d, prefix="." + os.path.basename(path) + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def profile(handle: str, ws: str | None = None) -> dict | None:
    """The ENDPOINT.json of an endpoint-derived scope, or None for an ordinary program.

    Not every such profile is an `endpoint-<host>` engagement: promote() makes an ORDINARY program
    (targets/<handle>/) that still carries ENDPOINT.json, because its authorization is the operator's
    line and not a platform export. Both are read here; is_endpoint_handle() stays the test for the
    engagement namespace alone.
    """
    ws = ws or WS
    # str(None) is "None", which the handle regex ACCEPTS: profile(None) then crashed in os.path.join
    # (found 2026-12-13 by the "every command prints and never raises" gate, /endpoint with no program)
    handle = handle if isinstance(handle, str) else ""
    if not handle or not _HANDLE_OK.match(handle) or handle.startswith("_"):
        return None
    path = os.path.join(_profile_dir(handle, ws), META)
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or data.get("kind") != "endpoint":
        return None
    data["program"] = handle
    return data


def is_profile(handle: str, ws: str | None = None) -> bool:
    return profile(handle, ws) is not None


def for_host(host: str, ws: str | None = None) -> str:
    """The endpoint-derived scope whose EXACT host this is (and that still covers it), else ''.

    Checked by handle first (the common engagement), then by scanning the profiles: a promoted
    program's handle is HIS name for it ("acme-api"), so the slug alone cannot find it.
    """
    ws = ws or WS
    h = (host or "").lower().rstrip(".")
    if not h:
        return ""
    handle = _slug(h)
    data = profile(handle, ws) if handle else None
    if data and not data.get("revoked") and str(data.get("host") or "").lower() == h:
        return handle
    for data in all_profiles(ws):
        if not data.get("revoked") and str(data.get("host") or "").lower() == h:
            return str(data.get("program") or "")
    return ""


def scope_hosts(handle: str, ws: str | None = None) -> list[str]:
    data = profile(handle, ws)
    return [str(data.get("host") or "")] if data and data.get("host") else []


def near_miss(host: str, ws: str | None = None) -> tuple[str, str]:
    """(handle, engagement host) when `host` is a SUBDOMAIN of a live engagement, else ("", "").

    For the refusal message only - it never grants anything. Without it, probing www.api.acme.test
    while endpoint-api.acme.test is in scope said "no program named", which reads as a bug in the
    tool rather than "your engagement covers that host exactly".
    """
    ws = ws or WS
    h = (host or "").lower().rstrip(".")
    if not h:
        return "", ""
    for data in all_profiles(ws):
        eng = str(data.get("host") or "").lower()
        if eng and not data.get("revoked") and h.endswith("." + eng):
            return str(data.get("program") or ""), eng
    return "", ""


def program_for_host(host: str, ws: str | None = None) -> str:
    """An already-intaken program whose SCOPE.txt covers this host ('' when none does). Endpoint
    engagements are never returned here: this is for the real programs only."""
    ws = ws or WS
    h = (host or "").lower().rstrip(".")
    if not h:
        return ""
    try:
        names = sorted(os.listdir(os.path.join(ws, "targets")))
    except OSError:
        return ""
    for name in names:
        if is_endpoint_handle(name) or name.startswith("_"):
            continue
        scope = os.path.join(ws, "targets", name, SCOPE)
        if not os.path.isfile(scope):
            continue
        try:
            if _lib_scope is not None:
                if _lib_scope.host_in_scope(h, scope):
                    return name
            else:
                with open(scope, encoding="utf-8", errors="replace") as fh:
                    if re.search(r"(?i)(?<![\w.-])" + re.escape(h) + r"\b", fh.read()):
                        return name
        except Exception:  # noqa: BLE001 - one unreadable program must not break the mint
            continue
    return ""


def _scope_txt(handle: str, host: str, seed: str, line: str, source: str) -> str:
    return (f"# endpoint hunt {handle} - minted from an operator instruction ({source})\n"
            f"# {_now()}: {str(line or '').strip()[:300]}\n"
            f"# EXACT host only: this engagement covers {host} itself, not its subdomains and nothing else.\n"
            f"={host}\n")


def _program_md(handle: str, host: str, seed: str, line: str, source: str, as_program: bool = False) -> str:
    # No scanner-ban / agent-ban language here on purpose: this engagement was authorized by the
    # operator for his own testing, and lib_policy must read it as a normal, usable target.
    what = ("# endpoint-derived program" if as_program else "# endpoint hunt") 
    return (f"{what}: {host}\n\n"
            f"{'Program' if as_program else 'Engagement'}: `{handle}`\n"
            f"Authorized by: the operator, in {source}, {_now()}\n"
            f"Seed endpoint: {seed}\n\n"
            f"The instruction as typed (verbatim):\n\n"
            f"> {str(line or '').strip()[:2000]}\n\n"
            f"In scope: `{host}` only - one exact host. Subdomains of it are NOT in scope, and no other\n"
            f"asset of any kind is. Every probe still goes through the normal gate, capture, rate and\n"
            f"approval path (`http_request`, `probe_matrix`, `sweep`, `browser`).\n\n"
            f"Nothing is filed from here: this engagement has no bug bounty program behind it, so a\n"
            f"confirmed bug is written up for the operator by hand, not submitted to a platform.\n")


def authorize(url_or_line: str, line: str = "", source: str = "chat", ws: str | None = None,
              handle: str = "", as_program: bool = False) -> dict:
    """Mint (or refresh) the endpoint engagement for ONE operator-named endpoint.

    handle/as_program are for the "set the endpoint up as a PROGRAM" path (promote()): the caller
    picks the handle (no `endpoint-` prefix), so the folder reads as an ordinary program to every
    picker, and the profile is marked as_program for the summary.

    Returns {"ok": True, "program": handle, "host": ..., "seed": ..., "existing": bool} or
    {"ok": False, "reason": ...}. Never writes anything for a refusal, and never widens a real
    program: a host that an intaken program already covers comes back as that program.
    """
    ws = ws or WS
    seed = _clean_url(url_or_line)
    if not seed:
        return {"ok": False, "reason": "no endpoint given (usage: /endpoint https://host/path)"}
    try:
        parts = urlsplit(seed)
    except ValueError:
        return {"ok": False, "reason": f"{str(url_or_line)[:80]!r} is not a URL"}
    if parts.scheme.lower() not in ("http", "https"):
        return {"ok": False, "reason": f"{parts.scheme or 'that'} is not http(s): an endpoint hunt speaks HTTP"}
    if parts.username or parts.password:
        return {"ok": False, "reason": "the URL carries credentials: a scope file never holds a secret"}
    host = extract_host(seed)
    why = _host_floor(host)
    if why:
        return {"ok": False, "reason": why, "host": host}
    seed = urlunsplit((parts.scheme, parts.netloc, parts.path or "/", parts.query, parts.fragment))
    path = parts.path or "/"

    real = program_for_host(host, ws)
    if real:
        # The host is somebody's real program: use it, exactly as before. An endpoint engagement
        # must never shadow or widen a program's own scope file.
        return {"ok": True, "program": real, "host": host, "seed": seed, "existing": True,
                "reason": f"{host} is already in scope for {real}"}

    handle = _program_handle(host, handle) if as_program else (_slug(host) if not handle else handle)
    if not handle:
        if as_program:
            return {"ok": False, "reason": args_handle_reason(handle)}
        return {"ok": False, "reason": f"{host} cannot be turned into a program handle"}
    pdir = _profile_dir(handle, ws)
    old = profile(handle, ws) or {}
    if old.get("revoked"):
        return {"ok": False, "reason": (f"{handle} was revoked and stays revoked; name the endpoint in a "
                                        f"fresh engagement (gnoc endpoint add <url>) if it is authorized again")}
    if old and str(old.get("host") or "").lower() != host:
        # Two hosts can normalise to ONE handle (a "_" becomes "-"), and a profile is keyed by that
        # handle: writing SCOPE.txt here would silently RE-POINT an engagement that is already in use
        # from its host to this one. Refuse; each host needs its own engagement.
        return {"ok": False, "reason": (f"{handle} already covers {old.get('host')}; {host} normalises to the "
                                        f"same handle, so it cannot share that engagement - revoke it first if "
                                        f"you really mean to move it")}
    noscope = os.path.join(pdir, NOSCOPE)
    if os.path.isfile(noscope):
        try:
            with open(noscope, encoding="utf-8", errors="replace") as fh:
                if re.search(r"(?i)(?<![\w.-])" + re.escape(host) + r"\b", fh.read()):
                    return {"ok": False, "reason": f"{host} is listed OUT of scope in {noscope}"}
        except OSError:
            pass
    consent = {"source": source, "at": _now(), "line": str(line or url_or_line).strip()[:2000],
               "sha256": hashlib.sha256(str(line or url_or_line).encode("utf-8", "replace")).hexdigest()}
    history = list(old.get("history") or [])
    history.append({"at": consent["at"], "source": source, "seed": seed,
                    "line": consent["line"][:300]})
    data = {
        "kind": "endpoint", "handle": handle, "host": host, "seed": seed, "path": path,
        "created": old.get("created") or consent["at"], "updated": consent["at"],
        "consent": consent, "history": history[-HISTORY_MAX:], "revoked": "",
        "as_program": bool(as_program or old.get("as_program")),
    }
    _atomic_write(os.path.join(pdir, SCOPE), _scope_txt(handle, host, seed, line or url_or_line, source))
    _atomic_write(os.path.join(pdir, PROGRAM), _program_md(handle, host, seed, line or url_or_line, source,
                                                           as_program=as_program))
    _atomic_write(os.path.join(pdir, META), json.dumps(data, indent=2, sort_keys=True) + "\n")
    if as_program:
        # the folders an intaken program has, so recon/the ledger/drafts write where they expect to
        for sub in PROGRAM_SUBDIRS:
            os.makedirs(os.path.join(pdir, sub), exist_ok=True)
    return {"ok": True, "program": handle, "host": host, "seed": seed, "path": path,
            "existing": bool(old), "as_program": bool(as_program), "reason": ""}


def _program_handle(host: str, chosen: str = "") -> str:
    """The handle for a PROGRAM made from this endpoint: his name for it, else the host itself.

    A program handle may contain dots (`api.endpoint-hunt-demo.net` is legal and unambiguous), so there is no
    clever abbreviation to collide by accident. A name in the `endpoint-` namespace is refused: that
    prefix is the engagement namespace, and mixing them would let a program hide from the pickers.
    """
    h = re.sub(r"[^A-Za-z0-9_.-]+", "-", str(chosen or "")).strip("-.")
    if not h:
        h = (host or "").lower()
    if len(h) > 80:
        h = h[:60].rstrip("-.") + "-" + hashlib.sha1((host or h).encode("utf-8")).hexdigest()[:8]
    if not _HANDLE_OK.match(h) or h.startswith(PREFIX) or h.startswith("_"):
        return ""
    return h


def args_handle_reason(chosen: str = "") -> str:
    if chosen and str(chosen).startswith(PREFIX):
        return (f"{chosen!r} starts with {PREFIX!r}, the endpoint-engagement namespace: pick another name so "
                f"the program shows up with the others")
    return "cannot make a program handle from that endpoint (pass one: /endpoint program <url> <handle>)"


def promote(url_or_line: str, handle: str = "", line: str = "", ws: str | None = None,
            source: str = "chat") -> dict:
    """SET UP A PROGRAM FROM AN ENDPOINT: targets/<handle>/ with that exact host in scope.

    The result is an ordinary program to everything else - the pickers and `gnoc status` list it,
    hunt_brief/pay_check/rank_targets/the ledger read it, recon/poc/evidence/hunts exist, and the
    hunt loop treats it like an intaken one - except that its authorization is the operator's line
    (recorded verbatim), not a platform export, so nothing is filed from it.

    Never widens: the floor runs first (internal IP, third-party, placeholder, credentials), an
    intaken program that already covers the host is returned instead, and the scope row is `=host`.
    """
    ws = ws or WS
    seed = _clean_url(url_or_line)
    host = extract_host(seed)
    why = _host_floor(host)
    if why:
        return {"ok": False, "reason": why, "host": host}
    real = program_for_host(host, ws)
    if real:
        return {"ok": True, "program": real, "host": host, "seed": seed, "existing": True,
                "as_program": True, "reason": f"{host} is already in scope for {real}"}
    h = _program_handle(host, handle)
    if not h:
        return {"ok": False, "reason": args_handle_reason(handle)}
    got = authorize(seed, line=line or f"set up a program from {seed}", source=source, ws=ws,
                    handle=h, as_program=True)
    if got.get("ok"):
        got["as_program"] = True
    return got


def revoke(handle: str, ws: str | None = None, why: str = "") -> bool:
    """Take the scope away: an empty SCOPE.txt means no host passes the gate for this handle."""
    ws = ws or WS
    data = profile(handle, ws)
    if not data:
        return False
    pdir = _profile_dir(handle, ws)
    _atomic_write(os.path.join(pdir, SCOPE),
                  f"# {handle}: REVOKED ({why or 'revoked'}).\n"
                  f"# No host is in scope. Mint it again (gnoc endpoint add <url>) if it is authorized.\n")
    data.update(revoked=why or "revoked", revoked_at=_now())
    data.pop("program", None)
    _atomic_write(os.path.join(pdir, META), json.dumps(data, indent=2, sort_keys=True) + "\n")
    return True


def all_profiles(ws: str | None = None) -> list[dict]:
    ws = ws or WS
    out = []
    try:
        names = sorted(os.listdir(os.path.join(ws, "targets")))
    except OSError:
        return out
    for name in names:
        data = profile(name, ws)
        if data:
            out.append(data)
    return out


def summary(handle: str, ws: str | None = None) -> str:
    data = profile(handle, ws)
    if not data:
        return f"{handle}: not an endpoint engagement"
    n = len(data.get("history") or [])
    prog = "program made from an endpoint" if data.get("as_program") else "endpoint hunt"
    lines = [
        f"{prog} {handle}",
        f"  host: {data.get('host')}  (EXACT host only - no subdomains, no other asset)",
        f"  seed: {data.get('seed')}",
        f"  authorized: {data.get('created')} from {(data.get('consent') or {}).get('source') or '?'}"
        f"  ({n} instruction(s) on record)",
        f"  profile: targets/{handle}/ (SCOPE.txt, PROGRAM.md, ENDPOINT.json"
        + (", recon/, poc/, evidence/, hunts/)" if data.get("as_program") else ")"),
    ]
    if data.get("revoked"):
        lines.append(f"  REVOKED: {data.get('revoked')} - no host passes the gate")
    lines.append("  probes go through http_request / probe_matrix / sweep / browser with "
                 f"program={handle!r}")
    lines.append("  no bug bounty program behind it: nothing is filed from here")
    return "\n".join(lines)


def _main(argv: list[str]) -> int:
    action = (argv[0] if argv else "status").lower()
    rest = argv[1:]
    if action in ("status", "list"):
        rows = all_profiles()
        if not rows:
            print("  no endpoint hunts yet (gnoc endpoint add https://host/path)")
            return 0
        for row in rows:
            print(summary(row["program"]))
            print()
        return 0
    if action in ("add", "hunt", "new"):
        if not rest:
            print("usage: gnoc endpoint add <url>")
            return 2
        got = authorize(rest[0], line=" ".join(rest), source="cli")
        if not got.get("ok"):
            print(f"refused: {got.get('reason')}")
            return 1
        if is_profile(got["program"]):
            print(summary(got["program"]))
        else:
            # the host already belongs to an intaken program: say so instead of printing "not an
            # endpoint engagement" over a scope that is perfectly usable
            print(f"{got['host']} is already in scope for {got['program']} - work it with "
                  f"program={got['program']!r}; no endpoint engagement was made")
        return 0
    if action in ("program", "promote"):
        if not rest:
            print("usage: gnoc endpoint program <url> [handle]   (the handle defaults to the host)")
            return 2
        url = rest[0]
        handle = rest[1] if len(rest) > 1 else ""
        got = promote(url, handle, line=" ".join(rest), source="cli")
        if not got.get("ok"):
            print(f"refused: {got.get('reason')}")
            return 1
        if is_profile(got["program"]):
            print(summary(got["program"]))
            print(f"  it is a normal program now: gnoc chat then /hunt {got['program']}")
        else:
            print(f"{got['host']} is already in scope for {got['program']} - work it with "
                  f"program={got['program']!r}; no program was made")
        return 0
    if action in ("revoke", "rm", "remove"):
        if not rest:
            print("usage: gnoc endpoint revoke <handle>")
            return 2
        ok = revoke(rest[0], why=" ".join(rest[1:]) or "revoked by the operator")
        print(("revoked " + rest[0]) if ok else f"{rest[0]} is not an endpoint engagement")
        return 0 if ok else 1
    print("usage: gnoc_endpoint.py status|list|add <url>|program <url> [handle]|revoke <handle>")
    return 2


if __name__ == "__main__":
    raise SystemExit(_main(sys.argv[1:]))
