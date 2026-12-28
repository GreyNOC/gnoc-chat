#!/usr/bin/env python3
"""gnoc_endpoint.py - endpoint hunts: an endpoint the OPERATOR names is its own scope.

A full bug-bounty program is not always what the user has. Sometimes the whole job is one endpoint -
"hunt https://api.acme.test/v1/users/42", a URL pasted out of a proxy history, a raw request the user is
allowed to test. Until now every tool refused it: http_request needs `program=<handle>` and
`targets/<handle>/SCOPE.txt`, so an endpoint with no program behind it was unreachable, and a bare
URL typed in the chat was answered with "no program named and none active".

This module turns the operator's own words into that missing scope, and nothing else:

    targets/endpoint-<host>/SCOPE.txt      =<host>          (the host itself; below it, one =<sub> row per
                                                            subdomain that recon found and adopt_subdomains kept)
    targets/endpoint-<host>/PROGRAM.md     who authorized it, when, and the line verbatim
    targets/endpoint-<host>/ENDPOINT.json  the profile: host, seed URL, path, consent, history

The engagement then flows through the gates that already exist - lib_scope, lib_policy, the bash
scope-gate hook, _send's capture/rate/header path - so an endpoint hunt is as captured, as rate
limited and as auditable as a program hunt. What it does NOT do is widen anything:

  * only the operator can mint one: the callers are the chat's own input handling (a line the user typed,
    /endpoint, /hunt-endpoint, `gnoc chat --endpoint`, `gnoc code --endpoint`). It is not a model
    tool, and SCOPE.txt/ENDPOINT.json stay in _GATE_OWNED, so the agent cannot write its own scope.
  * one host, and the subdomains of it that RECON finds (adopt_subdomains, 2026-12-14). `=host` means the host
    itself; a subdomain joins only as its own `=sub.host` row, only after recon saw it in the certificate logs or
    subfinder, and only past the same floor as the host plus two more: it must resolve, to a public address,
    under the engagement's own site (an alias of another party's host - a SaaS, a CDN, a hosting platform - is
    not theirs to authorize). A sibling or the parent ("hunt chat.acme.test", then api.acme.test)
    joins only when a public bug bounty program lists BOTH hosts as in scope (adopt_published, 2026-12-28): the
    program's own published scope is the authority, never the fact that a page mentioned the host. A line that says
    "exact host" or "no subdomains" keeps the engagement to the one host.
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
MAX_ADOPTED = 300       # subdomains recon may add to one engagement, in all
ADOPT_DNS_S = 20.0      # the whole DNS check of one recon's names; a name not answered by then is not added
# "hunt https://x exact host" / "only this host" / "no subdomains": the subdomains recon finds stay out
_EXACT_ORDER = re.compile(r"(?i)\b(exact(?:ly)?(?:\s+(?:host|this\s+host|that\s+host))?\s+only|exact\s+host|"
                          r"only\s+(?:this|that|the(?:\s+one)?)\s+host|no\s+sub-?domains?|"
                          r"(?:without|not|excluding)\s+(?:its\s+|the\s+)?sub-?domains?)\b")
HISTORY_MAX = 20        # consent lines kept per engagement
# The one-line answer to "do i have to approve each step?" when an endpoint hunt is minted (2026-12-16): reads and
# in-scope GET probes never ask, so name what does and how to turn the rest off. Kept in step with
# gnoc_core.approval.APPROVAL_HINT.
APPROVAL_HINT = ("reads and in-scope GET probes run on their own; writes, shell and non-GET ask "
                 "(/auto approves them for this session; /redteam runs with approvals off)")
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
# How people say "hunt it" (2026-12-14: "red team", "look for bugs on", "find vulnerabilities in", "start hunting" all
# fell through to a general turn, where a fresh install's model tried a HackerOne intake with no token and stopped).
_HUNTISH = (r"(?:auto[- ]?hunt(?:ing)?|live[- ]?hunt(?:ing)?|bug[- ]?hunt(?:ing)?|hunt(?:ing)?|red[- ]?team(?:ing)?|"
            r"(?:look|search|hunt)\s+for\s+(?:bugs|vulns?|vulnerabilit(?:y|ies)|security\s+(?:bugs|issues|holes))"
            r"\s+(?:on|in|at|against|across)|find\s+(?:bugs|vulns?|vulnerabilit(?:y|ies)|security\s+(?:bugs|issues|"
            r"holes))\s+(?:on|in|at|against|across))")
# _HUNTISH is read only where the line STARTS with the order (_ORDER, _ASK_ORDER, _LOOP_ORDER): anywhere in a line,
# "hunting season is over, see wiki.example.com" would mint a scope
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
# Natural lead-ins do not change the order: "hello, please hunt chat.example.com" is the same instruction
# as "hunt chat.example.com" (the 2026-12-14 transcript became a general chat turn because the bare host
# was only read after a line that STARTED with the verb). A question without a request verb still does not
# match: "what does chat.example.com return?" has no verb in _ORDER_VERBS.
_LEAD_IN = (r"(?:(?:hello|hi|hey|hiya|howdy|greetings|good\s+(?:morning|afternoon|evening)|"
            r"ok(?:ay)?|cool|nice|great|thanks?(?:\s+you)?|please|pls|kindly|go|yes|now|then|"
            r"can\s+you|could\s+you|would\s+you|will\s+you|i(?:'d| would)\s+like\s+you\s+to|"
            r"i\s+want\s+you\s+to|i\s+want\s+to|i(?:'d| would)\s+like\s+to|we\s+(?:want|need)\s+to|let'?s|"
            r"go\s+ahead\s+and|help\s+me|start|begin)[\s,.!;:\-]+)*")
_ORDER_VERBS = (r"(?:" + _HUNTISH + r"|auto[- ]?hunt|live[- ]?hunt|hunt|probe|fuzz|attack|pentest|pen-test|test|check|scan|"
                r"recon|look\s+at|go\s+after|poke|assess|try)")
_ORDER = re.compile(r"(?i)^\s*" + _LEAD_IN + _ORDER_VERBS + r"\b\s+(.+)$")
_LOOP_ORDER = re.compile(r"(?i)^\s*" + _LEAD_IN + r"(?:" + _HUNTISH + r"|auto[- ]?hunt|live[- ]?hunt|hunt)\b")
# A line that ends in "?" is an order only with a verb that can mean nothing but security testing. "can you check
# whether shop.example is down?" or "could you look at shop.example?" is a question about a site, and minting an
# authorized engagement from it would make a casual question the authorization (QAQC 2026-12-14).
_ASK_ORDER = re.compile(r"(?i)^\s*" + _LEAD_IN + r"(?:" + _HUNTISH + r"|auto[- ]?hunt|live[- ]?hunt|hunt|probe|fuzz|attack|pentest|"
                        r"pen-test|scan|recon|go\s+after)\b\s+(.+)$")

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


def _assets():
    """gnoc_assets - the non-host target parser/matcher (bucket, container, repo, app, IP/CIDR, asset).
    Imported lazily so an older public install without the module still mints host endpoints."""
    try:
        import gnoc_assets
        return gnoc_assets
    except Exception:  # noqa: BLE001 - no assets module: host-only behaviour stays
        return None


# Credentials in any scheme (s3://user:pw@bucket, https://user:pw@host) are refused before parsing.
_CRED_SCHEME = re.compile(r"(?i)^[a-z][a-z0-9+.-]*://[^/\s]*@")
# Scheme-prefixed asset targets that can appear in a typed order line.
_ASSET_SCHEME_TOKEN = re.compile(
    r"(?i)(?<![\w@.-])(?:(?:s3|gs|gcs|az|azure|docker|oci|git\+https?|git\+ssh)://[^\s<>'\"`)\]]+"
    r"|(?:bucket|container|image|docker|repo|git|app|android|ios|apple|package|ip|cidr|asset|other):"
    r"[^\s<>'\"`)\]]+)")
# Hosts that are platform infrastructure for one asset kind: a bare host endpoint on them is refused
# with the asset form to use instead (their subdomains/extras are not the operator's to widen).
_ASSET_ONLY_HOSTS = {"ghcr.io", "quay.io", "gcr.io", "public.ecr.aws", "registry.gitlab.com",
                     "docker.io", "index.docker.io", "registry-1.docker.io", "auth.docker.io"}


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
    # inet_aton numeric spellings (127.1, 0177.0.0.1, 0x7f000001, 2130706433, 0x7f.0.0.1) are NOT
    # ipaddress literals but libc resolves them to 127.0.0.1 / 0.0.0.0. They slipped past this floor
    # and could mint a loopback engagement that the internal-IP safety floor would then allow.
    legacy = _lib_scope.legacy_ipv4(h) if _lib_scope is not None else None
    if _lib_scope is None:
        import socket
        try:
            socket.inet_aton(h)
            legacy = h
        except OSError:
            legacy = None
    if legacy is not None:
        return (f"{h} is an IP literal in numeric form: an endpoint hunt names a host, and internal "
                f"addresses are never one")
    if "." not in h:
        return f"{h} is not a hostname (no dot)"
    if h.rsplit(".", 1)[-1] in _PUBLIC_SUFFIX_LOCAL:
        return f"{h} is a public suffix, not a host"
    if h in _ASSET_ONLY_HOSTS or h.endswith((".azurecr.io", ".gcr.io", ".pkg.dev")) \
            or re.search(r"\.dkr\.ecr\.[a-z0-9-]+\.amazonaws\.com$", h):
        return (f"{h} is a container registry host, not a web endpoint: name the image "
                f"(registry/repo[:tag|@digest]) instead")
    if h.endswith(".blob.core.windows.net"):
        return (f"{h} is an Azure Blob account host: name the container "
                f"(https://{h}/<container>) instead")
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
    """Every endpoint an operator line names, in order, de-duplicated by host+path or asset identity.

    A URL is taken anywhere in the line; a bare host only when the line is shaped as an order
    ("hunt acme.test/x"). Non-host assets (buckets, container images, source repos, app packages,
    IPs/CIDRs, named assets) are taken from their scheme/prefix or, in an order line, from a
    scheme-less asset reference ("hunt ghcr.io/org/app:tag", "hunt s3://bucket")."""
    out, seen = [], set()
    A = _assets()

    def add_asset(asset, url):
        if A is None:
            return
        key = "asset:" + A.key_identity(asset)
        if not key or key in seen:
            return
        seen.add(key)
        out.append({"host": A.display_host(asset) or A.label(asset), "url": url,
                    "path": "/", "asset": asset, "label": A.label(asset)})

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
        asset = A.parse_url(u) if A is not None else None
        if asset is not None:
            add_asset(asset, u)
        elif host:
            add(host, u, path)
    # scheme-prefixed asset tokens anywhere in the line: s3://, gs://, docker://, app:, ip: ...
    # HTTP URLs were handled above; strip them first so a path like /asset:123 is not read as an asset.
    if A is not None:
        _no_urls = _URL.sub(" ", text or "")
        for m in _ASSET_SCHEME_TOKEN.finditer(_no_urls):
            tok = m.group(0).rstrip(".,;:!?)")
            asset = A.parse_target(tok, allow_bare=False)
            if asset is not None:
                add_asset(asset, tok)
    if not out:
        probe = (text or "").strip()
        if probe.endswith("?"):
            probe = probe[:-1].rstrip()
        m = _ORDER.match(probe)
        if m:
            if A is not None:
                for tok in re.split(r"\s+", m.group(1)):
                    cand = tok.strip("<>\"'`,;()[]")
                    asset = A.parse_target(cand, allow_bare=True)
                    if asset is not None:
                        add_asset(asset, cand)
            for hm in _HOSTISH.finditer(m.group(1)):
                host = hm.group(1).lower()
                path = hm.group(2) or "/"
                if A is not None and A.parse_target(hm.group(0).rstrip(".,;:!?"), allow_bare=True) is not None:
                    continue    # already captured as an asset (bucket host, image ref, repo path)
                add(host, "https://" + host + path, path)
    return out[:limit]


def is_hunt_order(text: str) -> bool:
    """Is this typed line an order to work an endpoint (rather than a question or a mention)?

    Three shapes mint: a hunt verb plus an endpoint ("hunt https://host/path", "test this ... for
    IDOR"), a line shaped as an order with a bare host ("probe host/login"), and a raw request
    pasted out of a proxy (request line + Host header) - that paste IS the instruction, even with
    no verb in front of it.

    A natural lead-in ("hello, please hunt host") is part of the order, not a different sentence.
    A trailing question mark is still a question unless the line itself is an order ("can you hunt
    host?"), so "what does host return?" never mints scope.
    """
    line = (text or "").strip()
    if not line or line.startswith("/"):
        return False
    asked = line.endswith("?")
    probe = line[:-1].rstrip() if asked else line
    if _NEGATED.search(probe):
        return False
    if not endpoints(probe):
        return False
    if raw_request_endpoint(probe):
        return True
    if asked:
        return bool(_ASK_ORDER.match(probe))      # a polite question is an order only with a testing verb
    return bool(_HUNT_WORD.search(probe[:120]) or _ORDER.match(probe))


def wants_loop(text: str) -> bool:
    """A hunt ORDER runs the continuous loop, exactly as `hunt <program>` does; any other order
    mints the scope and leaves the turn interactive.

    Two shapes loop: a line that STARTS with hunt/live hunt/auto hunt, and a "set up a program from
    <url> ... hunt it" line - he asked for a program AND a hunt in one breath, and stopping after the
    setup would leave him to type /hunt. A plain "test this endpoint" still takes one turn.
    """
    line = (text or "").strip()
    if line.endswith("?"):
        line = line[:-1].rstrip()
    if is_promote_order(line) and re.search(r"(?i)\bhunt\b", line):
        return True
    if not _ORDER.match(line):
        return False
    return bool(_LOOP_ORDER.match(line))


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
    A = _assets()
    if A is not None:
        parts = line.split(None, 1)
        cand = parts[0].strip("<>\"'`,;()[]")
        goal_text = parts[1].strip() if len(parts) > 1 else ""
        asset = A.parse_target(cand, allow_bare=True)
        if asset is not None:
            # same goal rule as a host target: a sentence about the asset is not an order
            if len(goal_text.split()) > 12:
                return None
            if goal_text and not _GOAL_LEAD.match(goal_text):
                return None
            return {"host": A.display_host(asset) or A.label(asset), "url": cand, "path": "/",
                    "asset": asset, "label": A.label(asset)}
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
    `host` may also be a URL or an asset spec (bucket/container/repo URLs): an asset profile matches
    when its scoped asset covers that URL, so http_request with no program resolves it too.
    """
    ws = ws or WS
    raw = str(host or "").strip()
    h = extract_host(raw) if ("://" in raw or "/" in raw) else raw.lower().rstrip(".")
    if not h and not raw:
        return ""
    handle = _slug(h) if h else ""
    data = profile(handle, ws) if handle else None
    if data and not data.get("revoked") and h and str(data.get("host") or "").lower() == h:
        return handle
    for data in all_profiles(ws):
        if not data.get("revoked") and h and str(data.get("host") or "").lower() == h:
            return str(data.get("program") or "")
    for data in all_profiles(ws):
        # a subdomain recon added is that engagement's host too: a call that names no program resolves to it
        if not data.get("revoked") and h and h in adopted_hosts(data):
            return str(data.get("program") or "")
    A = _assets()
    if A is not None and raw:
        for data in all_profiles(ws):
            if data.get("revoked"):
                continue
            a = data.get("asset")
            if isinstance(a, dict) and (A.matches(a, raw) or (h and A.matches(a, h))):
                return str(data.get("program") or "")
    return ""


def resolve_handle(name: str, ws: str | None = None) -> str:
    """The real target handle `name` means: an existing handle, an endpoint host, or a unique prefix alias.

    A small lead passed program='endpoint' for endpoint-your-site.example (the 2026-12-14 transcript).
    This only ever resolves to an existing targets/<handle>/SCOPE.txt, and every caller still runs its URL
    through that handle's own scope gate, so it cannot widen scope. Two handles sharing the prefix stay
    ambiguous and return "" (the gate then names them).
    """
    ws = ws or WS
    n = str(name or "").strip()
    if not n:
        return ""
    try:
        tdir = os.path.join(ws, "targets")
        names = sorted(e for e in os.listdir(tdir) if not e.startswith(("_", "."))
                       and os.path.isfile(os.path.join(tdir, e, SCOPE)))
    except OSError:
        names = []
    if n in names:
        return n
    by_host = for_host(n, ws)
    if by_host:
        return by_host
    nl = n.lower()
    hits = [h for h in names if h.lower().startswith((nl + "-", nl + ".", nl + "_"))]
    return hits[0] if len(hits) == 1 else ""


def adopted_hosts(data: dict | None) -> list[str]:
    """The subdomains recon added to this engagement (none when it is kept to the one host or revoked)."""
    if not data or data.get("revoked") or data.get("subdomains") == "exact":
        return []
    return [str(r.get("host")).lower() for r in (data.get("adopted") or []) if isinstance(r, dict) and r.get("host")]


def adopts_subdomains(handle: str, ws: str | None = None) -> bool:
    """Does recon on this engagement add the subdomains it finds? Every endpoint-derived scope does, unless the
    line that made it asked for the exact host only."""
    data = profile(handle, ws)
    return bool(data) and not data.get("revoked") and data.get("subdomains") != "exact"


def _site(host: str) -> str:
    """The registrable-ish site of a host: the last two labels, three under a two-label public suffix."""
    parts = [p for p in (host or "").lower().rstrip(".").split(".") if p]
    n = 3 if len(parts) >= 3 and ".".join(parts[-2:]) in _PUBLIC_SUFFIX_LOCAL else 2
    return ".".join(parts[-n:])


def _dns(names, timeout: float = ADOPT_DNS_S) -> dict:
    """name -> (canonical name, [addresses]) for each name answered within `timeout` in all; a name that did not
    resolve maps to None, and one not answered in time is left out."""
    import concurrent.futures as cf
    import socket
    out: dict = {}
    if not names:
        return out

    def one(n):
        try:
            canon, _aliases, ips = socket.gethostbyname_ex(n)
            return n, (str(canon).lower().rstrip("."), list(ips))
        except (OSError, UnicodeError):
            return n, None
    pool = cf.ThreadPoolExecutor(max_workers=min(16, len(names)))
    try:
        futs = [pool.submit(one, n) for n in names]
        try:
            for f in cf.as_completed(futs, timeout=timeout):
                n, got = f.result()
                out[n] = got
        except cf.TimeoutError:
            pass
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    return out


def _public(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if getattr(a, "ipv4_mapped", None) is not None:
        a = a.ipv4_mapped
    return a.is_global


def adopt_subdomains(handle: str, names, ws: str | None = None, resolve=None, via: str = "recon",
                     timeout: float | None = None) -> dict:
    """Add to this engagement's scope the SUBDOMAINS of its host among `names` (what recon found, or a probe named).

    -> {"added": [...], "kept": n already in scope, "skipped": {name: why}, "reason": why nothing could be added}.
    Each name must be a subdomain of the engagement's own host (not a sibling, not the parent), pass the same
    floor the host passed (_host_floor), not be listed in NOSCOPE.txt, and resolve - within ADOPT_DNS_S (or
    `timeout` when given), to public addresses only, with any alias (CNAME) inside the engagement's own site: an
    alias of another party's host is a SaaS or hosting platform's machine, not something the operator can
    authorize. Each one is written as its own `=sub` row, so nothing below it comes along. Never for an intaken
    program (no profile), a revoked engagement, or one the operator kept to the exact host.
    resolve(names) -> _dns's shape; injected by tests. `via` records whether recon or a probe brought it in.
    """
    ws = ws or WS
    data = profile(handle, ws)
    if not data:
        return {"added": [], "kept": 0, "skipped": {}, "reason": f"{handle} is not an endpoint engagement"}
    if data.get("revoked"):
        return {"added": [], "kept": 0, "skipped": {}, "reason": f"{handle} was revoked"}
    if data.get("subdomains") == "exact":
        return {"added": [], "kept": 0, "skipped": {},
                "reason": f"{handle} was set up for the exact host only, so its subdomains stay out"}
    host = str(data.get("host") or "").lower()
    have = set(adopted_hosts(data))
    pdir = _profile_dir(handle, ws)
    noscope = os.path.join(pdir, NOSCOPE)
    skipped: dict = {}
    todo: list[str] = []
    seen: set = set()
    kept = 0
    for raw in names or ():
        n = str(raw or "").strip().lower().rstrip(".")
        if n.startswith("*."):
            n = n[2:]                       # a wildcard certificate names the zone, not a host: try the zone itself
        if not n or n == host or n in seen:
            continue
        seen.add(n)
        if n in have:
            kept += 1
            continue
        if not n.endswith("." + host) or not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?", n) \
                or ".." in n or any(len(lbl) > 63 for lbl in n.split(".")):
            if n.endswith("." + host):
                skipped[n] = "not a valid host name"
            continue                        # not below the host he named: never his to add, and not worth a line
        why = _host_floor(n)
        if why:
            skipped[n] = why
            continue
        if os.path.isfile(noscope):
            try:
                from bbtools import lib_scope as _ls
                if _ls.host_in_scope(n, noscope):
                    skipped[n] = "listed in NOSCOPE.txt"
                    continue
            except Exception:  # noqa: BLE001 - NOSCOPE cannot be read: add nothing rather than guess
                skipped[n] = "NOSCOPE.txt could not be checked"
                continue
        todo.append(n)
    room = MAX_ADOPTED - len(have)
    if len(todo) > room:
        for n in todo[max(room, 0):]:
            skipped[n] = f"this engagement already holds {MAX_ADOPTED} subdomains"
        todo = todo[:max(room, 0)]
    if todo:
        if resolve:
            answers = resolve(todo)
        elif timeout is not None:
            answers = _dns(todo, timeout)
        else:
            answers = _dns(todo)
    else:
        answers = {}
    site = _site(host)
    added = []
    for n in todo:
        if n not in answers:
            skipped[n] = "DNS did not answer in time"
            continue
        got = answers[n]
        if not got:
            skipped[n] = "does not resolve"
            continue
        canon, ips = got
        if not ips or not all(_public(ip) for ip in ips):
            skipped[n] = "resolves to an internal or non-public address"
            continue
        canon = str(canon or n).lower().rstrip(".")
        if canon != n and not (canon == site or canon.endswith("." + site)):
            skipped[n] = f"an alias of {canon}, another party's host"
            continue
        added.append(n)
    _save_adopted(handle, ws, data, added, via)
    return {"added": added, "kept": kept, "skipped": skipped, "reason": ""}


def _save_adopted(handle: str, ws: str, data: dict, added, via: str, published: dict | None = None) -> None:
    """Write the added hosts into SCOPE.txt and the profile (and the program that lists them, when one does)."""
    host, pdir = str(data.get("host") or "").lower(), _profile_dir(handle, ws)
    fresh = profile(handle, ws) or data        # re-read: another recon may have added rows meanwhile
    at = _now()
    if published:
        fresh["published"] = published
    # A recon that found no new subdomain still ran: the marker keeps an upgraded endpoint hunt from
    # forcing the RECON phase on every later turn (and lets the first recon after upgrade run once even
    # when an earlier version left recon files behind).
    fresh["recon_at"] = at
    if added:
        rows = [r for r in (fresh.get("adopted") or []) if isinstance(r, dict) and r.get("host")]
        known = {str(r["host"]).lower() for r in rows}
        rows += [{"host": n, "at": at, "via": via} for n in added if n not in known]
        fresh["adopted"] = rows[:MAX_ADOPTED]
        fresh["updated"] = at
        fresh.pop("program", None)
        consent = fresh.get("consent") or {}
        _atomic_write(os.path.join(pdir, SCOPE), _scope_txt(handle, host, str(fresh.get("seed") or ""),
                                                            str(consent.get("line") or ""),
                                                            str(consent.get("source") or "chat"),
                                                            adopted=fresh["adopted"]))
    fresh.pop("program", None)
    _atomic_write(os.path.join(pdir, META), json.dumps(fresh, indent=2, sort_keys=True) + "\n")


OPEN_HOURS = 24          # /noscope takes new hosts for a day; then the person confirms again


def scope_open(data: dict | None) -> bool:
    """Is /noscope on for this engagement: the person said, at a warning, that they are authorized beyond one host."""
    until = str(((data or {}).get("open") or {}).get("until") or "")
    return bool(until) and not (data or {}).get("revoked") and _utc(0) < until


def _utc(ahead: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + ahead))


def _open_note(data: dict) -> str:
    o = data["open"]
    return (f"\n/noscope: at {o.get('at')} the operator confirmed they are authorized to test beyond "
            f"`{data.get('host')}`.\nUntil {o.get('until')} each host a probe names is added to SCOPE.txt. As typed: "
            f"{o.get('line')}\n")


def open_scope(handle: str, line: str, ws: str | None = None) -> str:
    """Turn /noscope on ('' = done, else why not). Called only by the typed command, after the person said yes."""
    ws = ws or WS
    data = profile(handle, ws)
    if not data or data.get("revoked"):
        return f"{handle} is not a live endpoint hunt"
    if data.get("asset"):
        return "a bucket, image or repository hunt covers that one asset only"
    at, until = _utc(0), _utc(OPEN_HOURS * 3600)
    data["open"] = {"at": at, "until": until, "line": str(line or "").strip()[:300]}
    data["subdomains"] = "recon"
    data["updated"] = _now()
    data.pop("program", None)
    pdir = _profile_dir(handle, ws)
    _atomic_write(os.path.join(pdir, META), json.dumps(data, indent=2, sort_keys=True) + "\n")
    with open(os.path.join(pdir, PROGRAM), "a", encoding="utf-8", newline="\n") as fh:
        fh.write(_open_note(data))
    return ""


def close_scope(handle: str, ws: str | None = None) -> list[str] | None:
    """Turn /noscope off and take out the hosts it added. The hosts removed, or None when it was not on."""
    ws = ws or WS
    data = profile(handle, ws)
    if not data or not data.get("open"):
        return None
    rows = [r for r in (data.get("adopted") or []) if isinstance(r, dict) and r.get("host")]
    gone = [str(r["host"]) for r in rows if r.get("via") == "noscope"]
    data["adopted"] = [r for r in rows if r.get("via") != "noscope"]
    data.pop("open", None)
    data.pop("program", None)
    data["updated"] = _now()
    pdir, consent = _profile_dir(handle, ws), data.get("consent") or {}
    if not data.get("revoked"):
        _atomic_write(os.path.join(pdir, SCOPE), _scope_txt(
            handle, str(data.get("host") or ""), str(data.get("seed") or ""), str(consent.get("line") or ""),
            str(consent.get("source") or "chat"), adopted=data["adopted"]))
    _atomic_write(os.path.join(pdir, META), json.dumps(data, indent=2, sort_keys=True) + "\n")
    return gone


def excluded_by(host: str, ws: str | None = None) -> str:
    """The NOSCOPE.txt that rules this host out: any program or engagement set up here. '' when none does."""
    import glob
    from bbtools import lib_scope as _ls
    for f in sorted(glob.glob(os.path.join(glob.escape(ws or WS), "targets", "*", NOSCOPE))):
        if _ls.host_in_scope(host, f):
            return "targets/" + os.path.basename(os.path.dirname(f)) + "/" + NOSCOPE
    return ""


def adopt_published(handle: str, host: str, ws: str | None = None, resolve=None, fetch=None) -> dict:
    """Add ONE host that is not below the engagement's host, when a public program's published scope covers both, or
    while /noscope is on (the person vouched for more than the one host).

    A customer's hunt on one host of a program found its API on a sibling name and stopped as out of scope, though the
    program lists both (2026-12-28). The same floor, NOSCOPE and public-address checks as a subdomain; the alias rule
    does not apply, because here the program, or the person, named what is theirs. Never for an exact-host, revoked or asset engagement.
    """
    ws = ws or WS
    n = str(host or "").strip().lower().rstrip(".")
    out: dict = {"added": [], "kept": 0, "skipped": {}, "reason": ""}
    data = profile(handle, ws)
    if not data or data.get("asset") or not adopts_subdomains(handle, ws):
        return {**out, "reason": f"{handle} does not take other hosts"}
    if n in adopted_hosts(data):
        return {**out, "kept": 1}
    why = _host_floor(n)
    if not why and len(adopted_hosts(data)) >= MAX_ADOPTED:
        why = f"this engagement already holds {MAX_ADOPTED} hosts"
    if not why:
        try:
            ruled = excluded_by(n, ws)
            why = f"ruled out by {ruled}" if ruled else ""
        except Exception:  # noqa: BLE001 - NOSCOPE cannot be read: add nothing rather than guess
            why = "NOSCOPE.txt could not be checked"
    if why:
        return {**out, "skipped": {n: why}}
    vouched, prog = scope_open(data), None
    if not vouched:
        import gnoc_scope_import
        prog = gnoc_scope_import.program_covering(ws, [str(data.get("host") or ""), n], fetch)
    if not prog and not vouched:
        return {**out, "skipped": {n: f"no public program was found that lists both it and {data.get('host')}"}}
    got = (resolve([n]) if resolve else _dns([n], PROBE_ADOPT_DNS_S)).get(n)
    if not got or not got[1]:
        return {**out, "skipped": {n: "does not resolve"}}
    if not all(_public(ip) for ip in got[1]):
        return {**out, "skipped": {n: "resolves to an internal or non-public address"}}
    _save_adopted(handle, ws, data, [n], f"program:{prog['handle']}" if prog else "noscope", published=prog)
    return {**out, "added": [n], "program": prog}


# How long a probe-time adoption waits for DNS. A live request already waited on the human's turn; recon's
# 20 s bulk allowance would make an obvious subdomain feel like a hang, and a name that does not answer in
# this window stays refused (the gate is closed) until recon or another probe sees it.
PROBE_ADOPT_DNS_S = 4.0


def adopt_probe_host(handle: str, host: str, ws: str | None = None, resolve=None) -> dict:
    """Adopt ONE host into an endpoint engagement when it is a subdomain of the engagement's host.

    The same floor, NOSCOPE, public-DNS and same-site alias checks as recon (`adopt_subdomains`) run before
    anything is written; an exact-host engagement or an intaken program adds nothing. Any other host goes to
    adopt_published: in only when a public program lists it beside the engagement's host, or /noscope is on. Used by the probe gate so
    an obvious host (a redirect to www.<host>, the API named in the page) works on first use instead of reading as
    a scope problem. Returns adopt_subdomains' dict.
    """
    got = adopt_subdomains(handle, [host], ws=ws, resolve=resolve, via="probe", timeout=PROBE_ADOPT_DNS_S)
    if got["added"] or got["kept"] or got["reason"]:
        return got
    more = adopt_published(handle, host, ws, resolve=resolve)
    return got if got["skipped"] and not (more["added"] or more["kept"]) else more


def adopt_note(handle: str, names, ws: str | None = None, resolve=None) -> str:
    """adopt_subdomains, said in the lines a recon result carries."""
    got = adopt_subdomains(handle, names, ws, resolve=resolve)
    if got["reason"]:
        return f"scope: no subdomains added ({got['reason']})"
    data = profile(handle, ws) or {}
    host = data.get("host") or handle
    lines = []
    if got["added"]:
        lines.append(f"scope: {len(got['added'])} subdomain(s) of {host} found by recon are now in scope for "
                     f"{handle}: {', '.join(got['added'][:20])}" + (" ..." if len(got["added"]) > 20 else ""))
    elif not got["kept"]:
        lines.append(f"scope: recon found no new subdomain of {host} that could be added")
    if got["kept"]:
        lines.append(f"scope: {got['kept']} subdomain(s) found were already in scope")
    if got["skipped"]:
        lines.append(f"scope: {len(got['skipped'])} left out: " + "; ".join(
            f"{n} ({why})" for n, why in list(got["skipped"].items())[:10])
            + (" ..." if len(got["skipped"]) > 10 else "")
            + " - name one yourself (/endpoint https://<host>/) if it is yours to test")
    return "\n".join(lines)


def scope_hosts(handle: str, ws: str | None = None) -> list[str]:
    data = profile(handle, ws)
    return ([str(data.get("host") or "")] + adopted_hosts(data)) if data and data.get("host") else []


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
        if eng and not data.get("revoked") and h.endswith("." + eng) and h not in adopted_hosts(data):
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


def program_for_asset(asset: dict, ws: str | None = None) -> str:
    """An already-intaken (non-endpoint) program whose SCOPE.txt covers this asset, else ''."""
    ws = ws or WS
    A = _assets()
    if A is None or not isinstance(asset, dict):
        return ""
    h = str(asset.get("host") or "")
    if h:
        real = program_for_host(h, ws)
        if real:
            return real
    try:
        names = sorted(os.listdir(os.path.join(ws, "targets")))
    except OSError:
        return ""
    label = A.label(asset)
    for name in names:
        if is_endpoint_handle(name) or name.startswith("_"):
            continue
        scope = os.path.join(ws, "targets", name, SCOPE)
        if not os.path.isfile(scope):
            continue
        try:
            if _lib_scope is not None and _lib_scope.asset_in_scope(label, scope):
                return name
        except Exception:  # noqa: BLE001 - one unreadable program must not break the mint
            continue
    return ""


def _scope_txt_asset(handle: str, asset: dict, line: str, source: str) -> str:
    A = _assets()
    label = A.label(asset)
    kind = asset.get("kind") or "asset"
    rows = A.scope_rows(asset)
    out = (f"# {kind} hunt {handle} - minted from an operator instruction ({source})\n"
           f"# {_now()}: {str(line or '').strip()[:300]}\n"
           f"# this engagement covers ONLY {label} (one {kind} asset). The typed row below names it; the =host\n"
           f"# rows are that asset's own endpoints for the bash scope hook. No sibling bucket/image/repo/range,\n"
           f"# no provider console and no subdomain is in scope.\n")
    out += "".join(r + "\n" for r in rows)
    return out


def _program_md_asset(handle: str, asset: dict, line: str, source: str, as_program: bool = False) -> str:
    A = _assets()
    label = A.label(asset)
    kind = asset.get("kind") or "asset"
    what = "# asset-derived program" if as_program else f"# {kind} hunt"
    return (f"{what}: {label}\n\n"
            f"{'Program' if as_program else 'Engagement'}: `{handle}`\n"
            f"Authorized by: the operator, in {source}, {_now()}\n"
            f"Asset kind: {kind}\n"
            f"Seed: {asset.get('seed') or '(none - offline asset)'}\n\n"
            f"The instruction as typed (verbatim):\n\n"
            f"> {str(line or '').strip()[:2000]}\n\n"
            f"In scope: ONLY the {kind} `{label}`. A sibling bucket/image/repo/range and the provider console\n"
            f"are NOT in scope, and no subdomain is adopted for an asset. Every request still goes through the\n"
            f"normal gate, capture, rate and approval path.\n\n"
            f"How to hunt it: {A.hunt_hint(asset)}\n\n"
            f"Nothing is filed from here: this engagement has no bug bounty program behind it, so a confirmed bug\n"
            f"is written up for the operator by hand, not submitted to a platform.\n")


def _authorize_asset(A, asset: dict, raw: str, line: str, source: str, ws: str, handle: str,
                     as_program: bool) -> dict:
    """Mint (or refresh) the scope for ONE operator-named non-host asset (bucket, container image, repo,
    app package, IP/CIDR or named asset). One asset only: no sibling asset and no subdomain adoption."""
    host = A.display_host(asset) or A.label(asset)
    label = A.label(asset)
    why = A.floor(asset)
    if why:
        return {"ok": False, "reason": why, "host": host}
    real = program_for_asset(asset, ws)
    if real:
        return {"ok": True, "program": real, "host": host, "label": label, "seed": asset.get("seed") or "",
                "path": "/", "existing": True, "as_program": bool(as_program), "asset": asset,
                "asset_kind": asset.get("kind"), "reason": f"{label} is already in scope for {real}"}
    # Two spellings of one asset (s3://b and https://b.s3.us-east-1.amazonaws.com) must refresh ONE
    # engagement, not mint a second one for the same bucket/image/repo.
    key = A.key_identity(asset)
    existing_handle = ""
    for pdata in all_profiles(ws):
        pa = pdata.get("asset")
        if not pdata.get("revoked") and isinstance(pa, dict) and A.key_identity(pa) == key:
            existing_handle = str(pdata.get("program") or "")
            break
    base = A.handle_id(asset) or host
    if not handle and existing_handle and not as_program:
        handle = existing_handle
    h = _program_handle(base, handle) if as_program else (_slug(base) if not handle else handle)
    if not h:
        if as_program:
            return {"ok": False, "reason": args_handle_reason(handle)}
        return {"ok": False, "reason": f"{label} cannot be turned into a program handle"}
    pdir = _profile_dir(h, ws)
    old = profile(h, ws) or {}
    if old.get("revoked"):
        return {"ok": False, "reason": (f"{h} was revoked and stays revoked; name the asset in a fresh "
                                        f"engagement (gnoc endpoint add <target>) if it is authorized again")}
    old_asset = old.get("asset") if isinstance(old.get("asset"), dict) else None
    old_key = A.key_identity(old_asset) if old_asset else ""
    if old and old_key != A.key_identity(asset):
        return {"ok": False, "reason": (f"{h} already covers {old.get('label') or old.get('host')}; this asset "
                                        f"normalises to the same handle, so it cannot share that engagement - "
                                        f"revoke it first if you really mean to move it")}
    noscope = os.path.join(pdir, NOSCOPE)
    if os.path.isfile(noscope):
        try:
            hit = False
            if _lib_scope is not None:
                hit = (_lib_scope.url_in_scope(label, noscope)
                       or _lib_scope.url_in_scope(asset.get("seed") or label, noscope))
            if not hit:
                with open(noscope, encoding="utf-8", errors="replace") as fh:
                    hit = bool(re.search(r"(?i)(?<![\w.-])" + re.escape(label) + r"(?![\w.-])", fh.read()))
            if hit:
                return {"ok": False, "reason": f"{label} is listed OUT of scope in {noscope}"}
        except OSError:
            pass
    consent = {"source": source, "at": _now(), "line": str(line or raw).strip()[:2000],
               "sha256": hashlib.sha256(str(line or raw).encode("utf-8", "replace")).hexdigest()}
    history = list(old.get("history") or [])
    history.append({"at": consent["at"], "source": source, "seed": asset.get("seed") or label,
                    "line": consent["line"][:300]})
    data = {
        "kind": "endpoint", "handle": h, "host": host, "label": label,
        "seed": asset.get("seed") or "", "path": "/",
        "asset": asset, "asset_kind": asset.get("kind"),
        "created": old.get("created") or consent["at"], "updated": consent["at"],
        "consent": consent, "history": history[-HISTORY_MAX:], "revoked": "",
        "as_program": bool(as_program or old.get("as_program")),
        "subdomains": "exact", "adopted": [],
    }
    _atomic_write(os.path.join(pdir, SCOPE), _scope_txt_asset(h, asset, line or raw, source))
    _atomic_write(os.path.join(pdir, PROGRAM), _program_md_asset(h, asset, line or raw, source,
                                                                 as_program=as_program))
    _atomic_write(os.path.join(pdir, META), json.dumps(data, indent=2, sort_keys=True) + "\n")
    if as_program:
        for sub in PROGRAM_SUBDIRS:
            os.makedirs(os.path.join(pdir, sub), exist_ok=True)
    return {"ok": True, "program": h, "host": host, "label": label, "seed": data["seed"], "path": "/",
            "existing": bool(old), "as_program": bool(as_program), "asset": asset,
            "asset_kind": asset.get("kind"), "reason": ""}


def _scope_txt(handle: str, host: str, seed: str, line: str, source: str, adopted=()) -> str:
    rows = [r for r in (adopted or ()) if isinstance(r, dict) and r.get("host")]
    out = (f"# endpoint hunt {handle} - minted from an operator instruction ({source})\n"
           f"# {_now()}: {str(line or '').strip()[:300]}\n"
           f"# this engagement covers {host} itself and the subdomains of it listed below (each one found by\n"
           f"# recon or named by a probe, and checked: resolves publicly, under the same site, not another party's\n"
           f"# host, or listed beside {host} in a public program's own scope) and nothing else.\n"
           f"={host}\n")
    if rows:
        out += f"# {len(rows)} more host(s) adopted into this scope:\n"
        out += "".join(f"={r['host']}\n" for r in rows)
    return out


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
            f"In scope: `{host}`, and each subdomain of it that recon finds or a probe names (written to\n"
            f"SCOPE.txt as its own row, after the same safety floor: it resolves publicly, under the same site,\n"
            f"and is not another party's host). Another host (a sibling, the parent) joins only when a\n"
            f"public bug bounty program lists both it and `{host}` as in scope. Nothing else is in scope. Every\n"
            f"probe still goes through the normal gate, capture, rate and approval path (`http_request`,\n"
            f"`probe_matrix`, `sweep`, `browser`).\n\n"
            f"Nothing is filed from here: this engagement has no bug bounty program behind it, so a\n"
            f"confirmed bug is written up for the operator by hand, not submitted to a platform.\n")


def authorize(url_or_line: str, line: str = "", source: str = "chat", ws: str | None = None,
              handle: str = "", as_program: bool = False, own: bool = False) -> dict:
    """Mint (or refresh) the endpoint engagement for ONE operator-named endpoint.

    own=True (/noscope) mints it even when a program set up here covers the host, so that program's scope stays as is.

    handle/as_program are for the "set the endpoint up as a PROGRAM" path (promote()): the caller
    picks the handle (no `endpoint-` prefix), so the folder reads as an ordinary program to every
    picker, and the profile is marked as_program for the summary.

    Returns {"ok": True, "program": handle, "host": ..., "seed": ..., "existing": bool} or
    {"ok": False, "reason": ...}. Never writes anything for a refusal, and never widens a real
    program: a host that an intaken program already covers comes back as that program.
    """
    ws = ws or WS
    raw = str(url_or_line or "").strip()
    if raw and _CRED_SCHEME.match(raw):
        return {"ok": False, "reason": "the target carries credentials: a scope file never holds a secret"}
    A = _assets()
    if A is not None and raw:
        asset = A.parse_target(raw, allow_bare=True)
        if asset is not None:
            return _authorize_asset(A, asset, raw, line, source, ws, handle, as_program)
        why_asset = A.invalid_reason(raw)
        if why_asset:
            return {"ok": False, "reason": why_asset}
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

    real = "" if own else program_for_host(host, ws)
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
        # his latest line decides: "exact host" keeps it to the one host, any other order lets recon add subdomains
        "subdomains": "exact" if _EXACT_ORDER.search(consent["line"]) else "recon",
        "adopted": [] if _EXACT_ORDER.search(consent["line"]) else list(old.get("adopted") or [])[:MAX_ADOPTED],
    }
    if data["adopted"] and old.get("published"):
        data["published"] = old["published"]
    if old.get("open") and data["subdomains"] != "exact":
        data["open"] = old["open"]
    _atomic_write(os.path.join(pdir, SCOPE), _scope_txt(handle, host, seed, line or url_or_line, source,
                                                        adopted=data["adopted"]))
    _atomic_write(os.path.join(pdir, PROGRAM), _program_md(handle, host, seed, line or url_or_line, source,
                                                           as_program=as_program)
                  + (_open_note(data) if data.get("open") else ""))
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
    raw = str(url_or_line or "").strip()
    if raw and _CRED_SCHEME.match(raw):
        return {"ok": False, "reason": "the target carries credentials: a scope file never holds a secret"}
    A = _assets()
    if A is not None and raw:
        asset = A.parse_target(raw, allow_bare=True)
        if asset is not None:
            why_asset = A.floor(asset)
            host_a = A.display_host(asset) or A.label(asset)
            if why_asset:
                return {"ok": False, "reason": why_asset, "host": host_a}
            real_a = program_for_asset(asset, ws)
            if real_a:
                return {"ok": True, "program": real_a, "host": host_a, "label": A.label(asset),
                        "seed": asset.get("seed") or "", "existing": True, "as_program": True,
                        "asset": asset, "asset_kind": asset.get("kind"),
                        "reason": f"{A.label(asset)} is already in scope for {real_a}"}
            ha = _program_handle(A.handle_id(asset) or host_a, handle)
            if not ha:
                return {"ok": False, "reason": args_handle_reason(handle)}
            got_a = _authorize_asset(A, asset, raw, line or f"set up a program from {raw}", source, ws, ha, True)
            if got_a.get("ok"):
                got_a["as_program"] = True
            return got_a
        why_invalid = A.invalid_reason(raw)
        if why_invalid:
            return {"ok": False, "reason": why_invalid}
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
    asset = data.get("asset") if isinstance(data.get("asset"), dict) else None
    if asset:
        A = _assets()
        kind = asset.get("kind") or data.get("asset_kind") or "asset"
        label = data.get("label") or (A.label(asset) if A is not None else "") or data.get("host")
        prog = f"program made from a {kind}" if data.get("as_program") else f"{kind} hunt"
        hint = (A.hunt_hint(asset).split(". ")[0] + ".") if A is not None else "use the asset tool"
        lines = [
            f"{prog} {handle}",
            f"  asset: {label}  (one {kind} only - no sibling asset, no provider console, no subdomains)",
            f"  seed: {data.get('seed') or '(none - offline asset)'}",
            f"  authorized: {data.get('created')} from {(data.get('consent') or {}).get('source') or '?'}"
            f"  ({n} instruction(s) on record)",
            f"  profile: targets/{handle}/ (SCOPE.txt, PROGRAM.md, ENDPOINT.json"
            + (", recon/, poc/, evidence/, hunts/)" if data.get("as_program") else ")"),
            f"  hunt: {hint}",
        ]
        if data.get("revoked"):
            lines.append(f"  REVOKED: {data.get('revoked')} - no asset row passes the gate")
        lines.append("  pass " + f"program={handle!r} to the hunt tools; every request goes through the same "
                     "scope/rate/capture/approval path")
        lines.append("  no bug bounty program behind it: nothing is filed from here")
        lines.append("  approvals: " + APPROVAL_HINT)
        return "\n".join(lines)
    prog = "program made from an endpoint" if data.get("as_program") else "endpoint hunt"
    lines = [
        f"{prog} {handle}",
        f"  host: {data.get('host')}  " + (
            "(EXACT host only - kept to the one host, no subdomains, no other asset)"
            if data.get("subdomains") == "exact" else
            f"(+ {len(adopted_hosts(data))} more host(s) in scope; recon(domain='{data.get('host')}') or any probe "
            f"adds a subdomain that passes the floor)"),
        f"  seed: {data.get('seed')}",
        f"  authorized: {data.get('created')} from {(data.get('consent') or {}).get('source') or '?'}"
        f"  ({n} instruction(s) on record)",
        f"  profile: targets/{handle}/ (SCOPE.txt, PROGRAM.md, ENDPOINT.json"
        + (", recon/, poc/, evidence/, hunts/)" if data.get("as_program") else ")"),
    ]
    if data.get("open"):
        lines.append((f"  /noscope is ON until {data['open'].get('until')}: any host a probe names joins the scope"
                      if scope_open(data) else "  /noscope ended: hosts it added stay in, new ones do not join")
                     + "  (/noscope off removes them)")
    pub = data.get("published") or {}
    if pub.get("url"):
        lines.append(f"  published scope: {pub.get('name')} lists these hosts; its rules are at {pub['url']}")
    if data.get("revoked"):
        lines.append(f"  REVOKED: {data.get('revoked')} - no host passes the gate")
    lines.append("  probes go through http_request / probe_matrix / sweep / browser with "
                 f"program={handle!r}")
    lines.append("  no bug bounty program behind it: nothing is filed from here")
    lines.append("  approvals: " + APPROVAL_HINT)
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
            print(f"{got.get('label') or got['host']} is already in scope for {got['program']} - work it with "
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
            print(f"{got.get('label') or got['host']} is already in scope for {got['program']} - work it with "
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
