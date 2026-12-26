#!/usr/bin/env python3
"""lib_scope - one in-scope gate for every probe script.

Mirrors .claude/hooks/scope-gate.sh exactly (scope_inscope_hosts + host_in_scope)
so a script's in_scope() check and the live hook can never disagree. The retro
script-audit found ~160 ad-hoc scope parsers reimplementing this; import this instead.

    from bbtools.lib_scope import in_scope, extract_host
    if not in_scope(host, "targets/acme/SCOPE.txt"):
        print(f"OUT_OF_SCOPE {host}"); sys.exit(1)

ponytail: pure stdlib, no deps. The matching is security-relevant, so it carries a
demo() self-check (run `python3 lib_scope.py`) that fails loudly if the logic drifts.
"""
from __future__ import annotations
import ipaddress
import os
import re
from datetime import datetime, timezone
from urllib.parse import urlparse

WS_ROOT = (os.environ.get("GNOC_WORKSPACE") or os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

# Third-party platforms that appear in SCOPE.txt only so source code can be fetched (e.g. program-122 "Hosts
# needed to review them: github.com"). They are never the program's asset; no unattended caller may
# sweep them. Moved here from scripts/auto-hunt.py (2026-10-21) so every gate shares one copy.
THIRD_PARTY = re.compile(r"(^|\.)(github\.com|githubusercontent\.com|githubassets\.com|gitlab\.com|bitbucket\.org|"
                         r"npmjs\.(org|com)|pypi\.org|pythonhosted\.org|crates\.io|rubygems\.org|docker\.(io|com)|"
                         r"googleapis\.com|gstatic\.com|cloudfront\.net|amazonaws\.com|azureedge\.net|akamaihd\.net|"
                         r"cloudflare\.com|fastly\.net|jsdelivr\.net|unpkg\.com|hackerone\.com)$", re.I)

# Public suffixes / bare TLDs a scope entry must never be reduced to: matching a
# subdomain rule on these would fail-open every domain under the suffix. Mirror of
# the bash guard. Skipping them only removes ALLOW paths, so the failure is safe.
_PUBLIC_SUFFIX = {
    "app.example.com", "com.au", "com.co", "com.mx", "co.jp", "co.nz", "com.br", "co.in",
    "com.sg", "com.hk", "co.za", "com.tr", "gov.uk", "org.uk", "net.au", "org.au",
    "co.kr", "com.cn", "co.id", "com.ph", "com.my", "co.th", "com.tw", "ne.jp", "or.jp",
}

_OOS_RE = re.compile(
    r"^(out.?of.?scope|oos([^a-z0-9]|$)|exclud|ineligib|not\s+in\s+scope|do\s+not\s+test|forbidden|"
    r"not\s+eligible)",
    re.IGNORECASE,
)
_HOST_IN_LINE_RE = re.compile(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?\.[a-z]{2,}", re.IGNORECASE)
# a FILE NAME is not a host: the standard divider "# === OUT OF SCOPE (non-host asset types below; see PROGRAM.md) ==="
# read as an inline note naming a host, and every row after it was parsed as IN scope (QAQC r2: program-96, vandelay)
_FILE_NAME_RE = re.compile(r"\b[\w.-]+\.(md|txt|json|ya?ml|csv|pdf|html?|png|jpe?g|log|sh|py)\b", re.IGNORECASE)


def _names_a_host(line: str) -> bool:
    return bool(_HOST_IN_LINE_RE.search(_FILE_NAME_RE.sub(" ", line)))


def _strip_decor(s: str) -> str:
    """The text of a heading or note without its decoration: '#', '===', '**', '* ', '> ', '[ ]', ':'."""
    s = re.sub(r"^\s*#+\s*", "", s)
    s = re.sub(r"^[-=\s]+", "", s)
    s = re.sub(r"^(?:[>*\[\s]|\*\*)+", "", s)   # > quote, * bullet, ** bold, [ heading ]
    return s


# Typed asset rows (2026-12-18): these name a non-host asset and are read by parse_scope_assets() /
# asset_in_scope(), never as a hostname. A CI/CD row like `APPLE_STORE_APP_ID com.foo.bar` used to
# become the exact "host" "=com.foo.bar"; `SOURCE_CODE https://github.com/o/r` became "=github.com".
# `OTHER` is deliberately NOT here: an OTHER-typed URL can legitimately be a host (gnoc_scope_import's
# host_like() treats it as one), so it keeps the old host-token behaviour.
_ASSET_ROW_TYPES = frozenset({
    "BUCKET", "S3", "GCS", "AZURE_BLOB", "STORAGE", "OBJECT_STORAGE",
    "CONTAINER", "IMAGE", "DOCKER_IMAGE", "OCI_IMAGE",
    "REPO", "REPOSITORY", "SOURCE_CODE",
    "APP", "APPLE_STORE_APP_ID", "GOOGLE_PLAY_APP_ID",
    "CIDR", "ASSET",
})


def _iter_scope_rows(scope_file: str):
    """(asset_type_or_empty, identifier, cleaned_line) for every row BEFORE the OOS divider.
    The divider rule is the same one parse_scope uses; a comment/blank line is skipped."""
    try:
        with open(scope_file, encoding="utf-8", errors="replace") as fh:
            lines = fh.read().splitlines()
    except OSError:
        return
    for raw in lines:
        is_comment = bool(re.match(r"^\s*#", raw))
        line = _strip_decor(raw)
        if _OOS_RE.match(line):
            if _names_a_host(line):
                continue
            break
        if is_comment or not raw.strip():
            continue
        cleaned = re.sub(r"\s*#.*$", "", raw).strip()
        if not cleaned:
            continue
        toks = re.split(r"\s+", cleaned)
        if len(toks) > 1 and re.fullmatch(r"[A-Z][A-Z0-9_]*", toks[0]):
            yield toks[0], toks[1], cleaned
        else:
            yield "", toks[0], cleaned


def parse_scope(scope_file: str) -> list[str]:
    """In-scope host tokens: first token of each non-comment, non-blank line BEFORE
    the first genuine OUT-OF-SCOPE section divider (an OOS phrase line that does not
    itself name a host). Mirrors scope_inscope_hosts()."""
    out: list[str] = []
    try:
        with open(scope_file, encoding="utf-8", errors="replace") as fh:
            lines = fh.read().splitlines()
    except OSError:
        return out
    for raw in lines:
        is_comment = bool(re.match(r"^\s*#", raw))
        line = _strip_decor(raw)
        if _OOS_RE.match(line):
            if _names_a_host(line):
                continue  # inline OOS note that references a host -> not a divider
            break         # genuine divider -> ignore everything to EOF
        if is_comment or not raw.strip():
            continue
        cleaned = re.sub(r"\s*#.*$", "", raw).strip()
        if not cleaned:
            continue
        toks = re.split(r"\s+", cleaned)
        tok = toks[0]
        # H1 TABULAR FORMAT (fix 2026-10-02). Platform scope exports prefix each line with
        # the asset TYPE: "WILDCARD  *.foo.com\t[bounty; max=critical; added_16d_ago]".
        # Taking toks[0] yielded the keyword ("WILDCARD"), which has no dot and is refused
        # downstream, so EVERY host on a tabular scope file came back out-of-scope - the
        # python gate returned False for in-scope hosts and the bash hook blocked them.
        # An all-caps token with no dot can never be a hostname, so if toks[0] looks like an
        # asset-type keyword, the asset is the NEXT token. Enumerating no type list keeps this
        # correct for asset types the platforms add later.
        if len(toks) > 1 and re.fullmatch(r"[A-Z][A-Z0-9_]*", tok):
            atype, tok = tok, toks[1]
            # Typed non-host assets are matched by asset_in_scope(), never as a hostname.
            if atype in _ASSET_ROW_TYPES:
                continue
            if "://" in tok or "/" in tok:      # a URL-form asset -> reduce to its host
                tok = extract_host(tok) or tok
            # ASSET TYPE CARRIES THE SEMANTICS. Only WILDCARD authorises subdomains. A bare
            # domain on a URL/DOMAIN/API/IP row is EXACT-ONLY on HackerOne - treating it as an
            # apex would silently widen scope to every subdomain (caught by a regression test:
            # a URL-typed "furycloud.io" wrongly made "ci.furycloud.io" in-scope, and a worker
            # had correctly gate-refused exactly that host). Mark it exact-only with "=".
            if atype != "WILDCARD" and not tok.startswith("*"):
                tok = "=" + tok
        out.append(tok)
    return out


def host_in_scope(host: str, scope_file: str) -> bool:
    """True if host matches an in-scope entry. Mirrors host_in_scope():
    exact, subdomain (.suffix), wildcard-suffix (*foo.com), '=' exact-only marker;
    refuses bare-TLD / public-suffix-only entries."""
    if not host:
        return False
    lh = host.lower().strip().rstrip(".")
    for e in parse_scope(scope_file):
        e = e.lower().strip()
        if not e:
            continue
        exact_only = e.startswith("=")
        if exact_only:
            e = e[1:]
        ne = re.sub(r"^\*\.", "", e)
        ne = re.sub(r"^\*", "", ne)
        if not ne:
            continue
        if ne in _PUBLIC_SUFFIX:
            continue
        if "." not in ne:        # single label (bare TLD like "com"): refuse
            continue
        if lh == ne:
            return True
        if exact_only:
            continue
        if lh.endswith("." + ne):
            return True
        # WILDCARD FORM MATTERS (2026-09-30). Previously ANY '*' entry got a bare,
        # non-dot-bounded suffix match, so '*.target.example' also matched
        # 'eviltarget.example' / 'nottarget.example' - a DIFFERENT registrable domain,
        # possibly a third party's. '*.foo.com' is the most common scope line on every
        # platform, so that silently widened scope off-program. It is now dot-bounded
        # (handled by the lh == ne and lh.endswith("." + ne) cases above).
        # A bare '*foo.com' (no dot) keeps the loose suffix match: that form is a
        # deliberate glob for programs that write scope that way. Mirrors scope-gate.sh.
        if e.startswith("*") and not e.startswith("*.") and lh.endswith(ne):
            return True
    return False


def extract_host(url_or_host: str) -> str:
    """Best-effort host from a URL, host:port, or bare host."""
    s = (url_or_host or "").strip()
    # urlsplit SILENTLY DELETES \n, \r and \t from a URL (WHATWG), so "evil.test\nsub.good.example" became the
    # single host "evil.testsub.good.example" and matched a *.good.example row - while httpx, fed the same raw
    # string on stdin, read it as TWO lines and probed evil.test out of scope. Any embedded whitespace or
    # control byte means this is not one host: refuse it rather than guess which reader is right.
    if re.search(r"[\s\x00-\x1f\x7f]", s):
        return ""
    # a BARE IPv6 literal ("::1", "fe80::1%eth0") has no brackets: without this it became "" (no-host), and a
    # host already extracted once by a caller came back empty on the second pass.
    if "://" not in s and "/" not in s and s.count(":") >= 2 and not s.startswith("["):
        return _ipv6(s)
    if "://" not in s:
        # a protocol-relative URL is already two slashes; prefixing it again made the host vanish
        s = s if s.startswith("//") else "//" + s
    # urlparse RAISES ValueError on a bracketed non-IP ("[evil.test]") since Python 3.11; a raise inside a
    # mitmproxy hook let the flow CONTINUE (fail open, fix3 2026-10-23). A malformed host is "" (never matches).
    try:
        netloc = urlparse(s).netloc or ""
    except ValueError:
        return ""
    if "@" in netloc:
        netloc = netloc.rsplit("@", 1)[1]
    if netloc.startswith("["):              # IPv6 literal
        host, sep, rest = netloc[1:].partition("]")
        if not sep or (rest and not re.fullmatch(r":\d{0,5}", rest)):
            return ""
        return _ipv6(host)
    if "[" in netloc or "]" in netloc:
        return ""
    host = netloc.split(":", 1)[0].rstrip(".").lower()
    # a host is letters, digits, dots and hyphens, nothing else: "evil.test\nsub.good.example" once matched the
    # in-scope suffix after the newline, and a space / tab / CR did the same. Anything else is NOT a host,
    # and an empty host never matches a scope row.
    return host if re.fullmatch(r"[a-z0-9_.-]+", host) else ""


def _ipv6(h: str) -> str:
    """Compressed lowercase IPv6 (zone id dropped, %25 or %), or "" when it is not one."""
    h = re.split(r"%(25)?", h, maxsplit=1)[0]
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return ""
    return ip.compressed if ip.version == 6 else ""


def _assets_mod():
    """gnoc_assets, from the same scripts/ tree (a standalone bbtools caller may not have it on sys.path)."""
    try:
        import gnoc_assets
        return gnoc_assets
    except ImportError:
        pass
    import os
    import sys
    parent = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if parent not in sys.path:
        sys.path.insert(0, parent)
    try:
        import gnoc_assets
        return gnoc_assets
    except ImportError:
        return None


_ROW_TO_KIND = {
    "BUCKET": "bucket", "S3": "bucket", "GCS": "bucket", "AZURE_BLOB": "bucket",
    "STORAGE": "bucket", "OBJECT_STORAGE": "bucket",
    "CONTAINER": "container", "IMAGE": "container", "DOCKER_IMAGE": "container", "OCI_IMAGE": "container",
    "REPO": "repo", "REPOSITORY": "repo",
    "APP": "app", "APPLE_STORE_APP_ID": "apple", "GOOGLE_PLAY_APP_ID": "android",
    "CIDR": "cidr", "ASSET": "other",
}


def _asset_from_row(A, atype: str, ident: str):
    """The asset a SCOPE.txt row names, or None. Typed rows are parsed by their own type; an untyped
    or URL-typed row is parsed only if its identifier is a recognised bucket/repo/registry URL."""
    ident = str(ident or "").strip()
    if not ident:
        return None
    kind = _ROW_TO_KIND.get(atype)
    if kind == "bucket":
        a = A.from_any(ident, allow_bare=False)
        if a is None and "://" not in ident and "/" not in ident:
            a = A.parse_target("s3://" + ident, allow_bare=False)
        return a if a and a.get("kind") == "bucket" else None
    if kind == "container":
        a = A.from_any(ident, allow_bare=False)
        if a is None:
            a = A.parse_target("docker:" + ident, allow_bare=False)
        return a if a and a.get("kind") == "container" else None
    if kind == "repo":
        a = A.from_any(ident, allow_bare=False)
        if a is None:
            a = A.parse_target("repo:" + ident, allow_bare=False)
        return a if a and a.get("kind") == "repo" else None
    if kind == "app":
        return A.parse_target("app:" + ident, allow_bare=False)
    if kind == "apple":
        return A.parse_target("ios:" + ident, allow_bare=False)
    if kind == "android":
        return A.parse_target("android:" + ident, allow_bare=False)
    if kind == "cidr":
        return A.parse_target("cidr:" + ident, allow_bare=False)
    if kind == "other" or atype == "SOURCE_CODE":
        a = A.from_any(ident, allow_bare=False)
        if a is not None and a.get("kind") == "repo":
            return a
        return A.parse_target("asset:" + ident, allow_bare=False)
    # URL / DOMAIN / WILDCARD / API / IP_ADDRESS / OTHER / no type: only a recognised asset URL counts
    return A.from_any(ident, allow_bare=False)


def parse_scope_assets(scope_file: str) -> list[dict]:
    """Every non-host asset a SCOPE.txt declares before the OUT-OF-SCOPE divider, in file order.

    Typed rows (`BUCKET s3://b`, `CONTAINER ghcr.io/o/a:tag`, `REPO host/o/r`, `APP id`,
    `CIDR a.b.c.d/n`, `ASSET name`, and the platform's APPLE_STORE_APP_ID / GOOGLE_PLAY_APP_ID /
    SOURCE_CODE) and URL rows that name a bucket/repo/registry API URL are included. A row that
    floors as an internal/private address is left out: it can never authorise anything."""
    A = _assets_mod()
    if A is None:
        return []
    out, seen = [], set()
    for atype, ident, _cleaned in _iter_scope_rows(scope_file):
        try:
            a = _asset_from_row(A, atype, ident)
        except Exception:  # noqa: BLE001 - one malformed row never breaks the gate
            a = None
        if not a:
            continue
        if A.floor(a):
            continue
        key = A.key_identity(a)
        if key and key not in seen:
            seen.add(key)
            out.append(a)
    return out


def asset_in_scope(query, scope_file: str) -> bool:
    """True when a URL/spec/host is covered by an explicit non-host asset row (bucket, container image
    repo, source repo, app, IP/CIDR, named asset) in scope_file. The third-party floor is intentionally
    bypassed ONLY for an asset the scope names: one bucket row never opens another bucket."""
    A = _assets_mod()
    if A is None:
        return False
    for a in parse_scope_assets(scope_file):
        try:
            if A.matches(a, query):
                return True
        except Exception:  # noqa: BLE001 - a malformed query matches nothing
            continue
    return False


def url_in_scope(url_or_host: str, scope_file: str) -> bool:
    """The URL-aware public gate: hostname rows (host_in_scope) OR an explicit asset row."""
    s = str(url_or_host or "").strip()
    if not s:
        return False
    bare = s.strip("[]").rstrip(".").lower()
    try:
        ipaddress.ip_address(bare)          # a bare IPv6 literal: extract_host would cut it at the first ':'
        h = bare
    except ValueError:
        # host:port, host?query and host#frag reach here too: comparing them raw matched no row, so a NOSCOPE
        # host spelled payments.acme.test:443 passed program_allows (QAQC 2026-12-20)
        h = extract_host(s) if any(c in s for c in ":/?#@") else bare
    if h and host_in_scope(h, scope_file):
        return True
    return asset_in_scope(s, scope_file)


def in_scope(host_or_url: str, scope_file: str) -> bool:
    """Public entry: accepts a bare host, a URL, or an asset spec."""
    return url_in_scope(host_or_url, scope_file)



def _inet_aton_part(part):
    """One dot-separated part of an inet_aton spelling as an int, or None. Leading zeros are free (libc and curl
    take 00000000000000000177 as octal 0177); only the significant digits are bounded, which also keeps a
    huge string from reaching int(). The old 16-character cap made 00000000000000000177.0.0.1 a hostname."""
    p = str(part or "").lower()
    if p.startswith("0x"):
        digits, base, ok = p[2:], 16, "0123456789abcdef"
        if not digits:
            return None
    elif len(p) > 1 and p.startswith("0"):
        digits, base, ok = p[1:], 8, "01234567"
    else:
        digits, base, ok = p, 10, "0123456789"
    if not digits or any(c not in ok for c in digits):
        return None
    digits = digits.lstrip("0") or "0"
    if len(digits) > 11:                    # more than 0xFFFFFFFF in any base: libc refuses it too
        return None
    return int(digits, base)


def legacy_ipv4(host: str):
    """The IPv4Address an inet_aton-style numeric spelling denotes, or None.

    libc's getaddrinfo (and therefore curl, httpx and the rest) still accepts numeric IPv4 spellings
    that `ipaddress.ip_address` rejects: 127.1, 0177.0.0.1, 0x7f000001, 2130706433, 0x7f.0.0.1,
    127.000.000.001 and 0 all reach 127.0.0.1 / 0.0.0.0 on Linux. A gate that only asks ipaddress
    treats those as ordinary hostnames, so the internal-IP floor (and the leg "never lifts it" rule)
    did not apply to them. Returns None for anything containing a non-numeric part or IPv6.
    """
    if not host or ":" in str(host):
        return None
    parts = str(host).strip("[]").rstrip(".").split(".")
    if not (1 <= len(parts) <= 4):
        return None
    nums = []
    for part in parts:
        val = _inet_aton_part(part)
        if val is None:
            return None
        nums.append(val)
    if len(nums) == 1:
        if nums[0] > 0xFFFFFFFF:
            return None
        value = nums[0]
    elif len(nums) == 2:
        if nums[0] > 0xFF or nums[1] > 0xFFFFFF:
            return None
        value = (nums[0] << 24) | nums[1]
    elif len(nums) == 3:
        if nums[0] > 0xFF or nums[1] > 0xFF or nums[2] > 0xFFFF:
            return None
        value = (nums[0] << 24) | (nums[1] << 16) | nums[2]
    else:
        if any(n > 0xFF for n in nums):
            return None
        value = (nums[0] << 24) | (nums[1] << 16) | (nums[2] << 8) | nums[3]
    try:
        return ipaddress.IPv4Address(value)
    except ValueError:
        return None


def _hosts_loopback_name(h):
    """A NAME that reaches this machine without DNS: this machine's hostname (Debian maps it to 127.0.1.1) or a
    hosts-file name on a loopback address (ip6-localhost, ip6-loopback). curl reached gnoc code's port through
    each of them while the guard read them as ordinary hostnames (QAQC 2026-12-20)."""
    import socket
    h = str(h or "").strip().rstrip(".").lower()
    if not h:
        return False
    try:
        if h == socket.gethostname().lower():
            return True
    except OSError:
        pass
    try:
        with open("/etc/hosts", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                cols = line.split("#", 1)[0].split()
                if len(cols) < 2:
                    continue
                try:
                    ip = ipaddress.ip_address(cols[0].split("%")[0])
                except ValueError:
                    continue
                base = getattr(ip, "ipv4_mapped", None) or ip
                if (base.is_loopback or base.is_unspecified) and h in (c.lower().rstrip(".") for c in cols[1:]):
                    return True
    except OSError:
        pass
    return False


def internal_address_reason(host: str) -> str:
    """'internal-ip' when host is loopback/private/link-local/reserved/multicast/unspecified in ANY
    spelling (localhost names, IPv4/IPv6 literals, legacy inet_aton numeric forms), else ''."""
    h = str(host or "").strip().strip("[]").rstrip(".").lower()
    if not h:
        return ""
    if h in ("localhost", "localhost.localdomain") or h.endswith(".localhost"):
        return "internal-ip"
    try:
        ip = ipaddress.ip_address(h.split("%")[0])
    except ValueError:
        ip = legacy_ipv4(h)
    if ip is None:
        return "internal-ip" if _hosts_loopback_name(h) else ""
    mapped = getattr(ip, "ipv4_mapped", None)
    ip = mapped or ip
    if ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified:
        return "internal-ip"
    return ""


def _scope_paths(program: str, root: str) -> tuple[str, str]:
    d = os.path.join(root, "targets", program)
    return os.path.join(d, "SCOPE.txt"), os.path.join(d, "NOSCOPE.txt")


def program_allows(host_or_url: str, program: str, root: str = WS_ROOT) -> tuple[bool, str]:
    """The one gate for every UNATTENDED caller (auto-hunt, orch-bot, orch_brain, oss-bot, http_request).

    Decision order (fail closed): no-host -> internal-ip -> noscope -> (public IP: exact row or a CIDR
    asset) -> explicit asset row (bucket / container image repo / source repo / app / named asset) ->
    third-party -> not-in-scope -> ok. NOSCOPE.txt uses the same URL+asset semantics and is checked
    before any allow path.

    The third-party floor stays for every platform host EXCEPT an asset row that names the exact asset:
    `BUCKET s3://mybucket` opens mybucket's S3 endpoints and nothing else on amazonaws.com."""
    host = extract_host(host_or_url or "").lower().rstrip(".")
    if not host:
        return False, "no-host"
    if internal_address_reason(host):
        return False, "internal-ip"
    scope_f, noscope_f = _scope_paths(program, root)
    ip = None
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        pass
    if ip is not None and getattr(ip, "ipv4_mapped", None) is not None:
        ip = ip.ipv4_mapped               # ::ffff:127.0.0.1 is 127.0.0.1
    if ip is not None and (ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_reserved
                           or ip.is_multicast or ip.is_unspecified):
        return False, "internal-ip"
    if os.path.isfile(noscope_f) and (host_in_scope(host, noscope_f) or url_in_scope(host_or_url, noscope_f)):
        return False, "noscope"
    if ip is not None:
        rows = {e.lower().lstrip("=") for e in parse_scope(scope_f)}
        if host in rows:
            return True, "ok"
        if asset_in_scope(host, scope_f):        # a CIDR asset row covers addresses in the range
            return True, "ok"
        return False, "not-in-scope"
    if asset_in_scope(host_or_url, scope_f):
        return True, "ok"
    if THIRD_PARTY.search(host):
        return False, "third-party"
    if not host_in_scope(host, scope_f):
        return False, "not-in-scope"
    return True, "ok"


_LEG_ID = re.compile(r"[A-Za-z0-9._-]{1,64}")
_LEG_DECOR = " \t\r\n'\",;:()[]{}<>“”‘’"


def normalize_leg(value: str) -> str:
    """The leg id without the punctuation a model wraps around it.

    Measured 2026-12-09: the lead sent leg='devidp-x”, ' (a smart quote and comma copied from prose),
    which is not a row id and refused every retry. Stripping decoration cannot widen the gate: the
    cleaned id still has to match an exact row, host and method in LEG-ALLOW.tsv. A path-like value keeps
    its dots and slashes and still fails the id regex.
    """
    return str(value or "").strip().strip(_LEG_DECOR)


def _leg_path(program: str, root: str) -> str:
    return os.path.join(root, "targets", program, "LEG-ALLOW.tsv")


def leg_allows(host_or_url: str, program: str, leg: str, method: str = "GET",
               root: str = WS_ROOT) -> tuple[bool, str]:
    """One exact host, one named leg, one method, one expiry: the only way an authorized
    federation leg can leave the program's scope.

    The normal program_allows() gate never reads this file, so a leg cannot widen any other
    tool, host or programme. The file is operator-owned (WRITE_DENY and _GATE_OWNED), which
    is what keeps a model from granting itself a leg. Rows are tab separated:

        leg_id  host  GET,POST,OPTIONS  2026-12-10T23:59:59Z  purpose

    Only exact hosts are accepted: no wildcard, no subdomain, no IP, no third-party platform.
    A malformed row refuses rather than guesses, and an expired row refuses every method.
    """
    host = extract_host(host_or_url or "").lower().rstrip(".")
    if not host:
        return False, "no-host"
    lid = normalize_leg(leg)
    if not _LEG_ID.fullmatch(lid):
        return False, "bad-leg-id"
    path = _leg_path(program, root)
    try:
        st = os.stat(path)
    except OSError:
        return False, "no-leg-file"
    # Windows has no such bits: Python reports 0o666 for every writable file, so this refused every leg there (CI,
    # 2026-12-22). The folder's own access list decides who can write it, and the default workspace is the user's own.
    if os.name != "nt" and st.st_mode & 0o022:
        return False, "leg-file-writable-by-group-or-other"
    if THIRD_PARTY.search(host):
        return False, "third-party"
    try:
        ipaddress.ip_address(host)
        return False, "ip-not-allowed"
    except ValueError:
        pass
    if "." not in host:
        return False, "not-a-host"
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            rows = fh.read().splitlines()
    except OSError:
        return False, "no-leg-file"
    want_method = str(method or "GET").upper()
    now = datetime.now(timezone.utc)
    for raw in rows:
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        cols = [c.strip() for c in raw.split("\t")]
        if len(cols) < 5:
            continue
        row_leg, row_host, row_methods, row_exp, row_purpose = cols[:5]
        if row_leg != lid or row_host.lower().rstrip(".") != host:
            continue
        if not row_purpose:
            return False, "leg-row-without-purpose"
        methods = {x.strip().upper() for x in row_methods.split(",") if x.strip()}
        if want_method not in methods:
            return False, "method-not-in-leg"
        try:
            expires = datetime.fromisoformat(row_exp.replace("Z", "+00:00"))
        except ValueError:
            return False, "bad-leg-expiry"
        if expires.tzinfo is None:
            return False, "leg-expiry-without-zone"
        if expires <= now:
            return False, "leg-expired"
        return True, f"leg {lid}"
    return False, "host-not-in-leg"


def wildcard_apexes(program: str, root: str = WS_ROOT) -> list[str]:
    """Apex of each wildcard row (`*.x.y` / WILDCARD). Skips public suffixes, single labels and
    TLD-wildcards like `*.brand.*`. Used by passive enumeration only."""
    out: list[str] = []
    for e in parse_scope(_scope_paths(program, root)[0]):
        e = e.lower().strip()
        if not e.startswith("*"):
            continue
        apex = re.sub(r"^\*\.?", "", e)
        if not apex or "*" in apex or apex.endswith(".") or "." not in apex or apex in _PUBLIC_SUFFIX:
            continue
        if apex not in out:
            out.append(apex)
    return out


def exact_hosts(program: str, root: str = WS_ROOT) -> list[str]:
    """Non-wildcard host rows (the "=" exact-only marker stripped). A row list, NOT a gate: IP and
    third-party rows are returned too, so callers must filter through program_allows."""
    out: list[str] = []
    for e in parse_scope(_scope_paths(program, root)[0]):
        e = e.lower().strip().lstrip("=")
        if not e or e.startswith("*") or "." not in e or e in _PUBLIC_SUFFIX:
            continue
        if not re.fullmatch(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+", e):
            continue
        if e not in out:
            out.append(e)
    return out


def demo() -> None:
    import os, tempfile
    scope = """# program X
acmenft.io
api.acmenft.io
*.acmecdn.com
=acmefoods.com
# === OUT OF SCOPE ===
internal-corp.example
"""
    fd, path = tempfile.mkstemp(suffix="SCOPE.txt")
    os.write(fd, scope.encode()); os.close(fd)
    try:
        assert host_in_scope("acmenft.io", path)                      # exact
        assert host_in_scope("api.acmenft.io", path)                  # exact
        assert host_in_scope("sub.acmenft.io", path)                  # subdomain of apex
        assert host_in_scope("x.acmecdn.com", path)      # wildcard *.suffix
        assert host_in_scope("acmecdn.com", path)        # wildcard apex itself
        assert host_in_scope("acmefoods.com", path)                # = exact-only
        assert not host_in_scope("sub.acmefoods.com", path)        # = blocks subdomain
        assert not host_in_scope("internal-corp.example", path)   # distinct apex after OOS divider: not parsed
        assert host_in_scope("secret-internal.acmenft.io", path)      # NOTE: subdomain of in-scope apex matches even if OOS-listed (mirrors the hook)
        assert not host_in_scope("evil.com", path)                # not in scope
        assert not host_in_scope("notacmenft.io", path)               # suffix-trick must NOT match
        assert extract_host("https://user:pw@api.acmenft.io:443/x?y=1") == "api.acmenft.io"
    finally:
        os.unlink(path)

    # H1 TABULAR FORMAT self-check (regression guard for the 2026-10-02 fix).
    tab = ("# program Y\n"
           "URL            www.acmebook.com\t[bounty; max=critical; added_2478d_ago]\n"
           "WILDCARD       *.acmetravel.com\t[bounty; max=critical; added_16d_ago]\n"
           "APPLE_STORE_APP_ID com.foo.bar\t[bounty; max=critical]\n"
           "OTHER          Core Assets\t[bounty; max=critical]\n")
    fd, path = tempfile.mkstemp(suffix="SCOPE.txt")
    os.write(fd, tab.encode()); os.close(fd)
    try:
        assert host_in_scope("www.acmebook.com", path)      # URL-prefixed line
        assert host_in_scope("me.acmetravel.com", path)       # *.wildcard-prefixed line
        assert host_in_scope("acmetravel.com", path)          # wildcard apex
        assert not host_in_scope("evil.example", path)     # still refuses OOS
        assert not host_in_scope("notacmetravel.com", path)   # suffix-trick still refused
        assert not host_in_scope("WILDCARD", path)         # keyword never becomes an entry
        assert in_scope("https://me.acmetravel.com/me/gate.html", path)   # URL form on a tabular file
        assert not host_in_scope("sub.www.acmebook.com", path)   # URL-typed row is EXACT-ONLY
        assert host_in_scope("deep.sub.acmetravel.com", path)      # WILDCARD row allows subdomains
    finally:
        os.unlink(path)

    assert extract_host("api.acmenft.io") == "api.acmenft.io"
    assert extract_host("https://[::1]:8080/x") == "::1"
    # fix3 2026-10-23: malformed / bracketed hosts never raise, bare IPv6 survives a second pass
    assert extract_host("[evil.test]") == "" and extract_host("https://[evil.test]/x") == ""
    assert extract_host("[evil.test]:443") == "" and extract_host("api.acmenft.io]") == ""
    assert extract_host("[::ffff:127.0.0.1]") == "::ffff:127.0.0.1" and extract_host("::1") == "::1"
    assert extract_host("[fe80::1%25eth0]") == "fe80::1" and extract_host(extract_host("[2001:db8::1]")) == "2001:db8::1"

    # program_allows self-check (2026-10-21): NOSCOPE beats a wildcard allow, internal IPs refused even
    # when listed, third-party refused, public IP only on an exact row.
    root = tempfile.mkdtemp()
    try:
        d = os.path.join(root, "targets", "px")
        os.makedirs(d)
        with open(os.path.join(d, "SCOPE.txt"), "w") as fh:
            fh.write("WILDCARD *.acme.example\t[bounty]\n=www.acme.example\n10.1.2.3\n127.0.0.1\n"
                     "github.com\n203.0.113.9\n8.8.8.8\nWILDCARD *.app.example.com\nWILDCARD *.brand.*\nshop.other.example\n")
        with open(os.path.join(d, "NOSCOPE.txt"), "w") as fh:
            fh.write("=vpn.acme.example\n*.corp.acme.example\n")
        pa = lambda h: program_allows(h, "px", root=root)
        assert pa("[evil.test]") == (False, "no-host")
        assert pa("[::ffff:127.0.0.1]") == (False, "internal-ip") and pa("[fe80::1%25eth0]") == (False, "internal-ip")
        assert pa("api.acme.example") == (True, "ok")                       # wildcard allow
        assert pa("https://api.acme.example/x?y=1") == (True, "ok")         # URL form
        assert pa("vpn.acme.example") == (False, "noscope")                 # NOSCOPE beats the wildcard
        assert pa("x.corp.acme.example") == (False, "noscope")              # NOSCOPE wildcard deny
        assert pa("10.1.2.3") == (False, "internal-ip")                     # listed, still refused
        assert pa("127.0.0.1") == (False, "internal-ip")                    # listed, still refused
        assert pa("http://[::1]:8080/") == (False, "internal-ip")
        assert pa("169.254.169.254") == (False, "internal-ip")
        assert pa("github.com") == (False, "third-party")                   # listed, third-party
        assert pa("raw.githubusercontent.com") == (False, "third-party")
        assert pa("8.8.8.8") == (True, "ok")                                # public IP on an exact row
        assert pa("8.8.4.4") == (False, "not-in-scope")                     # public IP not listed
        assert pa("") == (False, "no-host")
        assert pa("evil.example") == (False, "not-in-scope")
        assert pa("notacme.example") == (False, "not-in-scope")
        assert program_allows("api.acme.example", "missing-prog", root=root) == (False, "not-in-scope")
        assert wildcard_apexes("px", root=root) == ["acme.example"]         # public suffix + TLD-wildcard skipped
        assert exact_hosts("px", root=root) == ["www.acme.example", "10.1.2.3", "127.0.0.1", "github.com",
                                                "203.0.113.9", "8.8.8.8", "shop.other.example"]
        # exact_hosts is a row list, not a gate: callers filter it through program_allows
        assert [h for h in exact_hosts("px", root=root) if pa(h)[0]] == [
            "www.acme.example", "8.8.8.8", "shop.other.example"]   # 203.0.113.9 = TEST-NET, internal-ip
        assert pa("203.0.113.9") == (False, "internal-ip")
    finally:
        import shutil
        shutil.rmtree(root, ignore_errors=True)
    print("lib_scope demo: ALL ASSERTIONS PASS")


if __name__ == "__main__":
    demo()
