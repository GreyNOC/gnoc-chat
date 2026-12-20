#!/usr/bin/env python3
"""gnoc_assets.py - the non-host hunt targets: buckets, container images, source repos, app packages,
IPs/CIDRs and other platform asset types.

An endpoint hunt names ONE asset the operator is authorized to test. Until now only a host or URL could
be named: a bucket URL (`https://bucket.s3.amazonaws.com/`) was refused as a third-party platform host,
`ghcr.io/org/app:tag` was read as a web page on `ghcr.io`, and a platform's SOURCE_CODE / APP / CIDR
rows were invisible to the gate (the scope parser reduced them to a hostname or dropped them).

This module is the ONE place that knows what an asset is: how to parse it from the operator's words,
what its canonical name is, which URLs belong to it, which scope rows represent it, and whether a URL
the tools want to send is covered by a scoped asset. It is stdlib only and never touches the network.

Kinds:
  bucket     AWS S3 (s3://, virtual-host, path-style, website, accelerate), GCS (gs://,
             storage.googleapis.com, bucket.storage.googleapis.com), Azure Blob
             (https://account.blob.core.windows.net/container, az://account/container)
  container  OCI/Docker image references on Docker Hub, GHCR, GCR/GAR, Quay, ACR, ECR (public and
             private), GitLab Registry or any registry-looking host: registry/repo[:tag|@digest]
  repo       source repositories on github.com, gitlab.com, bitbucket.org, codeberg.org, git.sr.ht
             or an explicit repo:/git+ URL
  app        mobile app packages (Android package id, Apple numeric id, or app:<id>)
  ip/cidr    a public IP address or CIDR range
  other      asset:<name> for platform OTHER / SOURCE_CODE / HARDWARE / AI_MODEL / ... assets

Scope rows written to SCOPE.txt for a minted asset:
  BUCKET s3://bucket          (+ =bucket.s3.amazonaws.com and its regional/website forms when safe)
  BUCKET gs://bucket          (+ =bucket.storage.googleapis.com when safe)
  BUCKET az://account/container
  CONTAINER ghcr.io/org/app:tag
  REPO github.com/org/repo
  APP com.example.app
  IP 203.0.113.10
  CIDR 203.0.113.0/24
  ASSET <name>

The host-level `=...` rows exist only for the bash scope hook, which matches hostnames; the proper
gate (lib_scope.asset_in_scope / url_in_scope) reads the typed rows and enforces the path, repo or
range so a row for one bucket never opens another bucket on the same platform.
"""
from __future__ import annotations

import ipaddress
import re
import socket
from urllib.parse import parse_qs, quote, unquote, urlencode, urlsplit

KINDS = ("bucket", "container", "repo", "app", "ip", "cidr", "other")

PLACEHOLDERS = {"example.com", "example.org", "example.net", "example.edu", "domain.com",
                "yourdomain.com", "your-domain.com", "target.com", "acme.test",
                "mycompany.com", "app.example.com", "website.com", "test.com", "foo.com", "bar.com"}
INTERNAL_SUFFIX = (".localhost", ".local", ".internal", ".lan", ".home.arpa", ".in-addr.arpa")

# AWS regions look like us-east-1 / ap-southeast-1 / us-gov-west-1. The leading two letters matter:
# without them "s3-website-us-east-1" matched the generic regional pattern as region "website-us-east-1".
_REGION = r"[a-z]{2}-(?:gov-)?[a-z]+-\d"

_S3_VHOST_RES = (
    re.compile(r"^(?P<bucket>[a-z0-9][a-z0-9.-]*[a-z0-9])\.s3\.amazonaws\.com$"),
    re.compile(rf"^(?P<bucket>[a-z0-9][a-z0-9.-]*[a-z0-9])\.s3[.-](?P<region>{_REGION})\.amazonaws\.com$"),
    re.compile(rf"^(?P<bucket>[a-z0-9][a-z0-9.-]*[a-z0-9])\.s3\.dualstack\.(?P<region>{_REGION})\.amazonaws\.com$"),
    re.compile(rf"^(?P<bucket>[a-z0-9][a-z0-9.-]*[a-z0-9])\.s3-website[.-](?P<region>{_REGION})\.amazonaws\.com$"),
    re.compile(r"^(?P<bucket>[a-z0-9][a-z0-9.-]*[a-z0-9])\.s3-accelerate(?:\.dualstack)?\.amazonaws\.com$"),
)
_S3_HOST_RE = re.compile(rf"^s3(?:[.-](?P<region>{_REGION}))?(?:\.dualstack(?P<region2>{_REGION}))?\.amazonaws\.com$")

_GCS_VHOST_RE = re.compile(r"^(?P<bucket>[a-z0-9][a-z0-9._-]*[a-z0-9])\.storage\.googleapis\.com$")
_GCS_HOST = "storage.googleapis.com"
_AZURE_HOST_RE = re.compile(r"^(?P<account>[a-z0-9]{3,24})\.blob\.core\.windows\.net$")

_CODE_HOSTS = ("github.com", "gitlab.com", "bitbucket.org", "codeberg.org", "git.sr.ht")
_REGISTRY_HOSTS = ("docker.io", "index.docker.io", "registry-1.docker.io", "ghcr.io", "quay.io",
                   "gcr.io", "public.ecr.aws", "registry.gitlab.com")
_GCR_SUFFIXES = (".gcr.io", ".pkg.dev")
_AZURE_CR_SUFFIX = ".azurecr.io"
_ECR_SUFFIX_RE = re.compile(rf"^\d{{12}}\.dkr\.ecr\.{_REGION}\.amazonaws\.com$")

_TAG_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$")
_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_REPO_COMPONENT = re.compile(r"^[a-z0-9]+(?:[._-][a-z0-9]+)*$")
_ANDROID_PKG_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+$")
_APPLE_ID_RE = re.compile(r"^\d{6,12}$")
_OTHER_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/ @+\-]{0,199}$")

_PREFIX_SCHEMES = ("bucket", "container", "image", "docker", "repo", "git", "app", "android", "ios",
                   "apple", "package", "ip", "cidr", "asset", "other")
_SCHEME_WORDS = {
    "s3": "s3", "gs": "gs", "gcs": "gs", "az": "az", "azure": "az",
    "docker": "container", "oci": "container", "image": "container", "container": "container",
    "git+https": "repo", "git+http": "repo", "git+ssh": "repo", "git": "repo",
    "app": "app", "android": "app", "ios": "app", "apple": "app", "package": "app",
    "ip": "ip", "cidr": "cidr", "asset": "other", "other": "other",
}
_LABEL_KINDS = {"bucket": "bucket", "container": "container", "repo": "repo", "app": "app",
                "ip": "ip", "cidr": "cidr", "other": "asset"}


# --------------------------------------------------------------------------- host helpers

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


def _is_numeric_ip(h: str) -> bool:
    """inet_aton spellings (127.1, 0x7f000001, 0177.0.0.1) are IP literals to libc, not hostnames."""
    if not h or ":" in h:
        return False
    parts = h.strip("[]").rstrip(".").split(".")
    if not (1 <= len(parts) <= 4):
        return False
    for part in parts:
        if _inet_aton_part(part) is None:
            return False
    try:
        socket.inet_aton(h.strip("[]").rstrip("."))
        return True
    except OSError:
        return False


def hostname_ok(host: str) -> bool:
    h = (host or "").lower().rstrip(".")
    if not h or len(h) > 253:
        return False
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+", h):
        return False
    return True


def host_floor(host: str) -> str:
    """Why this host can never be an asset's host ('' = it can). No third-party floor here: an asset
    parser only calls it for hosts it already recognised as that asset's own endpoint."""
    h = (host or "").lower().rstrip(".")
    if not h:
        return "that is not a host"
    if h in ("localhost", "localhost.localdomain") or h.endswith(INTERNAL_SUFFIX):
        return f"{h} is this machine or a local/LAN name, never an internet asset"
    if h in PLACEHOLDERS or h.endswith(tuple("." + p for p in PLACEHOLDERS if "." in p)):
        return f"{h} is a placeholder/documentation host, not a target"
    try:
        ip = ipaddress.ip_address(h.strip("[]"))
    except ValueError:
        ip = None
    if ip is not None:
        return f"{h} is an IP literal, not a hostname"
    if _is_numeric_ip(h):
        return f"{h} is an IP literal in numeric form"
    if not hostname_ok(h):
        return f"{h} is not a hostname"
    return ""


def _host_of(netloc: str) -> tuple[str, int | None]:
    """(hostname without port, port) from a URL netloc; ('', None) on a malformed value."""
    try:
        p = urlsplit("//" + str(netloc or ""))
    except ValueError:
        return "", None
    if p.username or p.password:
        return "", None
    host = (p.hostname or "").lower().rstrip(".")
    try:
        port = p.port
    except ValueError:
        return "", None
    if host and not re.fullmatch(r"[a-z0-9_.:\[\]-]+", host):
        return "", None
    return host, port


def _public_ip(text: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        ip = ipaddress.ip_address(str(text or "").strip().strip("[]"))
    except ValueError:
        return None
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None:
        ip = mapped
    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast \
            or ip.is_unspecified or not ip.is_global:
        return None
    return ip


def _public_network(text: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    try:
        net = ipaddress.ip_network(str(text or "").strip(), strict=False)
    except ValueError:
        return None
    if net.is_private or net.is_loopback or net.is_link_local or net.is_reserved or net.is_multicast \
            or net.is_unspecified or not net.is_global:
        return None
    if net.num_addresses > 65536:
        return None
    return net


# --------------------------------------------------------------------------- builders
def _bucket(provider: str, bucket: str, region: str = "", prefix: str = "", account: str = "",
            container: str = "") -> dict | None:
    if provider == "aws":
        b = (bucket or "").lower()
        if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", b) or ".." in b \
                or re.fullmatch(r"\d+\.\d+\.\d+\.\d+", b):
            return None
        reg = (region or "").lower()
        if reg and not re.fullmatch(_REGION, reg):
            return None
        if reg:
            vhost = f"{b}.s3.{reg}.amazonaws.com"
            hosts = [f"{b}.s3.amazonaws.com", vhost,
                     f"{b}.s3-website-{reg}.amazonaws.com", f"{b}.s3-website.{reg}.amazonaws.com"]
            base = f"https://{vhost}" if "." not in b else f"https://s3.{reg}.amazonaws.com/{b}"
        else:
            vhost = f"{b}.s3.amazonaws.com"
            hosts = [vhost] if "." not in b else []
            base = f"https://{vhost}" if "." not in b else f"https://s3.amazonaws.com/{b}"
        spec = f"s3://{b}"
        return {"kind": "bucket", "provider": "aws", "bucket": b, "region": reg, "prefix": prefix or "",
                "spec": spec, "host": vhost, "hosts": hosts, "base": base.rstrip("/"),
                "seed": base.rstrip("/") + ("/" + quote(prefix.lstrip("/"), safe="/") if prefix else "/"),
                "urls": [base.rstrip("/") + "/"]}
    if provider == "gcp":
        b = (bucket or "").lower()
        if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]", b) or ".." in b:
            return None
        vhost = f"{b}.storage.googleapis.com"
        hosts = [vhost] if "." not in b else []
        base = f"https://storage.googleapis.com/{b}"
        seed = base + ("/" + quote(prefix.lstrip("/"), safe="/") if prefix else "")
        return {"kind": "bucket", "provider": "gcp", "bucket": b, "region": "", "prefix": prefix or "",
                "spec": f"gs://{b}", "host": vhost, "hosts": hosts, "base": base,
                "seed": seed, "urls": [seed]}
    if provider == "azure":
        acct = (account or "").lower()
        cont = (container or "").lower()
        if not re.fullmatch(r"[a-z0-9]{3,24}", acct):
            return None
        if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{1,61}[a-z0-9])", cont) or "--" in cont:
            return None
        host = f"{acct}.blob.core.windows.net"
        base = f"https://{host}/{cont}"
        seed = base + ("/" + quote(prefix.lstrip("/"), safe="/") if prefix else "")
        return {"kind": "bucket", "provider": "azure", "account": acct, "container": cont, "bucket": cont,
                "region": "", "prefix": prefix or "", "spec": f"az://{acct}/{cont}", "host": host,
                "hosts": [], "base": base, "seed": seed, "urls": [seed]}
    return None


def _container(registry: str, repo: str, tag: str = "", digest: str = "") -> dict | None:
    reg = (registry or "").strip().lower().rstrip("/")
    if not reg or "/" in reg:
        return None
    host, port = _host_of(reg)
    if not host:
        return None
    reg_web = "docker.io" if host in ("index.docker.io", "registry-1.docker.io", "docker.io") else host
    if host in ("docker.io", "index.docker.io", "registry-1.docker.io"):
        api_host = "registry-1.docker.io"
    else:
        api_host = host
    reg_key = f"{host}:{port}" if port else host
    reg_display = reg_web + (f":{port}" if port and reg_web != "docker.io" else "")
    rp = (repo or "").strip().lower().strip("/")
    if not rp:
        return None
    comps = rp.split("/")
    if any(not _REPO_COMPONENT.fullmatch(c) for c in comps):
        return None
    dig = (digest or "").strip().lower()
    if dig and not _DIGEST_RE.fullmatch(dig):
        return None
    tg = (tag or "").strip()
    if tg and not _TAG_RE.fullmatch(tg):
        return None
    if dig:
        ref = dig
    else:
        if not tg:
            tg = "latest"
        ref = tg
    spec = f"{reg_display}/{rp}" + (f"@{dig}" if dig else f":{ref}")
    api = f"https://{api_host}" + (f":{port}" if port and api_host == host else "")
    return {"kind": "container", "registry": reg_display, "registry_key": reg_key, "api_host": api_host,
            "port": port, "repo": rp, "tag": "" if dig else ref, "digest": dig, "ref": ref,
            "spec": spec, "host": host, "hosts": [], "seed": api + "/v2/",
            "urls": [api + "/v2/", f"{api}/v2/{rp}/tags/list", f"{api}/v2/{rp}/manifests/{ref}"]}


def _repo(host: str, path: str, explicit: bool = False) -> dict | None:
    h = (host or "").lower().rstrip(".")
    if not h or not hostname_ok(h):
        return None
    p = unquote(str(path or "")).strip().strip("/")
    low = p.lower()
    if "/info/refs" in low:
        p = p[:low.index("/info/refs")]
    p = p.strip("/")
    if p.lower().endswith(".git"):
        p = p[:-4]
    p = p.strip("/")
    if not p:
        return None
    if h in ("github.com", "bitbucket.org", "codeberg.org"):
        segs = [s for s in p.split("/") if s][:2]
        if len(segs) != 2:
            return None
        p = "/".join(segs)
    else:
        p = p.split("/-/")[0].strip("/")
        segs = [s for s in p.split("/") if s]
        if len(segs) < 2:
            if not explicit:
                return None
            segs = segs[:1]
        p = "/".join(segs)
    if any(re.search(r"[^A-Za-z0-9._-]", s) for s in p.split("/")):
        return None
    base = f"https://{h}/{p}"
    return {"kind": "repo", "host": h, "path": p, "clone_url": base + ".git", "spec": f"{h}/{p}",
            "web_url": base, "hosts": [], "seed": "", "urls": [base, base + ".git"]}


def _app(text: str, provider: str = "") -> dict | None:
    ident = str(text or "").strip()
    if not ident or not re.fullmatch(r"[A-Za-z0-9_.-]{2,128}", ident):
        return None
    prov = (provider or "").lower()
    if prov in ("", "app"):
        # `app:<id>` auto-detects by shape (a dotted package is Android, digits are an Apple id)
        if _APPLE_ID_RE.fullmatch(ident):
            prov = "apple"
        elif _ANDROID_PKG_RE.fullmatch(ident):
            prov = "android"
        else:
            prov = "app"
    elif prov in ("ios", "apple"):
        prov = "apple"
    elif prov in ("google", "play"):
        prov = "android"
    return {"kind": "app", "provider": prov, "id": ident, "spec": f"app:{ident}", "host": ident,
            "hosts": [], "seed": "", "urls": []}


def _ip(text: str) -> dict | None:
    """A parsed IP asset; a private/reserved address is returned with public=False so floor() can say
    WHY it is refused instead of the parser silently falling through to the host path."""
    try:
        ip = ipaddress.ip_address(str(text or "").strip().strip("[]"))
    except ValueError:
        return None
    mapped = getattr(ip, "ipv4_mapped", None)
    shown = mapped if mapped is not None else ip
    s = shown.compressed
    return {"kind": "ip", "ip": s, "public": _public_ip(s) is not None, "spec": f"ip:{s}",
            "host": s, "hosts": [s],
            "seed": f"http://{s}/" if shown.version == 4 else f"http://[{s}]/", "urls": []}


def _cidr(text: str) -> dict | None:
    try:
        net = ipaddress.ip_network(str(text or "").strip(), strict=False)
    except ValueError:
        return None
    s = net.with_prefixlen
    return {"kind": "cidr", "cidr": s, "public": _public_network(s) is not None, "spec": f"cidr:{s}",
            "host": s, "hosts": [], "seed": "", "urls": []}


def _other(text: str) -> dict | None:
    ident = str(text or "").strip()
    if not ident or not _OTHER_ID_RE.fullmatch(ident):
        return None
    return {"kind": "other", "id": ident, "spec": f"asset:{ident}", "host": "", "hosts": [],
            "seed": "", "urls": []}


# --------------------------------------------------------------------------- http(s) URL parsing
def _from_http_url(url: str) -> dict | None:
    try:
        p = urlsplit(url)
    except ValueError:
        return None
    if p.scheme.lower() not in ("http", "https"):
        return None
    if p.username or p.password:
        return None
    host = (p.hostname or "").lower().rstrip(".")
    if not host:
        return None
    path = p.path or "/"
    # A dot segment names a DIFFERENT object once the client collapses it (urllib3, requests and curl all do):
    # /acme-public/../other-bucket matched the acme-public row and fetched other-bucket (QAQC 2026-12-20).
    # Not an asset, so the gate falls through to the third-party floor and refuses it. An encoded slash or
    # backslash inside a segment is refused for the same reason: a server may decode it into a new segment.
    for seg in path.split("/"):
        dec = unquote(seg)
        if dec in (".", "..") or "/" in dec or "\\" in seg or "\\" in dec:
            return None
    # S3 virtual-host / website / accelerate
    for rx in _S3_VHOST_RES:
        m = rx.match(host)
        if m:
            return _bucket("aws", m.group("bucket"), region=m.groupdict().get("region") or "",
                           prefix=path.lstrip("/"))
    # S3 path-style: s3[.region][.dualstack...].amazonaws.com/<bucket>[/prefix]
    m = _S3_HOST_RE.match(host)
    if m:
        segs = [s for s in path.split("/") if s]
        if not segs:
            return None
        region = m.group("region") or m.group("region2") or ""
        return _bucket("aws", segs[0], region=region, prefix="/".join(segs[1:]))
    # GCS path-style / JSON API / XML API / virtual host
    m = _GCS_VHOST_RE.match(host)
    if m:
        return _bucket("gcp", m.group("bucket"), prefix=path.lstrip("/"))
    if host == _GCS_HOST:
        # /storage/v1/b/<bucket>[/o[/<object>]] /upload/storage/v1/b/<bucket> /<bucket>[/<key>]
        m = re.match(r"^/(?:storage/v1|upload/storage/v1)/b/([a-z0-9][a-z0-9._-]{1,61}[a-z0-9])(?:/|$)", path, re.I)
        if m:
            return _bucket("gcp", m.group(1))
        segs = [s for s in path.split("/") if s]
        if segs and segs[0] not in ("storage", "upload", "download"):
            return _bucket("gcp", segs[0], prefix="/".join(segs[1:]))
        return None
    # Azure Blob: <account>.blob.core.windows.net/<container>[/blob]
    m = _AZURE_HOST_RE.match(host)
    if m:
        segs = [s for s in path.split("/") if s]
        if not segs:
            return None
        return _bucket("azure", "", account=m.group("account"), container=segs[0],
                       prefix="/".join(segs[1:]))
    # Container registry API URL: <registry>/v2/<repo>/(manifests|blobs|tags|referrers)/...
    if path.lower().rstrip("/") == "/v2" or path.lower().startswith("/v2/"):
        reg = f"{host}:{p.port}" if p.port else host
        return _container_from_v2_url(reg, path, p.query)
    # Source repo URL (known code hosts only; an arbitrary host page is not a repo)
    if host in _CODE_HOSTS:
        return _repo(host, path)
    if host.startswith("www.") and host[4:] in _CODE_HOSTS:
        return _repo(host[4:], path)
    return None


def _container_from_v2_url(host: str, path: str, query: str) -> dict | None:
    if path.lower().rstrip("/") in ("", "/v2"):
        return None
    rest = path[len("/v2/"):] if path.lower().startswith("/v2/") else ""
    segs = [s for s in rest.split("/") if s]
    if not segs or segs[0] == "_catalog":
        return None
    marker = None
    for i, s in enumerate(segs):
        if s in ("manifests", "blobs", "tags", "referrers"):
            marker = i
            break
    if marker is None or marker < 1:
        return None
    repo = "/".join(segs[:marker])
    ref = segs[marker + 1] if marker + 1 < len(segs) else ""
    if segs[marker] == "tags" and ref == "list":
        ref = ""                    # /tags/list is the tag LIST endpoint, not tag "list"
    if ref and _DIGEST_RE.fullmatch(ref):
        return _container(host, repo, digest=ref)
    if ref and _TAG_RE.fullmatch(ref):
        return _container(host, repo, tag=ref)
    return _container(host, repo)


def _container_ref(ref: str) -> dict | None:
    s = str(ref or "").strip().strip("<>\"'`,;")
    if not s:
        return None
    if "://" in s:
        p = urlsplit(s)
        if p.scheme.lower() in ("http", "https"):
            return _from_http_url(s)
        s = s.split("://", 1)[1]
    s = s.strip().strip("/")
    if not s:
        return None
    digest = ""
    if "@" in s:
        s, digest = s.rsplit("@", 1)
    first, sep, rest = s.partition("/")
    if not sep:
        # a bare image name: docker hub library
        registry, repo = "docker.io", "library/" + first
    elif ("." in first or ":" in first) and not first.startswith("0"):
        # registry host (ghcr.io, localhost:5000, registry.example.com)
        registry, repo = first, rest
    else:
        registry, repo = "docker.io", s
    tag = ""
    last = repo.rsplit("/", 1)[-1]
    if ":" in last:
        # a numeric tag (nginx:1) is still a TAG; a registry port lives in `first`, already split off
        repo, _, tag = repo.rpartition(":")
    return _container(registry, repo, tag=tag, digest=digest)


# --------------------------------------------------------------------------- the public parser
def _clean(text: str) -> str:
    s = str(text or "").strip().strip("<>\"'`,;")
    s = s.rstrip(").,;:!?")
    return s


def parse_url(url: str) -> dict | None:
    """The asset an http(s) URL names, or None (a plain web host is not an asset)."""
    s = _clean(url)
    if not re.match(r"(?i)^https?://", s):
        return None
    return _from_http_url(s)


def parse_target(raw: str, allow_bare: bool = False) -> dict | None:
    """Parse ONE operator-written target into a normalized asset dict, or None.

    With allow_bare=True the forms an order line uses without a scheme are accepted too:
    `mybucket.s3.amazonaws.com`, `storage.googleapis.com/bucket`, `acct.blob.core.windows.net/c`,
    `ghcr.io/org/app:tag`, `github.com/org/repo`, a bare public IP or CIDR.
    """
    s = _clean(raw)
    if not s or re.search(r"[\s\x00-\x1f\x7f]", s):
        return None
    # 1. http(s) URL (bucket/repo/registry API hosts only)
    if re.match(r"(?i)^https?://", s):
        return _from_http_url(s)
    # 2. scheme://
    m = re.match(r"(?i)^([a-z][a-z0-9+.-]*)://(.+)$", s)
    if m:
        scheme, rest = m.group(1).lower(), m.group(2)
        canon = _SCHEME_WORDS.get(scheme)
        if not canon:
            return None
        if scheme == "s3":
            b, _, p = rest.partition("/")
            reg = ""
            if "?" in b:
                b, _, q = b.partition("?")
                reg = (parse_qs(q).get("region") or [""])[0]
            return _bucket("aws", b, region=reg, prefix=p)
        if scheme in ("gs", "gcs"):
            b, _, p = rest.partition("/")
            return _bucket("gcp", b, prefix=p)
        if scheme in ("az", "azure"):
            acct, _, rest2 = rest.partition("/")
            cont, _, p = rest2.partition("/")
            return _bucket("azure", "", account=acct, container=cont, prefix=p)
        if scheme in ("docker", "oci", "image", "container"):
            return _container_ref(rest)
        if scheme in ("git", "git+https", "git+http", "git+ssh"):
            if scheme in ("git+https", "git+http"):
                return _from_http_url(("https://" if scheme == "git+https" else "http://") + rest)
            if scheme == "git+ssh":
                # git+ssh://git@host/owner/repo.git
                if "@" in rest.split("/", 1)[0]:
                    rest = rest.split("@", 1)[1]
                h, _, p = rest.partition("/")
                return _repo(h, p)
            if "@" in rest and ":" in rest and "://" not in rest:
                # scp-like git@host:owner/repo.git
                userhost, _, p = rest.partition(":")
                if "@" in userhost:
                    return _repo(userhost.split("@", 1)[1], p)
            if rest.startswith("//"):
                return _from_http_url("https:" + rest)
            h, _, p = rest.partition("/")
            return _repo(h, p, explicit=True)
        if scheme in ("app", "android", "ios", "apple", "package"):
            prov = {"android": "android", "ios": "apple", "apple": "apple", "package": "app",
                    "app": "app"}.get(scheme, "")
            return _app(rest, prov)
        if scheme == "ip":
            return _ip(rest)
        if scheme == "cidr":
            return _cidr(rest)
        if scheme in ("asset", "other"):
            return _other(rest)
        return None
    # 3. single-colon prefixes: docker:ref, image:ref, repo:..., bucket:..., ip:..., app:...
    m = re.match(r"(?i)^([a-z][a-z0-9_-]*):(.+)$", s)
    if m and m.group(1).lower() in _PREFIX_SCHEMES:
        word, rest = m.group(1).lower(), m.group(2).strip()
        if word == "bucket":
            if "://" in rest:
                if rest.lower().startswith(("s3://", "gs://", "gcs://", "az://", "azure://")):
                    return parse_target(rest, allow_bare=False)
                return _from_http_url(rest)
            return _bucket("aws", rest.partition("/")[0], prefix=rest.partition("/")[2])
        if word in ("container", "image", "docker"):
            return _container_ref(rest)
        if word in ("repo", "git"):
            if "://" in rest:
                return parse_target(rest, allow_bare=False) or _from_http_url(rest)
            return _repo_ref(rest)
        if word in ("app", "android", "ios", "apple", "package"):
            prov = {"android": "android", "ios": "apple", "apple": "apple", "package": "app",
                    "app": "app"}[word]
            return _app(rest, prov)
        if word == "ip":
            return _ip(rest)
        if word == "cidr":
            return _cidr(rest)
        if word in ("asset", "other"):
            return _other(rest)
        return None
    if not allow_bare:
        return None
    # 4. bare forms (order lines only)
    if re.fullmatch(r"[0-9a-fA-F:.]+/\d{1,3}", s):
        a = _cidr(s)
        if a is not None:
            return a
    if "/" not in s:
        # a bare bucket host (mybucket.s3.amazonaws.com, gbucket.storage.googleapis.com) is an asset;
        # a bare registry/code host is not (it needs a repo path)
        a = _from_http_url("https://" + s)
        if a is not None:
            return a
        ip = _ip(s)
        if ip is not None:
            return ip
        return None
    return _bare_host_path(s)


def _repo_ref(text: str) -> dict | None:
    """github.com/org/repo, git@host:org/repo.git, or an explicit repo host/path."""
    s = str(text or "").strip().strip("/")
    if s.lower().startswith("git+"):
        s = s[4:]
    if s.startswith("https://") or s.startswith("http://"):
        return _from_http_url(s)
    if "@" in s and ":" in s and not s.startswith("//"):
        userhost, _, p = s.partition(":")
        h = userhost.split("@", 1)[1]
        return _repo(h, p, explicit=True)
    h, _, p = s.partition("/")
    if not p:
        return None
    explicit = h not in _CODE_HOSTS
    return _repo(h, p, explicit=explicit)


def _bare_host_path(s: str) -> dict | None:
    """A scheme-less host/path target from an order: bucket host, GCS/Azure paths, registry API or
    registry/repo image ref, code-host repo path, or a CIDR."""
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}", s):
        return _cidr(s)
    if re.fullmatch(r"[A-Za-z0-9._-]+@[A-Za-z0-9.-]+:[^\s]+", s):
        return _repo_ref(s)          # scp-style git@host:org/repo.git
    host, port = _host_of(s.split("/", 1)[0])
    if host:
        # bucket / storage hosts with or without a path
        a = _from_http_url("https://" + s)
        if a is not None:
            return a
        # registry API path: host/v2/...
        p = s.split("/", 1)[1] if "/" in s else ""
        if p.lower().rstrip("/") == "v2" or p.lower().startswith("v2/"):
            return _container_from_v2_url(host, "/" + p, "")
        # code-host repo (github.com/org/repo)
        if host in _CODE_HOSTS or host.startswith("www.") and host[4:] in _CODE_HOSTS:
            a = _repo(host[4:] if host.startswith("www.") else host, p)
            if a is not None:
                return a
        # registry/repo:tag (ghcr.io/org/app:tag, public.ecr.aws/alias/repo, acct.dkr.ecr...)
        if p and _looks_registry_host(host):
            return _container_ref((host + (f":{port}" if port else "")) + "/" + p)
    # Docker Hub style owner/repo[:tag] (`acme/app:1.2`, `library/nginx`, `acme/app/sub:tag`):
    # a bare `host/path` was already handled above, so only a namespace-looking first label is left.
    first = s.split("/", 1)[0]
    if "/" in s and "." not in first and ":" not in first and first not in ("", "http", "https"):
        last = s.rsplit("/", 1)[-1]
        if ":" in last or s.count("/") >= 2:
            return _container_ref(s)
    return None


def _looks_registry_host(host: str) -> bool:
    """Known registry hosts only: an arbitrary host/path in an order line is a web endpoint, not an
    image reference. A self-hosted registry is named explicitly (`docker:registry.example.com/app`)."""
    h = (host or "").lower()
    if h in _REGISTRY_HOSTS or _ECR_SUFFIX_RE.match(h) or h.endswith(_AZURE_CR_SUFFIX):
        return True
    return any(h.endswith(sfx) for sfx in _GCR_SUFFIXES)


def from_any(text: str, allow_bare: bool = True) -> dict | None:
    """Parse a URL, typed spec or scheme-less asset reference (used by the scope gate)."""
    a = parse_target(text, allow_bare=allow_bare)
    if a is not None:
        return a
    s = _clean(text)
    if s and "://" not in s and "/" in s:
        a = parse_target("https://" + s, allow_bare=False)
        if a is not None:
            return a
    return None


# --------------------------------------------------------------------------- identity / matching
def key_identity(asset: dict | None) -> str:
    """The canonical identity a profile and its scope rows share (never contains a secret)."""
    if not asset:
        return ""
    k = asset.get("kind")
    if k == "bucket":
        if asset.get("provider") == "azure":
            return f"bucket:azure:{asset.get('account')}/{asset.get('container')}"
        return f"bucket:{asset.get('provider')}:{asset.get('bucket')}"
    if k == "container":
        return f"container:{asset.get('registry')}:{asset.get('repo')}"
    if k == "repo":
        return f"repo:{asset.get('host')}:{asset.get('path')}".lower()
    if k == "app":
        return f"app:{asset.get('provider')}:{asset.get('id')}".lower()
    if k == "ip":
        return f"ip:{asset.get('ip')}"
    if k == "cidr":
        return f"cidr:{asset.get('cidr')}"
    if k == "other":
        return f"other:{asset.get('id')}".lower()
    return ""


def _same_bucket(scope_asset: dict, query: dict) -> bool:
    if query.get("kind") != "bucket":
        return False
    if scope_asset.get("provider") != query.get("provider"):
        return False
    if scope_asset.get("provider") == "azure":
        return (str(scope_asset.get("account") or "").lower() == str(query.get("account") or "").lower()
                and str(scope_asset.get("container") or "").lower() == str(query.get("container") or "").lower())
    return str(scope_asset.get("bucket") or "").lower() == str(query.get("bucket") or "").lower()


def _bare_host_of(reg: str) -> str:
    """Registry host without a :port suffix (IPv6 is not a registry name here)."""
    r = str(reg or "").lower()
    return r.split(":", 1)[0] if r.count(":") == 1 else r


def _same_container(scope_asset: dict, query: dict) -> bool:
    if query.get("kind") != "container":
        return False
    a_key = str(scope_asset.get("registry_key") or scope_asset.get("registry") or "").lower()
    q_key = str(query.get("registry_key") or query.get("registry") or "").lower()
    a_api = _bare_host_of(scope_asset.get("api_host") or "")
    q_api = _bare_host_of(query.get("api_host") or "")
    if a_key != q_key and a_api != q_api:
        return False
    return str(scope_asset.get("repo") or "").lower() == str(query.get("repo") or "").lower()


def _same_repo(scope_asset: dict, query: dict) -> bool:
    if query.get("kind") != "repo":
        return False
    h1, h2 = str(scope_asset.get("host") or "").lower(), str(query.get("host") or "").lower()
    if h1 != h2:
        return False
    p1 = str(scope_asset.get("path") or "").lower().strip("/")
    p2 = str(query.get("path") or "").lower().strip("/")
    return p2 == p1 or p2.startswith(p1 + "/")


def _auth_hosts(asset: dict) -> set[str]:
    """Hosts a registry's anonymous token service may live on for this image's scope."""
    reg = _bare_host_of(str(asset.get("registry") or ""))
    api = _bare_host_of(str(asset.get("api_host") or ""))
    out = {reg, api}
    if reg in ("docker.io", "index.docker.io", "registry-1.docker.io"):
        out |= {"docker.io", "index.docker.io", "registry-1.docker.io", "auth.docker.io"}
    if reg == "ghcr.io":
        out.add("ghcr.io")
    if reg.endswith(_AZURE_CR_SUFFIX):
        out.add(reg)
    if reg == "public.ecr.aws":
        out.add("public.ecr.aws")
    if _ECR_SUFFIX_RE.match(reg):
        out.add(reg)
    if reg == "registry.gitlab.com":
        out |= {"registry.gitlab.com", "gitlab.com"}
    if reg in ("quay.io", "gcr.io") or reg.endswith(_GCR_SUFFIXES):
        out.add(reg)
    return out


def token_path_ok(path: str) -> bool:
    p = (path or "").lower().rstrip("/")
    return p in ("/token", "/v2/token", "/v2/auth", "/oauth2/token", "/jwt/auth")


def _container_transport_match(scope_asset: dict, url: str) -> bool:
    """Registry ping (/v2/) or anonymous Bearer-token URL for the SAME scoped repository."""
    try:
        p = urlsplit(str(url or ""))
    except ValueError:
        return False
    if p.scheme.lower() not in ("http", "https"):
        return False
    host = (p.hostname or "").lower().rstrip(".")
    if not host:
        return False
    api = _bare_host_of(scope_asset.get("api_host") or "")
    reg = _bare_host_of(scope_asset.get("registry") or "")
    want_port = int(scope_asset.get("port") or 443)
    eff_port = p.port or (443 if p.scheme.lower() == "https" else 80)
    repo = str(scope_asset.get("repo") or "").lower()
    path = p.path or "/"
    if host in (api, reg) and eff_port == want_port and path.lower().rstrip("/") in ("/v2", ""):
        return True
    port_ok = eff_port in (443, 80) or (host in (api, reg) and eff_port == want_port)
    if host in _auth_hosts(scope_asset) and port_ok and token_path_ok(path):
        q = parse_qs(p.query)
        scopes = q.get("scope") or q.get("scopes") or []
        for raw in scopes:
            for part in str(raw).split():
                m = re.match(r"(?i)^repository:([^:]+):(?:pull|push|pull,push|push,pull)$", part)
                if m and m.group(1).lower() == repo:
                    return True
    return False


def _ip_of_query(query) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """The IP a scope query names: a bare IP, an ip: spec, or the host of a URL."""
    s = ""
    if isinstance(query, dict):
        if query.get("kind") == "ip":
            return _public_ip(query.get("ip"))
        if query.get("kind") == "cidr":
            return None
        s = str(query.get("spec") or query.get("host") or "")
    else:
        s = str(query or "").strip()
    if not s:
        return None
    if "://" in s:
        try:
            hp = urlsplit(s).hostname or ""
        except ValueError:
            return None
        s = hp
    else:
        s = s.split("/", 1)[0]
        if ":" in s and not re.fullmatch(r"[0-9a-fA-F:]+", s):
            s = s.split(":", 1)[0]
    return _public_ip(s)


def matches(scope_asset: dict | None, query) -> bool:
    """Does this scoped asset cover `query` (a URL string, a spec, or a parsed asset dict)?"""
    if not scope_asset:
        return False
    kind = scope_asset.get("kind")
    if kind in ("ip", "cidr"):
        # a CIDR/IP scope matches a URL whose host is an address in the range
        q_ip = _ip_of_query(query)
        if q_ip is not None:
            if kind == "ip":
                return q_ip.compressed == str(scope_asset.get("ip") or "")
            try:
                net = ipaddress.ip_network(str(scope_asset.get("cidr") or ""), strict=False)
            except ValueError:
                return False
            return q_ip in net
        q = query if isinstance(query, dict) else from_any(str(query or ""))
        if q and q.get("kind") == "cidr" and kind == "cidr":
            try:
                return ipaddress.ip_network(str(q.get("cidr")), strict=False).subnet_of(
                    ipaddress.ip_network(str(scope_asset.get("cidr")), strict=False))
            except (ValueError, TypeError):
                return False
        return False
    q = query if isinstance(query, dict) else from_any(str(query or ""))
    if kind == "bucket":
        return bool(q and _same_bucket(scope_asset, q))
    if kind == "container":
        if q and _same_container(scope_asset, q):
            return True
        return _container_transport_match(scope_asset, str(query if not isinstance(query, dict) else ""))
    if kind == "repo":
        return bool(q and _same_repo(scope_asset, q))
    if kind == "app":
        return bool(q and q.get("kind") == "app"
                    and str(q.get("id") or "").lower() == str(scope_asset.get("id") or "").lower())
    if kind == "other":
        return bool(q and q.get("kind") == "other"
                    and str(q.get("id") or "").lower() == str(scope_asset.get("id") or "").lower())
    return False


# --------------------------------------------------------------------------- floor / display
def floor(asset: dict | None) -> str:
    """Why this parsed asset can never be a hunt target ('' = it can)."""
    if not asset:
        return "that is not a bucket, container, repo, app, IP, CIDR or named asset"
    kind = asset.get("kind")
    host = str(asset.get("host") or "")
    if kind == "ip":
        if not asset.get("public"):
            return (f"{asset.get('ip')} is a private, reserved or non-public IP address: an IP hunt names a "
                    "public address")
        return ""
    if kind == "cidr":
        if not asset.get("public"):
            return (f"{asset.get('cidr')} is a private, reserved or too-large range: a CIDR hunt names a public "
                    "range of at most /16 (65536 addresses)")
        return ""
    if kind in ("bucket", "container", "repo"):
        if not host:
            return "that asset has no host"
        for h in [host] + list(asset.get("hosts") or []):
            if not h:
                continue
            why = host_floor(h)
            if why:
                return why
    return ""


def label(asset: dict | None) -> str:
    if not asset:
        return ""
    return str(asset.get("spec") or asset.get("host") or "")


def display_host(asset: dict | None) -> str:
    """The `host` field of an endpoint profile: a hostname when it has one, else the identifier."""
    if not asset:
        return ""
    if asset.get("host"):
        return str(asset["host"])
    if asset.get("kind") == "app":
        return "app-" + str(asset.get("id") or "")
    if asset.get("kind") == "other":
        return "asset-" + re.sub(r"[^A-Za-z0-9_.-]+", "-", str(asset.get("id") or ""))
    return str(asset.get("spec") or "")


def handle_id(asset: dict | None) -> str:
    """The stable identifier a deterministic `endpoint-<id>` handle is built from.

    Two spellings of the same asset (s3://bucket and https://bucket.s3.us-east-1.amazonaws.com)
    must land on ONE engagement, and two assets on the same platform (two GHCR repos, two GitHub
    repos, two Azure containers) must not collide on the shared registry hostname."""
    if not asset:
        return ""
    kind = asset.get("kind")
    if kind == "bucket":
        if asset.get("provider") == "azure":
            return f"{asset.get('account')}-{asset.get('container')}"
        return str(asset.get("host") or "")
    if kind == "container":
        return f"{asset.get('registry_key') or asset.get('registry')}-{str(asset.get('repo') or '').replace('/', '-')}"
    if kind == "repo":
        return f"{asset.get('host')}/{asset.get('path')}"
    if kind == "app":
        return "app-" + str(asset.get("id") or "")
    if kind == "ip":
        return str(asset.get("ip") or "")
    if kind == "cidr":
        return "cidr-" + str(asset.get("cidr") or "")
    if kind == "other":
        return "asset-" + str(asset.get("id") or "")
    return str(asset.get("spec") or "")


def hosts_for_scope(asset: dict | None) -> list[str]:
    """Hostnames a bash command may use for this asset (only the ones that are exactly this asset)."""
    if not asset:
        return []
    return [h for h in (asset.get("hosts") or []) if h]


def scope_rows(asset: dict) -> list[str]:
    """The typed scope row(s) for a minted asset, plus safe exact-host rows for the bash hook."""
    kind = asset.get("kind")
    if kind == "bucket":
        prov = asset.get("provider")
        if prov == "aws":
            reg = str(asset.get("region") or "")
            rows = [f"BUCKET s3://{asset.get('bucket')}" + (f"?region={reg}" if reg else "")]
        elif prov == "gcp":
            rows = [f"BUCKET gs://{asset.get('bucket')}"]
        else:
            rows = [f"BUCKET az://{asset.get('account')}/{asset.get('container')}"]
        rows += ["=" + h for h in hosts_for_scope(asset)]
        return rows
    if kind == "container":
        return [f"CONTAINER {asset.get('registry')}/{asset.get('repo')}" +
                (f"@{asset.get('digest')}" if asset.get("digest") else f":{asset.get('tag') or 'latest'}")]
    if kind == "repo":
        return [f"REPO {asset.get('host')}/{asset.get('path')}"]
    if kind == "app":
        return [f"APP {asset.get('id')}"]
    if kind == "ip":
        return [f"IP {asset.get('ip')}"]
    if kind == "cidr":
        return [f"CIDR {asset.get('cidr')}"]
    if kind == "other":
        return [f"ASSET {asset.get('id')}"]
    return []


def hunt_hint(asset: dict | None) -> str:
    """One paragraph the system prompt gives the model for this asset kind."""
    if not asset:
        return ""
    kind = asset.get("kind")
    if kind == "bucket":
        prov = {"aws": "AWS S3", "gcp": "Google Cloud Storage",
                "azure": "Azure Blob Storage"}.get(asset.get("provider"), "object storage")
        return (f"OBJECT STORAGE BUCKET ({prov}): use bucket_probe with program=<handle>. action=check runs the "
                "read-only exposure sweep (listing, location, ACL, policy, website, CORS, lifecycle, encryption, "
                "versioning, logging, tagging); action=list|get reads objects; action=put writes a test object and "
                "asks for approval first. Nothing else is in scope: not another bucket, not the provider console. "
                "Findings to prove: anonymous list/read/write, public ACL or policy, website hosting, permissive "
                "CORS, exposed presigned URLs, object-level access control gaps.")
    if kind == "container":
        return ("CONTAINER IMAGE: use container_probe with program=<handle>. action=inspect resolves the registry "
                "auth challenge anonymously, lists tags, reads the manifest and image config (env NAMES only "
                "unless show_values=true, user, entrypoint, ports, labels, history) and reports layers; action=tags, "
                "action=manifest, action=config and action=layers (capped download + secret/file scan) are also "
                "available. Never push, delete or modify an image or tag. Findings to prove: leaked credentials in "
                "config/layers, overly broad registry visibility, unsigned or mutable production tags, exposed "
                "build args, vulnerable or unexpected packages/binaries inside the layers.")
    if kind == "repo":
        return ("SOURCE REPOSITORY: clone it shallow with git into targets/<handle>/recon/source/ and review the "
                "code with grep/read_file/sast/find_symbol/repo_map; /re on a release binary. Only this repository "
                "is in scope: not the code host, not sibling repositories or forks. Findings to prove: secrets, "
                "authz gaps, injection sinks, CI/workflow weaknesses, vulnerable dependencies with a reachable path.")
    if kind == "app":
        return ("MOBILE APP PACKAGE: no live host is in scope. Use web_search/osint for the store listing and "
                "package metadata; if the operator supplies an APK/IPA, analyse it with /re (static only). Only "
                "this package id is in scope; do not upload, install or contact third-party services.")
    if kind in ("ip", "cidr"):
        return ("IP ADDRESS / RANGE: use http_request, sweep or host_sweep on addresses inside the range only; "
                "no brute force, no flooding, and no port scanning of anything outside the scope. Findings to "
                "prove: exposed services, auth bypass, default credentials, internal-service reachability.")
    return ("NAMED ASSET: no live host was minted for it. Research it with web_search/osint and keep to the asset "
            "the operator named; do not treat any other host as in scope.")


# --------------------------------------------------------------------------- probe URL builders
def bucket_probe_urls(asset: dict, action: str = "check", key: str = "", prefix: str = "",
                      max_keys: int = 20) -> list[tuple[str, str, str, str | None]]:
    """[(label, method, url, body)] for bucket_probe. Read-only actions never include a write."""
    if asset.get("kind") != "bucket":
        return []
    n = max(1, min(int(max_keys or 20), 1000))
    prov = asset.get("provider")
    k = str(key or "").lstrip("/")
    q = lambda **kw: "?" + urlencode(kw)  # noqa: E731
    out: list[tuple[str, str, str, str | None]] = []
    if prov == "aws":
        base = str(asset.get("base") or "").rstrip("/")
        pfx = prefix or asset.get("prefix") or ""
        if action == "check":
            out += [
                ("list", "GET", base + "/" + q(**{"list-type": "2", "max-keys": 10}), None),
                ("location", "GET", base + "/?location", None),
                ("acl", "GET", base + "/?acl", None),
                ("policy", "GET", base + "/?policy", None),
                ("website", "GET", base + "/?website", None),
                ("cors", "GET", base + "/?cors", None),
                ("lifecycle", "GET", base + "/?lifecycle", None),
                ("encryption", "GET", base + "/?encryption", None),
                ("versioning", "GET", base + "/?versioning", None),
                ("logging", "GET", base + "/?logging", None),
                ("tagging", "GET", base + "/?tagging", None),
                ("object-lock", "GET", base + "/?object-lock", None),
                ("ownership", "GET", base + "/?ownershipControls", None),
                ("accelerate", "GET", base + "/?accelerate", None),
            ]
        elif action == "list":
            args = {"list-type": "2", "max-keys": n}
            if pfx:
                args["prefix"] = pfx
            out.append(("list", "GET", base + "/" + q(**args), None))
        elif action == "get":
            if k:
                out.append(("get", "GET", base + "/" + quote(k, safe="/"), None))
        elif action == "head":
            if k:
                out.append(("head", "HEAD", base + "/" + quote(k, safe="/"), None))
        elif action == "put":
            out.append(("put", "PUT", base + "/" + quote(k or "gnoc-write-test.txt", safe="/"), "__BODY__"))
        return out
    if prov == "gcp":
        b = str(asset.get("bucket") or "")
        json_base = f"https://storage.googleapis.com/storage/v1/b/{b}"
        xml_base = f"https://storage.googleapis.com/{b}"
        vhost = f"https://{b}.storage.googleapis.com"
        pfx = prefix or asset.get("prefix") or ""
        if action == "check":
            out += [
                ("metadata", "GET", json_base, None),
                ("iam", "GET", json_base + "/iam", None),
                ("list-json", "GET", json_base + "/o?maxResults=10", None),
                ("list-xml", "GET", xml_base + "?list-type=2&max-keys=10", None),
                ("vhost-root", "GET", vhost + "/", None),
            ]
        elif action == "list":
            args = {"maxResults": n}
            if pfx:
                args["prefix"] = pfx
            out.append(("list-json", "GET", json_base + "/o?" + urlencode(args), None))
            out.append(("list-xml", "GET", xml_base + "?" + urlencode({"list-type": "2", "max-keys": n,
                                                                       **({"prefix": pfx} if pfx else {})}), None))
        elif action == "get":
            if k:
                out.append(("get", "GET", f"{xml_base}/{quote(k, safe='/')}", None))
        elif action == "head":
            if k:
                out.append(("head", "HEAD", f"{xml_base}/{quote(k, safe='/')}", None))
        elif action == "put":
            out.append(("put", "PUT", f"{xml_base}/{quote(k or 'gnoc-write-test.txt', safe='/')}", "__BODY__"))
        return out
    if prov == "azure":
        base = str(asset.get("base") or "").rstrip("/")
        pfx = prefix or asset.get("prefix") or ""
        if action == "check":
            out += [
                ("list", "GET", base + "?restype=container&comp=list&maxresults=10", None),
                ("acl", "GET", base + "?restype=container&comp=acl", None),
                ("metadata", "GET", base + "?restype=container&comp=metadata", None),
            ]
        elif action == "list":
            args = {"restype": "container", "comp": "list", "maxresults": n}
            if pfx:
                args["prefix"] = pfx
            out.append(("list", "GET", base + "?" + urlencode(args), None))
        elif action == "get":
            if k:
                out.append(("get", "GET", base + "/" + quote(k, safe="/"), None))
        elif action == "head":
            if k:
                out.append(("head", "HEAD", base + "/" + quote(k, safe="/"), None))
        elif action == "put":
            out.append(("put", "PUT", base + "/" + quote(k or "gnoc-write-test.txt", safe="/"), "__BODY__"))
        return out
    return out


def container_api_urls(asset: dict) -> dict:
    """The registry base URL and the canonical repo paths for a container asset."""
    api = f"https://{asset.get('api_host')}"
    if asset.get("port"):
        api += f":{asset.get('port')}"
    repo = asset.get("repo") or ""
    ref = asset.get("ref") or "latest"
    return {"base": api, "ping": api + "/v2/", "tags": f"{api}/v2/{repo}/tags/list",
            "manifest": f"{api}/v2/{repo}/manifests/{ref}",
            "blob": lambda d: f"{api}/v2/{repo}/blobs/{d}"}


def auth_realm_allowed(asset: dict, realm_url: str) -> bool:
    """Only an https token URL on this registry's own/auth host set is followed."""
    try:
        p = urlsplit(str(realm_url or ""))
    except ValueError:
        return False
    if p.scheme.lower() != "https":
        return False
    host = (p.hostname or "").lower().rstrip(".")
    return bool(host) and host in _auth_hosts(asset)


def token_url(realm: str, service: str, scope: str, default_scope: str = "") -> str:
    """Build the anonymous token URL from a WWW-Authenticate challenge."""
    args = []
    if service:
        args.append(("service", service))
    args.append(("scope", scope or default_scope))
    sep = "&" if "?" in realm else "?"
    return realm.rstrip("?&") + sep + urlencode(args)


def invalid_reason(raw: str) -> str:
    """A readable refusal for a raw string that clearly TRIED to be an asset (s3://, docker:, ip: ...)
    but did not parse. Empty when the string is not an asset-shaped input at all."""
    s = str(raw or "").strip().strip("<>\"'`,;")
    s = s.rstrip(".,;!?)")          # keep the ':' that separates a prefix from its value
    m = re.match(r"(?i)^([a-z][a-z0-9+.-]*)(?::/?)(.*)$", s)
    if not m:
        return ""
    scheme, rest = m.group(1).lower(), m.group(2).strip()
    if scheme in ("s3", "gs", "gcs", "az", "azure", "bucket"):
        return (f"{s[:60]!r} is not a valid bucket: use s3://<bucket>, gs://<bucket>, "
                "az://<account>/<container> or a provider bucket URL (names are lowercase letters, digits, dots "
                "and hyphens, 3-63 chars)")
    if scheme in ("docker", "oci", "image", "container"):
        return (f"{s[:60]!r} is not a valid container image reference: use registry/repo[:tag|@sha256:...] "
                "(e.g. ghcr.io/org/app:latest)")
    if scheme in ("repo", "git", "git+https", "git+http", "git+ssh"):
        return (f"{s[:60]!r} is not a valid source repository: use a code-host URL "
                "(https://github.com/org/repo) or repo:<host>/<path>")
    if scheme in ("app", "android", "ios", "apple", "package"):
        return f"{s[:60]!r} is not a valid app package id (Android package name or numeric Apple app id)"
    if scheme == "ip":
        return f"{rest[:60]!r} is not a valid public IPv4/IPv6 address"
    if scheme == "cidr":
        return f"{rest[:60]!r} is not a valid public CIDR range (at most /16)"
    if scheme in ("asset", "other"):
        return f"{rest[:60]!r} is not a valid asset name (letters, digits and _.:/@+- only)"
    return ""


__all__ = [
    "KINDS", "parse_url", "parse_target", "from_any", "key_identity", "matches", "floor",
    "label", "display_host", "handle_id", "hosts_for_scope", "scope_rows", "hunt_hint", "host_floor",
    "hostname_ok", "bucket_probe_urls", "container_api_urls", "auth_realm_allowed", "token_url",
    "token_path_ok", "invalid_reason",
]
