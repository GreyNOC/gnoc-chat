#!/usr/bin/env python3
"""Asset hunt tools: bucket_probe and container_probe.

These are the tools for the non-host assets an operator can scope with /endpoint / hunt:
  * bucket_probe    - object storage (AWS S3, GCS, Azure Blob): read-only exposure sweep, list, get,
                      and a write test that goes through the normal approval + capture path.
  * container_probe - OCI/Docker image: registry v2 ping, tags, manifest, image config (env values
                      hidden by default), and a capped layer download + secret/file scan.

Every request goes through gnoc_tools.net._program_gate (lib_scope, policy, NOSECRET leak check) and
net._send (rate, identification header, raw capture, receipt) - or, for binary layer blobs, a bounded
urllib fetch after the same gate plus a sealed metadata capture. Nothing here follows an off-host
redirect or talks to a host outside the scoped asset.
"""
from __future__ import annotations

import contextlib
import gzip
import io
import json
import os
import re
import tarfile
import time
import urllib.error
import urllib.request

from gnoc_core.state import STATE

MANIFEST_ACCEPT = ", ".join([
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
])
BUCKET_ACTIONS = ("check", "list", "get", "head", "put")
CONTAINER_ACTIONS = ("inspect", "ping", "tags", "manifest", "config", "layers")

_CHAL_PARAM = re.compile(r'([A-Za-z_][A-Za-z0-9_-]*)="([^"]*)"')
_XML_CODE = re.compile(r"<Code>([^<]{1,120})</Code>")
_SECRET_PATTERNS = (
    ("aws-access-key", re.compile(r"\b(AKIA[0-9A-Z]{16})\b")),
    ("private-key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")),
    ("github-token", re.compile(r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("gitlab-token", re.compile(r"\bglpat-[A-Za-z0-9_-]{16,}\b")),
    ("slack-token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("api-key-assignment", re.compile(r"(?i)\b(?:password|passwd|pwd|secret|token|api[_-]?key)\s*[:=]\s*['\"]?([^\s'\"#]{8,})")),
    ("credential-url", re.compile(r"https?://[^/\s:@]+:[^/\s@]+@")),
)
_INTERESTING_PATH = re.compile(
    r"(?i)(?:^|/)(?:\.env(?:\..*)?|\.npmrc|\.pypirc|\.netrc|id_rsa|id_ed25519|kubeconfig|"
    r"\.aws/credentials|\.docker/config\.json|\.git/config|secrets?\.(?:json|ya?ml|txt)|"
    r"credentials?(?:\..*)?|config\.json|application\.properties|appsettings(?:\..*)?\.json|"
    r"[^/]*\.(?:pem|key|pfx|p12|jks))$")


def _now_iso():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _header(resp, name):
    for k, v in ((resp or {}).get("headers") or {}).items():
        if str(k).lower() == name.lower():
            return str(v)
    return ""


def _short(text, n=260):
    return re.sub(r"\s+", " ", str(text or "")).strip()[:n]


def _xml_code(body):
    m = _XML_CODE.search(str(body or ""))
    return m.group(1) if m else ""


def _json_code(body):
    try:
        j = json.loads(str(body or ""))
    except (TypeError, ValueError):
        return ""
    if not isinstance(j, dict):
        return ""
    err = j.get("error")
    if isinstance(err, dict):
        return str(err.get("message") or err.get("code") or "")[:120]
    if isinstance(err, str):
        return err[:120]
    return str(j.get("message") or j.get("code") or "")[:120]


def _state_ws():
    return STATE.ws


def _scope_assets(program):
    from bbtools import lib_scope
    scope = os.path.join(_state_ws(), "targets", program, "SCOPE.txt")
    if not os.path.isfile(scope):
        return []
    try:
        return lib_scope.parse_scope_assets(scope)
    except Exception:  # noqa: BLE001 - an unreadable scope allows nothing
        return []


def _resolve_asset(kind, target, program):
    import gnoc_assets as A
    assets = [a for a in _scope_assets(program) if a.get("kind") == kind]
    if not assets:
        return None, (f"refused: {program} has no {kind} in its SCOPE.txt (name one with /endpoint <{kind}> "
                      f"or hunt <{kind} target>)")
    if not target:
        if len(assets) != 1:
            return None, (f"pass target=<one of them>: {program} has {len(assets)} {kind} assets in scope: "
                          + ", ".join(A.label(a) for a in assets[:8]))
        return assets[0], ""
    want = A.parse_target(target, allow_bare=True)
    if want is None:
        want = A.from_any(target)
    low = str(target).strip().lower()
    hits = []
    for a in assets:
        if (want is not None and A.matches(a, want)) or A.matches(a, target):
            hits.append(a)
        elif low in {str(a.get("bucket") or "").lower(), str(a.get("spec") or "").lower(),
                     str(a.get("label") or "").lower(), str(a.get("container") or "").lower()}:
            hits.append(a)
    if not hits:
        return None, (f"refused: {target!r} is not an in-scope {kind} for {program} "
                      f"(in scope: {', '.join(A.label(a) for a in assets[:8])})")
    if len(hits) > 1:
        return None, (f"refused: {target!r} matches {len(hits)} in-scope {kind} assets; pass the exact one: "
                      + ", ".join(A.label(a) for a in hits[:8]))
    return hits[0], ""


def _http(program, url, method="GET", headers=None, body=None):
    """One gated request through the standard gate+capture path. Returns (resp, raw_rel, error)."""
    import gnoc_hunt
    import gnoc_tools.net as net
    try:
        pol, err = net._program_gate(program, url)
    except Exception as e:  # noqa: BLE001 - a gate failure is a refusal
        return None, "", f"gate error: {type(e).__name__}: {e}"
    if err:
        return None, "", str(err)
    try:
        r, rel = net._send(program, pol, url, method, headers or {}, body)
    except Exception as e:  # noqa: BLE001 - report, never crash the tool
        return None, "", net._net_fail(f"{method} {url}", e)
    with contextlib.suppress(Exception):
        gnoc_hunt.log_probe(program, "", rel)
    return r, rel, ""


def _bearer_params(www):
    if not www or "bearer" not in www.lower():
        return None
    return {k.lower(): v for k, v in _CHAL_PARAM.findall(www)}


def _registry_fetch(program, asset, url, headers, notes, caps):
    """GET a registry URL; on a Bearer 401 request an anonymous token for the SAME scoped repo and
    retry once. Returns (resp, raw_rel, error). The token itself is never printed."""
    import gnoc_assets as A
    r, rel, err = _http(program, url, "GET", headers)
    if err:
        return None, "", err
    caps.append(rel)
    if r.get("status") != 401:
        return r, rel, ""
    www = _header(r, "www-authenticate")
    params = _bearer_params(www)
    if params is None:
        notes.append(f"HTTP 401: {_short(www, 160) or 'no WWW-Authenticate header'} (not a Bearer challenge)")
        return r, rel, ""
    realm = params.get("realm") or ""
    service = params.get("service") or ""
    scope = params.get("scope") or f"repository:{asset.get('repo')}:pull"
    if not A.auth_realm_allowed(asset, realm):
        notes.append(f"HTTP 401: token realm {realm or '(none)'} is not an allowed auth host for this registry")
        return r, rel, ""
    turl = A.token_url(realm, service, scope, default_scope=f"repository:{asset.get('repo')}:pull")
    tr, trel, terr = _http(program, turl, "GET", {})
    if terr:
        notes.append(f"anonymous token request failed: {terr}")
        return r, rel, ""
    caps.append(trel)
    tok = ""
    try:
        j = json.loads(tr.get("body") or "{}")
        tok = str(j.get("token") or j.get("access_token") or "")
    except (TypeError, ValueError):
        tok = ""
    if not tok:
        notes.append(f"anonymous token request answered HTTP {tr.get('status')} without a token")
        return r, rel, ""
    h2 = dict(headers or {})
    h2["Authorization"] = "Bearer " + tok
    r2, rel2, err2 = _http(program, url, "GET", h2)
    if err2:
        notes.append(f"retry with anonymous token failed: {err2}")
        return r, rel, ""
    caps.append(rel2)
    return r2, rel2, ""


def _fetch_bytes(program, url, headers=None, max_bytes=2_000_000):
    """Bounded raw GET for binary blobs (bh.req decodes text and would corrupt a gzip layer).

    The same _program_gate runs first (scope, policy, provenance, internal-IP floor); redirects are
    NOT followed (an off-host Location is reported, never chased); the body is capped at max_bytes.
    Returns (status, headers_dict, data_bytes, final_url, error).
    """
    import gnoc_tools.net as net
    try:
        pol, err = net._program_gate(program, url)
    except Exception as e:  # noqa: BLE001
        return None, {}, b"", url, f"gate error: {type(e).__name__}: {e}"
    if err:
        return None, {}, b"", url, str(err)
    hdrs = dict(headers or {})
    with contextlib.suppress(Exception):
        hdrs = net._apply_carrier(hdrs, pol)     # the programme's identification header on a raw fetch too
    with contextlib.suppress(Exception):
        net._leak_check(url, hdrs, None)
    with contextlib.suppress(Exception):         # same per-program rate gap as _send
        gap = 1.0 / max(float(pol.get("rps") or 1.0), 0.1)
        wait = STATE.last_http.get(program, 0) + gap - time.time()
        if wait > 0:
            time.sleep(min(wait, 5.0))
        STATE.last_http[program] = time.time()
    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None
    opener = urllib.request.build_opener(_NoRedirect)
    req = urllib.request.Request(url, headers=hdrs, method="GET")
    status, rh, data = None, {}, b""
    try:
        with opener.open(req, timeout=30) as resp:
            status = resp.status
            rh = {str(k): str(v) for k, v in (resp.headers.items() if resp.headers else [])}
            data = resp.read(max_bytes + 1)
    except urllib.error.HTTPError as e:
        status = e.code
        rh = {str(k): str(v) for k, v in (e.headers.items() if e.headers else [])}
        with contextlib.suppress(Exception):
            data = e.read(max_bytes + 1)
    except Exception as e:  # noqa: BLE001
        return None, {}, b"", url, net._net_fail("blob fetch", e)
    if len(data) > max_bytes:
        data = data[:max_bytes]
        rh["X-Gnoc-Truncated"] = str(max_bytes)
    # sealed metadata capture + receipt (the blob itself is never stored in the capture JSON)
    with contextlib.suppress(Exception):
        net._capture(program, "GET", url, hdrs, None,
                     {"status": status, "headers": rh,
                      "body": f"<binary {len(data)} bytes, not stored; max_bytes={max_bytes}>", "via": "direct"},
                     extra={"binary": True, "captured_bytes": len(data)})
    return status, rh, data, url, ""


def _strip_bearer(headers):
    return {k: v for k, v in (headers or {}).items() if str(k).lower() != "authorization"}


# --------------------------------------------------------------------------- bucket_probe
def t_bucket_probe(ctx, target=None, program=None, action="check", key="", prefix="", max_keys=20,
                   body="", headers=None):
    """Object-storage bucket hunt: read-only exposure sweep, list/get, or a write test (asks first)."""
    import gnoc_assets as A
    import bbtools.lib_scope as lib_scope
    program = program or getattr(ctx, "program", "") or (getattr(ctx, "s", {}) or {}).get("program", "")
    if not program or not os.path.isfile(os.path.join(_state_ws(), "targets", str(program), "SCOPE.txt")):
        return ("bad arguments: bucket_probe needs an active hunt program with a SCOPE.txt that holds a BUCKET "
                "row (run /endpoint s3://bucket or hunt s3://bucket first)")
    act = str(action or "check").strip().lower()
    if act not in BUCKET_ACTIONS:
        return f"bad arguments: action must be one of {', '.join(BUCKET_ACTIONS)}; got {act!r}"
    if act in ("get", "put") and not str(key or "").strip():
        return f"bad arguments: key=<object key> is required for action={act}"
    try:
        max_keys = max(1, min(int(max_keys or 20), 1000))
    except (TypeError, ValueError):
        return "bad arguments: max_keys must be an integer 1-1000"
    asset, why = _resolve_asset("bucket", target, str(program))
    if asset is None:
        return why
    extra = {}
    if isinstance(headers, dict):
        extra = {str(k): str(v) for k, v in headers.items()}
    elif headers not in (None, ""):
        return "bad arguments: headers must be an object of name: value strings"
    reqs = A.bucket_probe_urls(asset, act, key=str(key or ""), prefix=str(prefix or ""), max_keys=max_keys)
    if not reqs:
        return f"nothing to send: bucket_probe action={act} produced no request for {A.label(asset)}"
    out = [f"bucket_probe {A.label(asset)}  action={act}  provider={asset.get('provider')}"]
    for label, method, url, body_tpl in reqs:
        ok, ok_why = lib_scope.program_allows(url, str(program), _state_ws())
        if not ok:
            out.append(f"  {label:<10} SKIPPED (gate: {ok_why})  {url}")
            continue
        hdrs = dict(extra)
        payload = None
        if method == "PUT":
            payload = body if body not in (None, "") else "gnoc-bucket-write-test\n"
            hdrs.setdefault("Content-Type", "text/plain")
            if asset.get("provider") == "azure":
                hdrs.setdefault("x-ms-blob-type", "BlockBlob")
                hdrs.setdefault("x-ms-version", "2021-12-02")
        r, rel, err = _http(str(program), url, method, hdrs, payload)
        if err:
            out.append(f"  {label:<10} FAILED {err}")
            if not r:
                continue
        if r is None:
            continue
        status = r.get("status")
        body_txt = r.get("body") or ""
        code = _xml_code(body_txt) or _json_code(body_txt)
        line = f"  {label:<10} HTTP {status} len={r.get('len')}  {url}"
        if code:
            line += f"  [{code}]"
        if rel:
            line += f"  raw={rel}"
        out.append(line)
        if act in ("list", "get") and status and 200 <= int(status) < 400:
            out.append("    " + _short(body_txt, 900))
        elif status and 200 <= int(status) < 400 and act != "put":
            out.append("    " + _short(body_txt, 240))
        elif status and int(status) >= 400 and not code:
            out.append("    " + _short(body_txt, 160))
    if act == "put":
        out.append("  note: PUT is a write; it was sent with the normal approval/auto rules. Delete the test object"
                   " only with explicit approval.")
    return "\n".join(out)


# --------------------------------------------------------------------------- container_probe
def _manifest_lines(data):
    mt = str(data.get("mediaType") or "")
    if isinstance(data.get("manifests"), list):
        out = [f"  index/list ({mt or 'unknown'}) with {len(data['manifests'])} platform manifest(s):"]
        for m in data["manifests"][:20]:
            plat = m.get("platform") or {}
            out.append(f"    {plat.get('os', '?')}/{plat.get('architecture', '?')}  {m.get('digest', '')}"
                       f"  ({m.get('size', '?')} bytes)")
        return out
    out = [f"  manifest ({mt or 'unknown'})"]
    cfg = data.get("config") or {}
    if cfg:
        out.append(f"    config: {cfg.get('digest', '')} ({cfg.get('size', '?')} bytes)")
    layers = data.get("layers") or []
    out.append(f"    layers: {len(layers)}  total {sum(int(l.get('size') or 0) for l in layers)} bytes")
    for i, lay in enumerate(layers[:20]):
        out.append(f"      [{i}] {lay.get('mediaType', '?')} {lay.get('size', '?')} {lay.get('digest', '')}")
    return out


def _config_lines(cfg, show_values=False):
    c = cfg.get("config") or {}
    out = [f"  created: {cfg.get('created', '?')}  arch: {cfg.get('architecture', '?')}  os: {cfg.get('os', '?')}"]
    for k in ("User", "WorkingDir", "StopSignal"):
        if c.get(k):
            out.append(f"  {k.lower()}: {str(c[k])[:200]}")
    for k in ("Entrypoint", "Cmd"):
        if c.get(k):
            out.append(f"  {k.lower()}: {json.dumps(c[k])[:300]}")
    if c.get("ExposedPorts"):
        out.append("  exposed ports: " + ", ".join(sorted(str(x) for x in c["ExposedPorts"])[:40]))
    if c.get("Volumes"):
        out.append("  volumes: " + ", ".join(sorted(str(x) for x in c["Volumes"])[:20]))
    env = c.get("Env") or []
    if env:
        out.append(f"  env ({len(env)}):")
        try:
            import gnoc_secrets
        except Exception:  # noqa: BLE001
            gnoc_secrets = None
        for item in env[:60]:
            k, _, v = str(item).partition("=")
            secretish = bool(re.search(r"(?i)pass|secret|token|key|cred|auth|cookie|session", k))
            if show_values:
                val = gnoc_secrets.redact(v) if gnoc_secrets is not None else v
                out.append(f"    {k}={str(val)[:200]}" + ("  [secret-looking key]" if secretish else ""))
            else:
                out.append(f"    {k}=<{len(v)} chars{' redacted' if secretish else ''}>")
    labels = c.get("Labels") or {}
    if labels:
        out.append(f"  labels ({len(labels)}): " + ", ".join(
            f"{k}={str(v)[:60]}" for k, v in list(labels.items())[:20]))
    hist = cfg.get("history") or []
    if hist:
        out.append(f"  history ({len(hist)} entries):")
        for h in hist[:30]:
            cb = str(h.get("created_by") or "")[:240]
            out.append("    - " + (cb or "(empty)") + ("  [empty layer]" if h.get("empty_layer") else ""))
    rootfs = cfg.get("rootfs") or {}
    if rootfs:
        out.append(f"  rootfs diff_ids: {len(rootfs.get('diff_ids') or [])}")
    return out


def _scan_tar_bytes(data, notes):
    """List interesting paths and secret-looking strings in a tar (or tar.gz) layer, in memory only.
    Never extracts to disk and caps entries/bytes so a hostile layer cannot exhaust memory/time."""
    raw = data
    if data[:2] == b"\x1f\x8b":
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as gz:
                raw = gz.read(20_000_000)        # decompression-bomb cap; never decompress unbounded
        except Exception:  # noqa: BLE001
            notes.append(f"layer is gzip but truncated or invalid within the {len(data)}-byte cap (raise max_bytes)")
            return [], [], 0
    found_paths, secrets, scanned = [], [], 0
    try:
        tf = tarfile.open(fileobj=io.BytesIO(raw), mode="r:")
    except Exception:  # noqa: BLE001
        return [], [], len(raw)
    try:
        members = []
        for m in tf:
            if len(members) >= 3000:
                break
            members.append(m)
        for m in members:
            name = str(m.name or "").lstrip("./")
            if not name:
                continue
            if _INTERESTING_PATH.search(name) and len(found_paths) < 60:
                found_paths.append(name[:200])
            if not m.isfile() or scanned >= 4_000_000 or m.size > 500_000:
                continue
            try:
                fh = tf.extractfile(m)
                if fh is None:
                    continue
                blob = fh.read(200_000)
            except Exception:  # noqa: BLE001
                continue
            scanned += len(blob)
            text = blob.decode("utf-8", "replace")
            for pname, rx in _SECRET_PATTERNS:
                near = rx.search(text)
                if not near:
                    continue
                snippet = _short(text[max(0, near.start() - 40):near.end() + 40], 160)
                if len(secrets) < 40:
                    secrets.append((pname, name[:160], snippet))
    finally:
        with contextlib.suppress(Exception):
            tf.close()
    return found_paths, secrets, scanned


def _container_manifest(program, asset, notes, caps, ref=None):
    """Fetch the image manifest, resolving an index/list to the first linux/amd64 child."""
    import gnoc_assets as A
    api = A.container_api_urls(asset)
    want = ref or asset.get("ref") or "latest"
    url = f"{api['base']}/v2/{asset.get('repo')}/manifests/{want}"
    r, rel, err = _registry_fetch(program, asset, url, {"Accept": MANIFEST_ACCEPT}, notes, caps)
    if err:
        return None, None, err
    if not r or not (r.get("status") and 200 <= int(r["status"]) < 300):
        return None, None, ""
    try:
        data = json.loads(r.get("body") or "{}")
    except (TypeError, ValueError):
        notes.append("manifest was not valid JSON")
        return None, None, ""
    if isinstance(data, dict) and isinstance(data.get("manifests"), list) and data["manifests"]:
        pick = None
        for m in data["manifests"]:
            plat = m.get("platform") or {}
            if plat.get("os") == "linux" and plat.get("architecture") == "amd64":
                pick = m
                break
        pick = pick or data["manifests"][0]
        plat = pick.get("platform") or {}
        digest = str(pick.get("digest") or "")
        notes.append(f"index/list resolved to {plat.get('os', '?')}/{plat.get('architecture', '?')} "
                     f"{digest[:24] or '(no digest)'}")
        if not digest:
            return data, data, ""
        url2 = f"{api['base']}/v2/{asset.get('repo')}/manifests/{digest}"
        r2, _rel2, err2 = _registry_fetch(program, asset, url2, {"Accept": MANIFEST_ACCEPT}, notes, caps)
        if err2 or not r2 or not (r2.get("status") and 200 <= int(r2["status"]) < 300):
            notes.append(f"child manifest {digest[:24]} could not be fetched")
            return data, data, err2 or ""
        try:
            data = json.loads(r2.get("body") or "{}")
        except (TypeError, ValueError):
            notes.append("child manifest was not valid JSON")
            return data, data, ""
    return data, data, ""


def _container_config(program, asset, manifest, notes, caps):
    cfg_desc = (manifest or {}).get("config") or {}
    digest = str(cfg_desc.get("digest") or "")
    if not digest:
        notes.append("manifest has no config digest")
        return None
    import gnoc_assets as A
    api = A.container_api_urls(asset)
    url = f"{api['base']}/v2/{asset.get('repo')}/blobs/{digest}"
    r, rel, err = _registry_fetch(program, asset, url, {"Accept": "*/*"}, notes, caps)
    if err:
        return None
    if not r or not (r.get("status") and 200 <= int(r["status"]) < 300):
        return None
    try:
        return json.loads(r.get("body") or "{}")
    except (TypeError, ValueError):
        notes.append("image config was not valid JSON")
        return None


def _container_blob_bytes(program, asset, digest, max_bytes, notes):
    """Fetch a layer blob as raw bytes (bounded), with one anonymous Bearer retry on 401."""
    import gnoc_assets as A
    import bbtools.lib_scope as lib_scope
    api = A.container_api_urls(asset)
    url = f"{api['base']}/v2/{asset.get('repo')}/blobs/{digest}"
    ok, ok_why = lib_scope.program_allows(url, program, _state_ws())
    if not ok:
        notes.append(f"blob {digest[:24]} skipped by gate: {ok_why}")
        return None
    status, hdrs, data, _u, err = _fetch_bytes(program, url, {"Accept": "*/*"}, max_bytes)
    if err:
        notes.append(f"blob {digest[:24]} failed: {err}")
        return None
    if status == 401:
        www = next((v for k, v in hdrs.items() if str(k).lower() == "www-authenticate"), "")
        params = _bearer_params(www)
        if params is not None:
            realm = params.get("realm") or ""
            scope = params.get("scope") or f"repository:{asset.get('repo')}:pull"
            if A.auth_realm_allowed(asset, realm):
                turl = A.token_url(realm, params.get("service") or "", scope,
                                   default_scope=f"repository:{asset.get('repo')}:pull")
                tr, trel, terr = _http(program, turl, "GET", {})
                if not terr and tr:
                    try:
                        tok = str(json.loads(tr.get("body") or "{}").get("token") or
                                  json.loads(tr.get("body") or "{}").get("access_token") or "")
                    except (TypeError, ValueError):
                        tok = ""
                    if tok:
                        status, hdrs, data, _u, err = _fetch_bytes(
                            program, url, {"Accept": "*/*", "Authorization": "Bearer " + tok}, max_bytes)
                else:
                    notes.append(f"blob token request failed: {terr}")
    if status and 300 <= int(status) < 400:
        loc = next((v for k, v in hdrs.items() if str(k).lower() == "location"), "")
        notes.append(f"blob {digest[:24]} redirects to {loc[:160] or '(no Location)'}; not followed (off-host "
                     "redirects are outside the scoped registry)")
        return None
    if not status or not (200 <= int(status) < 300):
        notes.append(f"blob {digest[:24]} answered HTTP {status}")
        return None
    if hdrs.get("X-Gnoc-Truncated"):
        notes.append(f"blob {digest[:24]} truncated at {hdrs.get('X-Gnoc-Truncated')} bytes for the scan cap")
    return data


def t_container_probe(ctx, target=None, program=None, action="inspect", show_values=False,
                      max_layers=8, max_bytes=2000000):
    """Container image hunt: registry auth check, tags, manifest, config (env hidden by default), layers."""
    import gnoc_assets as A
    program = program or getattr(ctx, "program", "") or (getattr(ctx, "s", {}) or {}).get("program", "")
    if not program or not os.path.isfile(os.path.join(_state_ws(), "targets", str(program), "SCOPE.txt")):
        return ("bad arguments: container_probe needs an active hunt program with a SCOPE.txt that holds a "
                "CONTAINER row (run /endpoint ghcr.io/org/app:tag or hunt ghcr.io/org/app:tag first)")
    act = str(action or "inspect").strip().lower()
    if act not in CONTAINER_ACTIONS:
        return f"bad arguments: action must be one of {', '.join(CONTAINER_ACTIONS)}; got {act!r}"
    try:
        max_layers = max(0, min(int(max_layers if max_layers is not None else 8), 30))
        max_bytes = max(100_000, min(int(max_bytes if max_bytes is not None else 2_000_000), 20_000_000))
    except (TypeError, ValueError):
        return "bad arguments: max_layers and max_bytes must be integers"
    asset, why = _resolve_asset("container", target, str(program))
    if asset is None:
        return why
    api = A.container_api_urls(asset)
    notes, caps, out = [], [], []
    out.append(f"container_probe {A.label(asset)}  action={act}  registry={asset.get('registry')}")
    if act in ("inspect", "ping"):
        r, rel, err = _registry_fetch(str(program), asset, api["ping"], {"Accept": "application/json"}, notes, caps)
        if err:
            out.append(f"  ping FAILED: {err}")
        elif r is not None:
            www = _header(r, "www-authenticate")
            out.append(f"  ping: HTTP {r.get('status')}  {api['ping']}"
                       + (f"  raw={rel}" if rel else "")
                       + (f"  challenge={_short(www, 120)}" if www else ""))
        if act == "ping":
            return _finish_container(out, notes, caps)
    if act in ("inspect", "tags"):
        r, rel, err = _registry_fetch(str(program), asset, api["tags"], {"Accept": "application/json"}, notes, caps)
        if err:
            out.append(f"  tags FAILED: {err}")
        elif r is not None:
            tags = []
            with contextlib.suppress(Exception):
                tags = list(json.loads(r.get("body") or "{}").get("tags") or [])
            line = f"  tags: HTTP {r.get('status')}  count={len(tags)}"
            if rel:
                line += f"  raw={rel}"
            out.append(line)
            if tags:
                out.append("    " + ", ".join(str(t) for t in tags[:50])
                           + (f" ... (+{len(tags) - 50})" if len(tags) > 50 else ""))
        if act == "tags":
            return _finish_container(out, notes, caps)
    if act in ("inspect", "manifest", "config", "layers"):
        manifest, data, merr = _container_manifest(str(program), asset, notes, caps)
        if merr:
            out.append(f"  manifest FAILED: {merr}")
        elif manifest is None:
            out.append("  manifest: not fetched (see notes)")
        else:
            out.append("  manifest:")
            out += _manifest_lines(data if isinstance(data, dict) else manifest)
        if act == "manifest":
            return _finish_container(out, notes, caps)
        cfg = _container_config(str(program), asset, manifest, notes, caps) if manifest else None
        if cfg is not None:
            out.append("  image config:")
            out += _config_lines(cfg, show_values=bool(show_values))
        elif manifest is not None:
            out.append("  image config: not fetched (see notes)")
        if act == "config":
            return _finish_container(out, notes, caps)
        if act == "layers":
            layers = (manifest or {}).get("layers") or []
            if not layers:
                out.append("  layers: none in the manifest")
            else:
                out.append(f"  layer scan (max_layers={max_layers}, max_bytes={max_bytes}):")
                for i, lay in enumerate(layers[:max_layers]):
                    digest = str(lay.get("digest") or "")
                    out.append(f"  layer[{i}] {lay.get('size', '?')} bytes {digest}")
                    if not digest:
                        continue
                    blob = _container_blob_bytes(str(program), asset, digest, max_bytes, notes)
                    if blob is None:
                        continue
                    paths, secrets, scanned = _scan_tar_bytes(blob, notes)
                    out.append(f"    scanned {scanned} bytes in memory; interesting paths: {len(paths)}; "
                               f"secret-like hits: {len(secrets)}")
                    for p in paths[:25]:
                        out.append(f"      path: {p}")
                    for pname, pth, snip in secrets[:20]:
                        out.append(f"      SECRET-LIKE [{pname}] {pth}: {snip}")
                if len(layers) > max_layers:
                    out.append(f"    ... {len(layers) - max_layers} layer(s) not downloaded (max_layers={max_layers})")
    return _finish_container(out, notes, caps)


def _finish_container(out, notes, caps):
    if notes:
        out.append("  notes:")
        for n in notes[:30]:
            out.append("    - " + _short(n, 240))
    if caps:
        shown = [c for c in caps if c]
        out.append(f"  captures: {len(shown)} request(s) saved")
        for rel in shown[:12]:
            out.append("    raw=" + str(rel))
    return "\n".join(out)




# --------------------------------------------------------------------------- gnoc code / CLI bridge
_ASSET_CLI_USAGE = """usage:
  gnoc asset bucket <check|list|get|head> [--program H] [--target ASSET] [--key K] [--prefix P] [--max-keys N]
  gnoc asset container <inspect|ping|tags|manifest|config|layers> [--program H] [--target ASSET]
                       [--show-values] [--max-layers N] [--max-bytes N]
  gnoc asset brief [--program H] [--target ASSET] [--goal TEXT]

These are the same bucket_probe / container_probe tools gnoc chat uses, from a shell: gnoc code
--endpoint <asset> pins HUNT_TARGET and uses them in its task brief. The program is --program, else
$HUNT_TARGET, else the single asset profile in the workspace; the exact asset scope in
targets/<program>/SCOPE.txt is enforced through the same Python gate as the chat tools.
bucket 'put' is a write: it is refused without a terminal and asks you to type 'put' to confirm."""


def code_brief(asset, program, rows=None, goal=""):
    """The task brief `gnoc code --endpoint <asset>` hands OpenCode.

    It carries the same per-kind asset-hunting guidance gnoc chat's ASSET HUNT block gives its lead and
    names the `gnoc asset ...` commands that run the two asset tools from bash in that session."""
    import gnoc_assets as A
    kind = str((asset or {}).get("kind") or "")
    label = A.label(asset)
    rows = list(rows) if rows is not None else A.scope_rows(asset)
    hint = A.hunt_hint(asset)
    if kind == "bucket":
        how = ("run the same tool gnoc chat uses, from bash:\n"
               "  gnoc asset bucket check                        # read-only exposure sweep\n"
               "  gnoc asset bucket list [--prefix P] [--max-keys N]\n"
               "  gnoc asset bucket get --key K                  # one object (read only)\n"
               "  gnoc asset bucket head --key K                 # metadata only\n"
               "bucket_probe 'put' is a write and is NOT available here; it needs the gnoc chat approval.")
        focus = "anonymous read/list/write, public ACL or policy, website hosting, CORS, exposed objects"
    elif kind == "container":
        how = ("run the same tool gnoc chat uses, from bash:\n"
               "  gnoc asset container inspect                   # ping + tags + manifest + config + layers\n"
               "  gnoc asset container ping | tags | manifest | config | layers\n"
               "  gnoc asset container config --show-values      # only when the values are the finding\n"
               "No writes: never push, delete or retag an image from this session.")
        focus = "leaked credentials in config/layers, broad registry visibility, mutable or unsigned tags, build args"
    elif kind == "repo":
        how = ("clone it shallow into targets/<handle>/recon/source/ with your own tools, then grep and read it; "
               "use gnoc chat's sast/find_symbol/repo_map when you want the harness's static passes.")
        focus = "secrets in history/config, authz gaps, injection sinks, CI/workflow weaknesses, risky dependencies"
    elif kind == "app":
        how = ("no live host is in scope: research the store listing and package metadata (web_search, web_fetch "
               "or osint in gnoc chat); if the operator supplies an APK/IPA, analyse it statically with /re on it.")
        focus = "client secrets, endpoint map, exported components, weak auth storage or crypto, deep links"
    elif kind in ("ip", "cidr"):
        how = ("probe ONLY the addresses in this scope with your tools (or http_request / sweep in gnoc chat): "
               "no port scan outside the range, no flooding, no brute force.")
        focus = "exposed services, auth bypass, default credentials, internal-service reachability"
    else:
        how = "no live host was minted: research the named asset (web_search or osint in gnoc chat) and stay on it."
        focus = "what the operator asked about this asset"
    out = [
        f"ASSET HUNT - one operator-authorized {kind or 'asset'} asset.",
        "",
        f"ASSET: {label}",
        f"SCOPE HANDLE: {program}  (HUNT_TARGET is set to it)",
        f"SCOPE (targets/{program}/SCOPE.txt):",
    ]
    out += ["  " + str(r) for r in rows] or ["  (no scope rows)"]
    out += [
        "IN SCOPE: exactly this asset. No sibling bucket/image/repo, no provider console, no subdomain, "
        "no other host or range.",
        "",
        "WHAT THIS IS: " + hint,
        "",
        "HOW TO WORK IT HERE: " + how,
        "",
        "There is no bug bounty program behind this: no platform export, no policy page, no filing.",
        f"Write confirmed findings with evidence under targets/{program}/; do not submit anything anywhere.",
        "FOCUS: " + (goal or focus) + ".",
    ]
    return "\n".join(out)


def _cli_pick_asset(program, target=""):
    """(asset, why, rows) for the one asset selected by --target (or the only typed asset in scope)."""
    import gnoc_assets as A
    assets = _scope_assets(program)
    if not assets:
        return None, (f"refused: {program} has no typed asset in its SCOPE.txt (name one with "
                      f"gnoc endpoint add <asset> or gnoc code --endpoint <asset>)"), []
    if target:
        want = A.parse_target(str(target), allow_bare=True) or A.from_any(str(target))
        if want is not None:
            key = A.key_identity(want)
            for a in assets:
                if A.key_identity(a) == key:
                    return a, "", A.scope_rows(a)
        return None, f"refused: {target!r} is not an asset in {program}'s SCOPE.txt", []
    if len(assets) == 1:
        return assets[0], "", A.scope_rows(assets[0])
    return None, ("pass --target <one of>: " + ", ".join(A.label(a) for a in assets[:8])), []


def cli(argv, ws=None):
    """`gnoc asset ...`: the bucket_probe / container_probe tools from a shell (gnoc code --endpoint)."""
    import sys as _sys
    import types

    argv = list(argv or [])
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(_ASSET_CLI_USAGE)
        return 0 if argv else 2
    kind = argv[0].strip().lower()
    if kind not in ("bucket", "container", "brief"):
        print(f"bad arguments: unknown asset kind {kind!r}\n" + _ASSET_CLI_USAGE)
        return 2
    action = ""
    opts = {}
    shows = False
    allowed = ("program", "target", "key", "prefix", "max_keys", "max_layers", "max_bytes", "body", "goal")
    rest = argv[1:]
    i = 0
    while i < len(rest):
        a = rest[i]
        if a in ("-h", "--help"):
            print(_ASSET_CLI_USAGE)
            return 0
        if a in ("--show-values", "--show_values"):
            shows = True
            i += 1
            continue
        if a.startswith("--"):
            key = a[2:].replace("-", "_")
            if key not in allowed:
                print(f"bad arguments: unknown option {a}\n" + _ASSET_CLI_USAGE)
                return 2
            if i + 1 >= len(rest):
                print(f"bad arguments: {a} needs a value\n" + _ASSET_CLI_USAGE)
                return 2
            opts[key] = rest[i + 1]
            i += 2
            continue
        if not action and kind != "brief":
            action = a.strip().lower()
            i += 1
            continue
        print(f"bad arguments: unexpected {a!r}\n" + _ASSET_CLI_USAGE)
        return 2

    ws = ws or os.environ.get("GNOC_WORKSPACE") or os.environ.get("GNOC_WS") or os.getcwd()
    ws = os.path.abspath(str(ws))
    STATE.ws = ws
    try:
        import gnoc_agent as G
        G.WS = ws
        G.STATE.ws = ws
    except Exception:  # noqa: BLE001 - the tool functions only need STATE.ws + ctx
        pass
    try:
        import gnoc_hunt
        gnoc_hunt.WS = ws
    except Exception:  # noqa: BLE001
        pass

    prog = str(opts.get("program") or os.environ.get("HUNT_TARGET") or "").strip()
    if not prog:
        try:
            import gnoc_endpoint as E
            cands = []
            for p in E.all_profiles(ws):
                if isinstance(p.get("asset"), dict) and not p.get("revoked"):
                    h = str(p.get("handle") or p.get("program") or "")
                    if h:
                        cands.append(h)
            prog = cands[0] if len(cands) == 1 else ""
        except Exception:  # noqa: BLE001
            prog = ""
    if not prog:
        print("refused: no asset program - pass --program <handle> or set HUNT_TARGET "
              "(gnoc code --endpoint <asset> sets it for its session)")
        return 1
    ctx = types.SimpleNamespace(program=prog, s={"program": prog}, auto=False)

    if kind == "brief":
        asset, why, rows = _cli_pick_asset(prog, str(opts.get("target") or ""))
        if asset is None:
            print(why)
            return 1
        print(code_brief(asset, prog, rows=rows, goal=str(opts.get("goal") or "")))
        return 0

    if kind == "bucket":
        if action not in BUCKET_ACTIONS:
            print(f"bad arguments: action must be one of {', '.join(BUCKET_ACTIONS)}; got {action!r}\n"
                  + _ASSET_CLI_USAGE)
            return 2
        if action == "put":
            asset, why, _rows = _cli_pick_asset(prog, str(opts.get("target") or ""))
            if asset is None:
                print(why)
                return 1
            import gnoc_assets as A
            if not _sys.stdin.isatty():
                print("refused: bucket put is a write and needs your approval at a terminal. Run it from "
                      "gnoc chat (the approval layer asks first) or from an interactive terminal.")
                return 1
            ans = input(f"PUT a test object into {A.label(asset)}? type 'put' to confirm: ").strip().lower()
            if ans != "put":
                print("refused: not confirmed; nothing was sent")
                return 1
        out = t_bucket_probe(ctx, target=opts.get("target"), action=action, key=str(opts.get("key") or ""),
                             prefix=str(opts.get("prefix") or ""), max_keys=opts.get("max_keys", 20),
                             body=opts.get("body", ""))
    else:
        if action not in CONTAINER_ACTIONS:
            print(f"bad arguments: action must be one of {', '.join(CONTAINER_ACTIONS)}; got {action!r}\n"
                  + _ASSET_CLI_USAGE)
            return 2
        out = t_container_probe(ctx, target=opts.get("target"), action=action, show_values=shows,
                                max_layers=opts.get("max_layers", 8), max_bytes=opts.get("max_bytes", 2000000))
    print(out)
    return 1 if str(out).startswith(("refused", "bad arguments", "nothing to send")) else 0


__all__ = ["t_bucket_probe", "t_container_probe", "cli", "code_brief", "BUCKET_ACTIONS", "CONTAINER_ACTIONS"]
