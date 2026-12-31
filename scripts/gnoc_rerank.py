"""gnoc_rerank.py - local evidence ranking through gnoc's own engine (a reranker or an embedding model).

Research returns more candidate passages than fit in an answer. A small local cross-encoder (a reranker
served by gnoc engine's /v1/rerank) or embedding model scores each candidate against the question, so the
passages that bear on it reach the model. Everything stays on this computer by default: only the local model
server's address is asked, and nothing is sent anywhere else. When no ranking model is stored, the engine is
down, or the user turned it off (GNOC_RERANK=0), rank() returns None and the caller keeps its own lexical
ranking. That is why ranking can never break a research call.

The engine's /api/tags lists each model with its details.capabilities (since engine 1.9.0): "rerank" for a
reranker, "embedding" for an embedding model. A reranker is preferred (it scores query-document pairs
directly); an embedding model is the fallback (cosine similarity). Discovery is cached for a minute so a
research pass does not ask /api/tags for every page; a miss is cached briefly.

Settings (environment):
    GNOC_RERANK=0            turn local ranking off
    GNOC_RERANK_MODEL=name   use this model instead of choosing one from /api/tags
    GNOC_RERANK_URL=URL      model server base URL (default: the local model server, e.g. 127.0.0.1:11434)
"""
import json
import math
import os
import threading
import time
import urllib.parse
import urllib.request

DISCOVERY_TTL = 60.0
MISS_TTL = 15.0
MAX_DOCS = 48           # candidates one rank() call accepts; research keeps its candidate pool below this
MAX_CHARS = 4000        # longest single candidate sent to a model
MAX_BYTES = 16 << 20    # nothing a local model server returns for 48 short passages should pass this

_lock = threading.Lock()
_seen: dict[str, tuple[float, tuple[str | None, str | None]]] = {}   # addr -> (expires_at, (kind, model))


def enabled():
    """False when the user turned ranking off."""
    return os.environ.get("GNOC_RERANK", "1").strip().lower() not in ("0", "off", "no", "false")


def engine_url():
    """Base URL of the local model server (no trailing slash). GNOC_RERANK_URL wins; else llm_endpoints' local."""
    raw = os.environ.get("GNOC_RERANK_URL", "").strip()
    if not raw:
        try:
            import llm_endpoints
            raw = str(llm_endpoints.HOSTS.get("local") or "")
        except Exception:  # noqa: BLE001 - a standalone module import must not fail
            raw = ""
        raw = raw or os.environ.get("GNOC_LOCAL_OLLAMA") or "127.0.0.1:11434"
    raw = raw.strip().rstrip("/")
    if "://" not in raw:
        raw = "http://" + raw
    u = urllib.parse.urlsplit(raw)
    if u.scheme not in ("http", "https") or not u.netloc:
        return ""
    return urllib.parse.urlunsplit((u.scheme, u.netloc, u.path.rstrip("/"), "", ""))


def _http(url, body=None, timeout=8.0):
    """GET or POST JSON with a timeout and a response-size cap; returns the parsed JSON."""
    data = None if body is None else json.dumps(body).encode("utf-8")
    headers = {"Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method="POST" if data is not None else "GET")
    with urllib.request.urlopen(req, timeout=timeout) as r:
        raw = r.read(MAX_BYTES)
    return json.loads(raw.decode("utf-8", "replace"))


def _remember(addr, got, now):
    ttl = DISCOVERY_TTL if got and got[0] else MISS_TTL
    with _lock:
        _seen[addr] = (now + ttl, got)
    return got


def reset():
    """Forget remembered model discovery (tests, or after the user pulls or removes a model)."""
    with _lock:
        _seen.clear()


def discover(addr=None, http=None, force=False):
    """(kind, model) of the best local ranking model: ('rerank', name), ('embed', name) or (None, None)."""
    addr = (addr or engine_url()).rstrip("/")
    if not addr:
        return (None, None)
    now = time.monotonic()
    if not force:
        with _lock:
            hit = _seen.get(addr)
        if hit and now < hit[0]:
            return hit[1]
    call = http or _http
    want = os.environ.get("GNOC_RERANK_MODEL", "").strip()
    try:
        data = call(addr + "/api/tags", timeout=1.5)
    except Exception:  # noqa: BLE001 - no server, old server, or timeout: no ranking
        return _remember(addr, (None, None), now)
    rows = []
    for m in (data.get("models") if isinstance(data, dict) else None) or []:
        if not isinstance(m, dict):
            continue
        name = str(m.get("name") or m.get("model") or "")
        det = m.get("details") if isinstance(m.get("details"), dict) else {}
        caps = det.get("capabilities") or m.get("capabilities") or []
        if isinstance(caps, str):
            caps = [caps]
        if name:
            rows.append((name, {str(c).lower() for c in caps if isinstance(c, str)}))
    if want:
        for name, caps in rows:
            if name == want or name.rsplit(":latest", 1)[0] == want.rsplit(":latest", 1)[0]:
                kind = "rerank" if ("rerank" in caps or "rerank" in name.lower()) else "embed"
                return _remember(addr, (kind, name), now)
        # named by the user but not listed (yet): a reranker unless the name says embedding
        kind = "embed" if ("embed" in want.lower() or "nomic" in want.lower()) else "rerank"
        return _remember(addr, (kind, want), now)
    pick = next(((n, "rerank") for n, c in rows if "rerank" in c), None) or \
        next(((n, "embed") for n, c in rows if "embedding" in c), None)
    return _remember(addr, (pick[1], pick[0]) if pick else (None, None), now)


def _cosine(a, b):
    if not isinstance(a, list) or not isinstance(b, list) or len(a) != len(b) or not a:
        return None
    dot = na = nb = 0.0
    for x, y in zip(a, b):
        try:
            x, y = float(x), float(y)
        except (TypeError, ValueError):
            return None
        if not (math.isfinite(x) and math.isfinite(y)):
            return None
        dot += x * y
        na += x * x
        nb += y * y
    if na <= 0 or nb <= 0:
        return None
    return dot / (math.sqrt(na) * math.sqrt(nb))


def _parse_rerank(data, n):
    """Scores by input index from a /v1/rerank answer (Jina/Cohere results, TEI list or older parallel scores)."""
    if isinstance(data, list):
        rows = [(x.get("index"), x.get("score", x.get("relevance_score"))) for x in data if isinstance(x, dict)]
    elif isinstance(data, dict) and isinstance(data.get("results"), list):
        rows = [(x.get("index"), x.get("relevance_score", x.get("score")))
                for x in data["results"] if isinstance(x, dict)]
    elif isinstance(data, dict) and isinstance(data.get("scores"), list):
        rows = list(enumerate(data["scores"]))
    else:
        return None
    out = [float("-inf")] * n
    got = 0
    for idx, score in rows:
        try:
            i, s = int(idx), float(score)
        except (TypeError, ValueError):
            continue
        if 0 <= i < n and math.isfinite(s):
            out[i] = s
            got += 1
    return out if got else None


def _score_rerank(addr, model, query, docs, call, timeout):
    body = {"model": model, "query": query, "documents": docs, "top_n": len(docs)}
    data = call(addr + "/v1/rerank", body, timeout=timeout)
    return _parse_rerank(data, len(docs))


def _score_embed(addr, model, query, docs, call, timeout):
    data = call(addr + "/api/embed", {"model": model, "input": [query] + docs}, timeout=timeout)
    vecs = data.get("embeddings") if isinstance(data, dict) else None
    if not isinstance(vecs, list) or len(vecs) != len(docs) + 1:
        return None
    q, rest = vecs[0], vecs[1:]
    out = []
    for v in rest:
        s = _cosine(q, v)
        if s is None:
            return None
        out.append(s)
    return out


def rank(query, docs, http=None, addr=None, timeout=8.0):
    """Scores for `docs` against `query`, in input order, or None when local ranking cannot be used.

    A reranker model is preferred; an embedding model is the fallback. Never raises: a failure or timeout is
    simply None, leaving the caller's own ranking in place. Documents longer than MAX_CHARS are cut for scoring
    only; the caller keeps its full text."""
    if not enabled():
        return None
    q = str(query or "").strip()
    if not q or not isinstance(docs, (list, tuple)) or not docs or len(docs) > MAX_DOCS:
        return None
    items = [str(d if d is not None else "")[:MAX_CHARS] for d in docs]
    base = (addr or engine_url()).rstrip("/")
    if not base:
        return None
    call = http or _http
    kind, model = discover(base, http=call)
    if not kind or not model:
        return None
    try:
        if kind == "rerank":
            return _score_rerank(base, model, q[:MAX_CHARS], items, call, timeout)
        return _score_embed(base, model, q[:MAX_CHARS], items, call, timeout)
    except Exception:  # noqa: BLE001 - ranking is an optional improvement, never a reason to fail research
        return None
