"""Per-turn request receipts, written by the harness, not by the model.

Why (program-24 hunt, 2026-11-25): the lead's final answer said "Probe count: 12 (6 GET + 6 OPTIONS/POST)"
when the six OPTIONS/POST sat only under "Next Probe" and were never sent (t8), and it cited a bot's capture of
app.example.com as a app.example.com result (t9). A count or a host the model writes is a claim. Every gated
request already lands in one place (gnoc_tools.net._capture); this module keeps an in-process ledger of those
captures so the end of a turn can print what was REALLY sent, by whom, and where its bytes are.

Stdlib only; gnoc_core never imports gnoc_agent.
"""
import collections
import contextvars
import os
import re
import threading
from urllib.parse import urlsplit

# Who is sending: None = the lead. run_worker sets it to the bot's tag ("bot 3", "builder") for the bot's whole
# run; contextvars ride into the tool threads gnoc_agent._parallel starts (it copies the caller's context).
ACTOR = contextvars.ContextVar("gnoc_receipt_actor", default=None)

# The tools whose turn gets a receipt block even when nothing was captured (browser / js_mine fetch outside the
# capture path; the block then says so instead of staying silent).
RECEIPT_TOOLS = frozenset({"http_request", "graphql", "probe_matrix", "race", "sweep", "host_sweep", "touch", "fingerprint",
                           "browser", "js_mine", "bucket_probe", "container_probe"})

TAG = "[RECEIPTS (harness)"   # a saved non-model note starts with this (session.INJECTED knows it)
MAX_LINES = 25

_LOCK = threading.Lock()
_SEQ = [0]
_LOG = collections.deque(maxlen=5000)


def body_error(body):
    """The first error message a JSON body carries ({"errors":[{"message":...}]} or {"error":...}), or ''.
    The initech replay 2026-11-25: the lead read a GraphQL 200 as "auth bypassed" when its body said "Workspace
    access denied. ReasonHint: Forbidden" - a 200 is not a pass (T-36), so the receipt shows the error inline."""
    try:
        d = body if isinstance(body, (dict, list)) else __import__("json").loads(str(body or ""))
    except Exception:  # noqa: BLE001 - not JSON: nothing to say
        return ""
    if isinstance(d, dict):
        errs = d.get("errors")
        if isinstance(errs, list) and errs and isinstance(errs[0], dict):
            return str(errs[0].get("message") or "error")
        if isinstance(d.get("error"), (str, dict)):
            e = d["error"]
            return str(e.get("message") if isinstance(e, dict) else e)
    return ""


def record(method, url, status, length, raw, actor=None, error=""):
    """One request that went on the wire and was captured. Never raises."""
    try:
        who = actor if actor is not None else ACTOR.get()
        with _LOCK:
            _SEQ[0] += 1
            _LOG.append({"seq": _SEQ[0], "method": str(method or "GET").upper(), "url": str(url or ""),
                         "status": status, "len": length, "raw": str(raw or ""), "actor": who,
                         "error": str(error or "")})
    except Exception:  # noqa: BLE001 - the ledger must never fail a probe that already happened
        pass


def mark():
    """The position a turn starts counting from."""
    with _LOCK:
        return _SEQ[0]


def since(start):
    with _LOCK:
        return [dict(e) for e in _LOG if e["seq"] > int(start or 0)]


# "PROBE COUNT: 8", "Probe count: 12 (6 GET ...)", "PROBES: 4", "probes fired: 3" - an explicit statement wins.
_EXPLICIT = re.compile(r"(?i)\b(?:probe\s*count|probes(?:\s+(?:fired|sent))?|requests?\s+(?:fired|sent))"
                       r"\W{0,4}\s*[:=]\W{0,4}\s*(\d{1,5})\b")
# "8 probes fired", "I fired 8 probes", "sent 6 requests". A bare "248 probes" is NOT taken: the t9 answer quoted
# "DEAD with 248 probes" from an older verdict, which is history, not a claim about this turn.
_VERBED = re.compile(r"(?i)\b(\d{1,5})\s+(?:new\s+|crafted\s+|live\s+|real\s+)?(?:probes?|requests?)\s+"
                     r"(?:were\s+)?(?:fired|sent)\b"
                     r"|\b(?:fired|sent)\s+(\d{1,5})\s+(?:new\s+|crafted\s+|live\s+|real\s+)?(?:probes?|requests?)\b")


def claimed_count(text):
    """The probe count the answer states for itself, or None. The LAST explicit statement wins (the summary line
    closes the answer); a verbed count ("8 probes fired") is the fallback."""
    t = str(text or "")
    hits = _EXPLICIT.findall(t)
    if hits:
        return int(hits[-1])
    hits = [a or b for a, b in _VERBED.findall(t)]
    return int(hits[-1]) if hits else None


# a raw capture the answer cites: "raw/202111980219", "raw/202111980219-post.json" or the bare basename
_RAWREF = re.compile(r"(?:\braw/|(?<![\w/.-]))(\d{12}(?:-[a-z0-9_]+)?)(?:\.json)?\b", re.I)
_HOSTREF = re.compile(r"\b((?:[a-z0-9-]+\.)+(?:com|net|org|io|co|ai|app|dev|cloud|gov|us|uk|de))\b", re.I)
_STATUS = re.compile(r"(?<![\w.=/-])([1-5]\d\d)(?![\w.%/-])")


def claim_mismatches(entries, answer):
    """Answer lines that cite ONE raw capture of this turn and state a status or host the capture does not carry.
    Why (initech replay 2026-11-25): the lead's table labelled raw/202111980219 "Nonsense sourceId -> 403" while
    that file was the bot's hotel request to www.initech.com. The receipt block listed the truth, the answer still
    asserted the wrong thing, and nothing compared the two. Returns [(ref, said, truth)]."""
    by = {}
    for e in entries:
        b = os.path.basename(e.get("raw") or "")
        if b:
            by[b[:-5] if b.endswith(".json") else b] = e
    out = []
    for line in str(answer or "").splitlines():
        refs = list(dict.fromkeys(m.group(1).lower() for m in _RAWREF.finditer(line)))
        if len(refs) != 1:
            continue          # none, or several captures on one line: the line cannot be tied to one byte
        ref = refs[0]
        e = by.get(ref) or next((v for k, v in by.items() if k.lower().startswith(ref)), None)
        if not e:
            continue
        rest = " ".join(w for w in _RAWREF.sub(" ", line).split() if "/" not in w and "len=" not in w.lower())
        said_st = set(_STATUS.findall(rest))
        said_host = {h.lower() for h in _HOSTREF.findall(line)}
        host = (urlsplit(e["url"]).hostname or "").lower()
        bad = []
        if said_st and str(e.get("status")) not in said_st:
            bad.append("/".join(sorted(said_st)))
        if said_host and host and host not in said_host:
            bad.append(", ".join(sorted(said_host)))
        if bad:
            path = urlsplit(e["url"]).path or "/"
            out.append((ref, " ".join(bad), f"{e['method']} {host} {_short(path, 50)} -> {e.get('status')}"))
    return out


# a route the answer names: `/items/customers`, | /v1/console | ... - two characters at least after the slash
_ROUTEREF = re.compile(r"(?<![\w.:/<-])(/[A-Za-z0-9_][A-Za-z0-9_.~%-]*(?:/[A-Za-z0-9_.~%{}:-]+)*)")
UNBACKED_MIN = 3


def unbacked_routes(entries, answer, root=""):
    """Routes the answer names that are in NO request sent this turn and in NO byte captured this turn.

    Why (program-56, 2026-12-01): the lead got a 53-byte 401 from /server/specs/oas and reported "the OAS spec
    lists these paths" with a nine-row table (/items/customers, /items/orders, ...) that it had invented a turn
    earlier, citing the capture by name. The count was right and the status was right, so nothing objected.
    Only a turn that captured something is judged, and only from UNBACKED_MIN routes up: one route named as the
    next probe is a plan, a table of them next to a capture is a claim about that capture."""
    if not entries:
        return []
    named = list(dict.fromkeys(m.rstrip(".,;:)") for m in _ROUTEREF.findall(str(answer or ""))))
    named = [r for r in named if len(r) > 3 and not re.fullmatch(r"/\d+(/\d+)*", r)]
    if len(named) < UNBACKED_MIN:
        return []
    hay = []
    for e in entries:
        hay.append(str(e.get("url") or ""))
        raw = str(e.get("raw") or "")
        if raw:
            for cand in (raw, os.path.join(root or "", raw)):
                try:
                    with open(cand, encoding="utf-8", errors="replace") as fh:
                        hay.append(fh.read(4_000_000))
                    break
                except OSError:
                    continue
    blob = "\n".join(hay).lower().replace("\\/", "/")
    missing = [r for r in named if r.lower() not in blob]
    return missing if len(missing) >= UNBACKED_MIN else []


_HTTP_CODES = frozenset("200 201 202 204 206 301 302 303 304 307 308 400 401 403 404 405 406 409 410 415 422 "
                        "429 500 501 502 503 504".split())


def path_status_mismatches(entries, answer):
    """Answer lines that name a path requested this turn next to a status NO capture of that path carries.

    Why (program-56, 2026-12-01): five GETs came back `200 len=149 Authentication required`; the answer's table
    said `/api/system/users | 401 | 108` for those five and listed nine more rows for requests never sent. The raw
    files were not cited, so claim_mismatches had nothing to tie. The path is the tie. Returns [(path, said, truth)]."""
    by = {}
    for e in entries:
        pth = (urlsplit(e.get("url") or "").path or "/").rstrip("/") or "/"
        by.setdefault(pth.lower(), set()).add(str(e.get("status")))
    out, done = [], set()
    for line in str(answer or "").splitlines():
        low = line.lower()
        for pth in sorted(by, key=len, reverse=True):
            if len(pth) < 4 or pth in done:
                continue
            m = re.search(re.escape(pth) + r"(?![\w/-])", low)
            if not m:
                continue
            said = set(_STATUS.findall(_RAWREF.sub(" ", line[m.end():]))) & _HTTP_CODES   # a length is not a status
            if said and not (said & by[pth]):
                out.append((pth, "/".join(sorted(said)), "/".join(sorted(by[pth]))))
                done.add(pth)
            break
    return out


def _short(s, n):
    s = str(s or "")
    return s if len(s) <= n else s[:n - 3] + "..."


_WIRE_CLAIM = re.compile(r"(?i)\bHTTP[ /]*(?:1\.1|2)?\s*[1-5]\d\d\b|\|\s*\**(?:HTTP\s*)?[1-5]\d\d\**\s*\|"
                         r"|->\s*[1-5]\d\d\b|\bstatus\W{1,4}[1-5]\d\d\b")
_WIRE_TARGET = re.compile(r"https?://|(?<![\w.])/[A-Za-z0-9_][\w.-]*/[\w./{}-]+")


def asserts_wire_results(answer):
    """True when the answer reports request results: two or more status statements next to a URL or a route."""
    t = str(answer or "")
    return len(_WIRE_CLAIM.findall(t)) >= 2 and bool(_WIRE_TARGET.search(t))


UNSENT = ("NOTHING WAS SENT this turn, so every status, length and body in the answer above was written by the "
          "model, not returned by a request. Treat it as NOT RUN and fire the requests for real")


def lines(entries, answer="", probe_tools_ran=False, root=""):
    """The receipt block as plain lines (no colour), or [] when this turn had nothing to show."""
    if not entries and not probe_tools_ran:
        # No probe tool was even called, and the answer is a table of statuses and bodies. That was the one
        # case with NO receipt block at all: asked for five GETs, a 9B lead made zero calls and answered with
        # five rows of invented JSON (user counts, a region list) for a host it never reached, and the
        # screen showed nothing to contradict it (program-56, 2026-12-01).
        if asserts_wire_results(answer):
            return ["receipts (harness): 0 requests this turn and no probe tool was called", "claim check: " + UNSENT]
        return []
    n = len(entries)
    bots = collections.Counter(e["actor"] for e in entries if e.get("actor"))
    lead = n - sum(bots.values())
    who = f"lead {lead}" + (f", bots {sum(bots.values())}" if bots else "")
    out = [f"receipts (harness): {n} request{'s' if n != 1 else ''} this turn - {who}"]
    if not entries:
        out[0] = ("receipts (harness): 0 captured requests this turn (a browser or js_mine fetch is not a "
                  "captured request)")
    if not entries and asserts_wire_results(answer):
        out.append("claim check: " + UNSENT)
    for e in entries[:MAX_LINES]:
        u = urlsplit(e["url"])
        path = (u.path or "/") + (("?" + u.query) if u.query else "")
        ln = e.get("len")
        raw = e.get("raw") or ""
        raw = ("raw/" + os.path.basename(raw)) if raw else "-"
        tail = f"  [{e['actor']}]" if e.get("actor") else ""
        err = f"  error: {_short(e['error'], 50)}" if e.get("error") else ""
        out.append(f"  {e['method']} {u.hostname or '?'} {_short(path, 60)} -> {e.get('status')} "
                   f"len={ln if ln is not None else '?'}{err}  raw={raw}{tail}")
    dirs = sorted({os.path.dirname(e["raw"]) for e in entries if e.get("raw")})
    if n > MAX_LINES:
        out.append(f"  +{n - MAX_LINES} more" + (f", all in {', '.join(dirs[:2])}" if dirs else ""))
    elif dirs:
        out.append(f"  raw dir: {', '.join(dirs[:2])}")
    said = claimed_count(answer)
    if said is not None and said != n:
        out.append(f"the answer says {said}; the harness counted {n}")
    for ref, said_x, truth in claim_mismatches(entries, answer)[:6]:
        out.append(f"claim check: the answer ties raw/{ref} to {said_x}; that capture is {truth}")
    wrong = path_status_mismatches(entries, answer)
    if wrong:
        out.append("claim check: the answer gives a status the capture does not carry for "
                   + "; ".join(f"{p} (said {s_}, captured {t})" for p, s_, t in wrong[:6])
                   + (" ..." if len(wrong) > 6 else ""))
    ghost = unbacked_routes(entries, answer, root)
    if ghost:
        out.append(f"claim check: {len(ghost)} route(s) the answer names are in NO request or response captured "
                   f"this turn: {', '.join(ghost[:8])}{' ...' if len(ghost) > 8 else ''} - not evidence, do not "
                   "build on them until a capture shows them")
    return out


def note(block):
    """The block as a saved non-model note: the next turn's model sees the true count, and it is never taken for
    the user's words or the model's."""
    return TAG + " - written by gnoc from the capture ledger, not by the model]\n" + "\n".join(block)
