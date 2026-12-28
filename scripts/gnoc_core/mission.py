#!/usr/bin/env python3
"""gnoc_core/mission.py - a BOUNDED red-team run: recon, inventory, hypotheses, attack, stop, report.

`/hunt` and `/redteam` are endless: they keep taking turns until he interrupts, a draft is ready,
or the agent says NEEDS:. A mission is the point-and-shoot run with an END: it walks the hunt's own
phase order (RECON -> COMPREHEND/INVENTORY -> HYPOTHESIZE -> PROBE/attack -> VERDICT), spends a
fixed budget per phase, stops on its own, and writes targets/<program>/HUNT-REPORT.md - so the
answer to "hunt this endpoint" is a report on disk, not a loop that is still running.

WHAT IS DETERMINISTIC (no model in the loop):
  * INVENTORY runs in code before the first turn: the in-scope hosts, one liveness sweep, the routes
    the seed's JS names, and recon/INVENTORY.md - a small model cannot skip recon by forgetting a
    tool call, and the model's first turn starts from facts;
  * the HYPOTHESIZE turn carries the doctrine moves (patterns/REASONING-DOCTRINE.md) that match the
    seed and the stack, so a weak model still gets a concrete mandate;
  * MISSION.json records what ran, so `/mission resume` continues instead of restarting;
  * the report is a coverage statement (in scope / captured / not tested), not a narrative.

The phases, the directive text and the ledger are gnoc_hunt's: this module never invents hunt
doctrine, it bounds, seeds and reports it. Chaining (PHASE CHAIN / CONTROL / SHIP) belongs to /hunt
and is deliberately NOT part of a mission.
"""
from __future__ import annotations

import json
import os
import re
import time

# the mission's order, and how many turns each phase may take before it is over
PHASES = ("RECON", "COMPREHEND", "HYPOTHESIZE", "PROBE", "VERDICT")
BUDGET = {"RECON": 2, "COMPREHEND": 2, "HYPOTHESIZE": 2, "PROBE": 3, "VERDICT": 1}
# `deep`: the one-shot that means it. More attack turns, more hypotheses, a second verdict pass.
BUDGET_DEEP = {"RECON": 2, "COMPREHEND": 3, "HYPOTHESIZE": 3, "PROBE": 8, "VERDICT": 2}
MAX_TURNS = 10                      # a hard cap on the whole mission, whatever the phases say
MAX_TURNS_DEEP = 20
_AFTER = {"CHAIN", "CONTROL", "SHIP", "ESCALATE"}   # beyond a mission: that is /hunt's endless loop
_PHASE = re.compile(r"PHASE\s+([A-Z]+)")
STATE = "MISSION.json"


def budgets(deep=False):
    """The per-phase budgets this mission runs on."""
    return dict(BUDGET_DEEP if deep else BUDGET)


def cap(deep=False):
    return MAX_TURNS_DEEP if deep else MAX_TURNS


def phase_of(directive):
    """The phase a directive asks for ("PHASE VERDICT PARKED H3" -> VERDICT), or ''."""
    m = _PHASE.search(str(directive or ""))
    return m.group(1) if m else ""


# ------------------------------------------------------------------ workspace helpers
def _targets(program, ws=None):
    """targets/<program>/ - taken from gnoc_hunt's WS (or an explicit ws), so a test that points
    gnoc_hunt at a temp tree keeps the mission (and its report) inside it."""
    import gnoc_hunt
    return os.path.join(ws or gnoc_hunt.WS, "targets", program)


def _scope_hosts(program):
    try:
        from bbtools import lib_scope
        import gnoc_hunt
        return lib_scope.exact_hosts(program, gnoc_hunt.WS)[:40]
    except Exception:  # noqa: BLE001
        return []


def _inventory_lines(program, ws=None):
    """The INVENTORY.md the inventory step writes, as the lines worth carrying into the report."""
    p = os.path.join(_targets(program, ws), "recon", "INVENTORY.md")
    try:
        with open(p, encoding="utf-8", errors="replace") as fh:
            return [ln.rstrip() for ln in fh if ln.strip()][:60]
    except OSError:
        return []


def _capture_files(program, limit=None, ws=None):
    """Every capture JSON on disk (targets/<p>/hunts/*/raw, nested dirs included), oldest first.

    NOT gnoc_hunt.captured_paths(): that returns the ROUTES the captures show answering, not files.
    Reading it as a file list made the digest count zero captures and the report call every host
    untested - measured 2026-12-13 against a two-capture fixture.
    """
    import gnoc_hunt
    base = os.path.join(ws or gnoc_hunt.WS, "targets", program, "hunts")
    out = []
    try:
        lanes = sorted(os.listdir(base))
    except OSError:
        return out
    for lane in lanes:
        top = os.path.join(base, lane, "raw")
        if not os.path.isdir(top):
            continue
        for d, subs, files in os.walk(top):
            subs.sort()
            for f in sorted(files):
                if f.endswith(".json"):
                    out.append(os.path.join(d, f))
    out.sort(key=lambda p: os.path.basename(p))
    return out[-limit:] if limit else out


def _captures(program):
    return len(_capture_files(program))


def _json_params(body, depth=0):
    """Top-level parameter names of a JSON body (a list is looked through once)."""
    if isinstance(body, dict):
        return [str(k) for k in body.keys()][:24]
    if isinstance(body, list):
        for x in body[:3]:
            got = _json_params(x, depth + 1)
            if got:
                return got
    return []


def capture_rows(program, limit=40):
    """The last captures on disk, parsed. A torn/odd file is skipped, never fatal."""
    import gnoc_hunt
    from urllib.parse import parse_qsl, urlsplit
    rows = []
    for p in _capture_files(program, limit=max(1, limit)):
        try:
            with open(p, encoding="utf-8", errors="replace") as fh:
                d = json.load(fh)
        except (OSError, ValueError):
            continue
        if not isinstance(d, dict):
            continue
        req, resp = d.get("request") or {}, d.get("response") or {}
        url = str(req.get("url") or "")
        try:
            parts = urlsplit(url)
            path, query = parts.path or "/", dict(parse_qsl(parts.query))
        except ValueError:
            path, query = url[:80], {}
        body = resp.get("body")
        rk = []
        if isinstance(body, str) and body[:1] in "{[": 
            try:
                rk = _json_params(json.loads(body))
            except ValueError:
                rk = []
        elif isinstance(body, (dict, list)):
            rk = _json_params(body)
        ctype = ""
        for k, v in (resp.get("headers") or {}).items() if isinstance(resp.get("headers"), dict) else []:
            if str(k).lower() == "content-type":
                ctype = str(v).split(";")[0]
        rows.append({"method": str(req.get("method") or "GET").upper(), "status": resp.get("status"),
                     "path": path, "query": list(query.keys()),
                     "req_keys": _json_params(req.get("body")) if not isinstance(req.get("body"), str)
                     else _json_params(_loads(req.get("body"))),
                     "resp_keys": rk, "ctype": ctype})
    return rows


def _loads(text):
    try:
        return json.loads(text or "")
    except (TypeError, ValueError):
        return None


def evidence_digest(program, seed="", limit=12):
    """ANALYSIS IN CODE: what the captures and the ledger actually contain, as a compact brief.

    The model's analysis is only as good as what it is shown, and a small model reads a directory
    badly. This is built from the wire, every turn: the last exchanges (method, status, path), the
    parameters seen in their URLs and JSON bodies, the response keys, the routes the inventory named,
    and the hypotheses' states. ~40 lines, never a capture body.
    """
    import gnoc_hunt
    rows = capture_rows(program)
    hyps = (gnoc_hunt.load(program) or {}).get("hypotheses") or []
    params, ids = [], []
    for r in rows:
        for name in r["query"] + r["req_keys"]:
            if name not in params:
                params.append(name)
    for r in rows:
        for name in r["resp_keys"]:
            if name not in ids:
                ids.append(name)
    lines = ["", "EVIDENCE SO FAR (built by the engine from the captures on disk, not by a model):",
             f"- captures: {len(rows)}"
             + (f" (last: {rows[-1]['method']} {rows[-1]['status']} {rows[-1]['path']}"
                + (f" {rows[-1]['ctype']}" if rows[-1].get("ctype") else "") + ")" if rows else "")]
    if params:
        lines.append("- parameters seen in requests: " + ", ".join(params[:24]))
    if ids:
        lines.append("- keys seen in responses: " + ", ".join(ids[:24]))
    inv = _inventory_lines(program)
    routes = [ln[2:].strip() for ln in inv if ln.startswith("- /")][:12]
    if routes:
        lines.append("- routes the inventory named: " + ", ".join(routes))
    if hyps:
        lines.append("- hypotheses: " + "; ".join(
            f"{h.get('id')} [{h.get('status')}] probes={int(h.get('probes') or 0)} "
            f"{(h.get('title') or '')[:70]}" for h in hyps[:8]))
    else:
        lines.append("- hypotheses: none yet (the HYPOTHESIZE turn has not added one)")
    if len(lines) <= 3 and not rows:
        return ""
    return "\n".join(lines[:26]) + "\n"


def _state_path(program):
    return os.path.join(_targets(program), STATE)


def load_state(program):
    try:
        with open(_state_path(program), encoding="utf-8") as fh:
            d = json.load(fh)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def save_state(program, res):
    p = _state_path(program)
    try:
        os.makedirs(os.path.dirname(p), exist_ok=True)
        tmp = p + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(res, fh, indent=2, sort_keys=True)
            fh.write("\n")
        os.replace(tmp, p)
    except OSError:
        pass


# ------------------------------------------------------------------ the deterministic inventory
def inventory(program, seed="", say=None, sweep=None, mine=None, ctx=None, recon=None, hosts=None):
    """RECON + INVENTORY in code, before any model turn. Best effort, never raising.

    sweep(hosts)   -> the liveness text (t_host_sweep)
    mine(url)      -> the JS/route text (t_js_mine)
    Both are injected so a test (and an offline chat) runs the same step without the network. The
    result is written to targets/<program>/recon/INVENTORY.md, which is what "inventory" means here:
    a file the next turn and the report both read.

    recon()        -> the recon text (t_recon on an endpoint engagement's host): run FIRST, because on an endpoint
                      hunt it adds the subdomains it finds to the scope, and the sweep below then covers them
    hosts()        -> the hosts to sweep, asked after recon (default: the literal rows of the scope)
    """
    recon_text = ""
    if recon:
        try:
            recon_text = str(recon() or "")
        except Exception as e:  # noqa: BLE001
            recon_text = f"(recon failed: {type(e).__name__}: {e})"
    hosts = hosts() if hosts else _scope_hosts(program)
    routes, sweep_text, mine_text = [], "", ""
    if sweep and hosts:
        try:
            sweep_text = str(sweep(hosts) or "")
        except Exception as e:  # noqa: BLE001
            sweep_text = f"(sweep failed: {type(e).__name__}: {e})"
    if mine and seed:
        try:
            mine_text = str(mine(seed) or "")
        except Exception as e:  # noqa: BLE001
            mine_text = f"(js_mine failed: {type(e).__name__}: {e})"
    for r in mined_routes(mine_text):
        if r not in routes:
            routes.append(r)
    lines = [
        f"# inventory: {program}",
        f"# {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} (mission, no model involved)",
        "",
        f"## in scope ({len(hosts)})",
    ] + [f"- {h}" for h in hosts] or ["- none on disk"]
    added = [ln for ln in recon_text.splitlines() if ln.startswith("scope:")]
    if added:
        lines += ["", "## scope from recon"] + ["- " + ln[len("scope:"):].strip() for ln in added]
    if sweep_text:
        lines += ["", "## liveness"] + ["- " + ln.strip() for ln in sweep_text.splitlines() if ln.strip()][:40]
    if routes:
        lines += ["", f"## routes named by the seed's bundles ({len(routes)})"]
        lines += [f"- {r}" for r in routes[:200]]
    elif mine_text:
        lines += ["", "## js_mine said"] + ["- " + ln.strip() for ln in mine_text.splitlines() if ln.strip()][:20]
    p = os.path.join(_targets(program), "recon", "INVENTORY.md")
    try:
        os.makedirs(os.path.dirname(p), exist_ok=True)
        tmp = p + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
        os.replace(tmp, p)
    except OSError:
        pass
    if say:
        say(f"  inventory: {len(hosts)} in-scope host(s)"
            + (f", {len(routes)} route(s) from the seed's bundles" if routes else "")
            + (" (recon ran first)" if recon_text else "")
            + (", sweep done" if sweep_text else ""))
    return {"hosts": hosts, "routes": routes, "sweep": sweep_text, "inventory": p}


_STATIC_RE = re.compile(r"\.(?:js|mjs|css|map|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|txt|json)$", re.I)


def mined_routes(text):
    """The routes js_mine named, API routes first. Its rows read "type=api_path endpoint=/api/x source=..."; the
    inventory took only a line that was a bare path, so it never took one and the attack pass never fired
    (2026-12-14, chat.example: 124 routes mined, 0 used). Script and asset names are not routes to attack; a
    query or a template hole is cut off (/api/x?q= -> /api/x)."""
    out = []
    for ln in str(text or "").splitlines():
        m = re.search(r"\bendpoint=(\S+)", ln)
        raw = m.group(1) if m else ln.strip(" -*\t")
        path = re.split(r"[?#]|\$\{", raw, maxsplit=1)[0]
        if not re.match(r"^/[\w./{}:@~-]*$", path) or len(path) < 2 or _STATIC_RE.search(path):
            continue
        if path not in out:
            out.append(path)
    return sorted(out, key=lambda r: (0 if re.match(r"^/(?:api|v\d+|graphql|rest|auth|admin)\b", r) else 1))


def route_coverage(program, ws=None):
    """ROUTE-LEVEL coverage: mined (the inventory names it) vs probed (a capture answers it) vs verdict.

    Asset coverage says "we touched the host". This says which of the routes the target's own bundles
    name were actually probed and which got a verdict - the number a bounty program cares about.
    """
    import gnoc_hunt
    from urllib.parse import urlsplit
    mined = []
    for ln in _inventory_lines(program, ws):
        ln = ln.strip()
        if ln.startswith("- /"):
            r = gnoc_hunt.norm_path(ln[2:].strip().split(" ", 1)[0])
            if r != "/" and r not in mined:
                mined.append(r)
    probed = set()
    for path in _capture_files(program, ws=ws):
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                row = json.load(fh)
        except (OSError, ValueError):
            continue
        url = str(((row or {}).get("request") or {}).get("url") or "")
        if url:
            r = gnoc_hunt.norm_path(urlsplit(url).path or "/")
            if r != "/":
                probed.add(r)
    verdicts = {}
    for h in (gnoc_hunt.load(program) or {}).get("hypotheses") or []:
        st = str(h.get("status"))
        if st not in ("proven", "dead"):
            continue
        for route in _violation_routes(h):
            verdicts.setdefault(route, st)
    hit = [r for r in mined if r in probed]
    return {"mined": mined, "probed": sorted(probed), "hit": hit, "verdicts": verdicts,
            "pct": (100.0 * len(hit) / len(mined)) if mined else 0.0}


def _violation_routes(h):
    import gnoc_hunt
    text = str(h.get("violation") or "")
    out = []
    for m in re.finditer(r"/[\w./{}:-]+", text):
        out.append(gnoc_hunt.norm_path(m.group(0)))
    return out


def coverage_text(program, ws=None):
    c = route_coverage(program, ws=ws)
    if not c["mined"]:
        return "mined routes: none on disk yet (no inventory), asset coverage only"
    return (f"mined {len(c['mined'])} · probed {len(c['hit'])} ({c['pct']:.0f}%) · "
            f"verdicts {len(c['verdicts'])}")


def options_pass(program, seed="", say=None, http=None, limit=3):
    """SAFE method discovery on untested routes: OPTIONS only, which changes no state.

    The answer (the Allow header) is what a mutation plan needs; buying it with OPTIONS means the
    engine never sends a state-changing request to learn what is possible.
    """
    from urllib.parse import urlsplit
    if not http:
        return []
    hosts = _scope_hosts(program)
    if not hosts:
        return []
    host = hosts[0]
    scheme = urlsplit(seed).scheme if seed and "://" in seed else "https"
    out = []
    for route in untested_routes(program, limit=limit):
        url = f"{scheme}://{host}{route}"
        try:
            ans = str(http(url, "OPTIONS") or "")
        except Exception as e:  # noqa: BLE001
            out.append((route, f"(failed: {type(e).__name__}: {e})"))
            continue
        allow = ""
        m = re.search(r"(?im)^allow:\s*(.+)$", ans)
        if m:
            allow = m.group(1).strip()
        first = (ans.strip().splitlines() or [""])[0][:120]
        out.append((route, (f"allow: {allow}" if allow else first) or "(no answer)"))
        if say:
            say(f"    OPTIONS {route}  {out[-1][1][:90]}")
        if re.match(r"\s*(refused|not run|blocked)\b", first, re.I):
            break
    return out


# rule -> hypothesis, in code. Each rule is a doctrine shape that a route can be tested against; the
# model's job is to keep, edit or kill them, not to invent the first batch from nothing.
RULES = (
    {"id": "R-SIBLING-AUTHZ", "crown": "cross-user-read",
     "title": "the sibling route answers without the owner check its twin enforces",
     "violation": "GET {route} with no credential and with an id that is not ours",
     "prediction": "a 200 carrying another account's object, while the twin route 401/403s",
     "kill": "401 or 403, or only our own object ever comes back"},
    {"id": "R-ID-SWAP", "crown": "cross-user-read",
     "title": "the object id in the path is honoured without an ownership check",
     "violation": "GET {route} with the id replaced by a second account's id",
     "prediction": "a 200 whose body belongs to the other account",
     "kill": "404/403 for the foreign id, or the body stays ours"},
    {"id": "R-PARAM-MASSASSIGN", "crown": "cross-user-write",
     "title": "a JSON key the UI never sends is written by the API (mass assignment)",
     "violation": "POST {route} with an extra admin/owner key in the body",
     "prediction": "the response echoes the key, or a later GET shows it stored",
     "kill": "the key is dropped and the object is unchanged"},
    {"id": "R-METHOD-OVERRIDE", "crown": "cross-user-write",
     "title": "the route's authz is bound to GET while the same path accepts a write method",
     "violation": "X-HTTP-Method-Override: DELETE on {route} (or the real PUT)",
     "prediction": "the object is deleted/changed although the read path is what was authorised",
     "kill": "405/403 for the write method, or no state change"},
    {"id": "R-SORT-INJECT", "crown": "cross-user-read",
     "title": "a sort/filter parameter reaches the query language unsanitised",
     "violation": "GET {route}?sort=(select 1/0)  (and the order= / filter[] twins)",
     "prediction": "a database error or timing shift that only a parsed expression produces",
     "kill": "the value is rejected or escaped; no error and no timing shift"},
    {"id": "R-SSRF-URL-PARAM", "crown": "secret",
     "title": "a URL/target parameter fetches a destination the caller chooses",
     "violation": "GET {route}?url=<a host we control>  (and the callback/webhook twin)",
     "prediction": "our host is contacted (a hit in its log), or the response carries its body",
     "kill": "the value is allow-listed before any fetch, or no request leaves the target"},
)


def mutation_plan(program, limit=6):
    """THE SAFE MENU OF MUTATIONS, in code: what to send, why, and what would make it a finding.

    Nothing is fired here on purpose. A state-changing request goes through the approval path, so the
    engine hands the model a concrete, per-route plan (with the parameters it actually saw) and the
    model's probe still runs through http_request. This is what makes the pass more than GETs without
    turning a one-shot into an unauthorised write.
    """
    rows = capture_rows(program)
    params, keys = [], []
    for r in rows:
        for name in r["query"] + r["req_keys"]:
            if name not in params:
                params.append(name)
        for name in r["resp_keys"]:
            if name not in keys:
                keys.append(name)
    routes = [r for r in (route_coverage(program)["mined"] or route_coverage(program)["probed"])][:max(1, limit)]
    if not routes:
        return []
    p0 = params[0] if params else "id"
    out = []
    for route in routes:
        out.append(f"- {route}: id swap on {p0!r}; "
                   + (f"mass-assign the response keys ({', '.join(keys[:3])}); " if keys else "")
                   + "X-HTTP-Method-Override: DELETE; sort/filter expression if the route takes one")
    return out


def synthesize(program, seed="", say=None, add=None, limit=3):
    """RULE -> HYPOTHESIS IN CODE. The model keeps, edits or kills these; it does not start from zero.

    Only routes the inventory named (or a capture answers) are used, only rules whose shape is not
    already pre-rejected by the doctrine are proposed, and the ledger's own add path validates each
    one - a refusal is counted, not argued with. Returns the hypotheses the ledger accepted.
    """
    import gnoc_hunt
    if not add:
        return []
    d = gnoc_hunt.load(program) or {}
    if d.get("hypotheses"):
        return []          # a ledger that already has hypotheses is the model's to run, not ours
    mined = route_coverage(program)["mined"]
    if not mined:
        mined = sorted(route_coverage(program)["probed"])
    if not mined:
        return []
    try:
        import gnoc_doctrine
        kills = gnoc_doctrine.kill_match(" ".join(r["title"] + " " + r["violation"] for r in RULES))
    except Exception:  # noqa: BLE001
        kills = []
    dead_shapes = " ".join(k for k, _ in kills).lower()
    added = []
    for route in mined:
        for rule in RULES:
            if len(added) >= max(1, int(limit or 3)):
                return added
            if rule["id"].lower() in dead_shapes or rule["title"].lower() in dead_shapes:
                continue
            kw = {"title": f"{rule['title']} ({route})"[:120],
                  "assumption": f"the route {route} is reachable and speaks the shape the UI uses",
                  "violation": rule["violation"].format(route=route),
                  "prediction": rule["prediction"],
                  "kill_byte": rule["kill"],
                  "crown": rule["crown"],
                  "boundary": "the endpoint's own authz boundary"}
            try:
                ans = str(add(kw) or "")
            except Exception as e:  # noqa: BLE001
                ans = f"refused: {type(e).__name__}: {e}"
            if re.match(r"\s*(refused|not added|duplicate)\b", ans, re.I) or "Not added" in ans:
                continue
            added.append({"route": route, "rule": rule["id"], "answer": ans.strip().splitlines()[0][:160] if ans.strip() else ""})
            if say:
                say(f"    + {rule['id']} on {route}")
    return added


def doctrine_moves(program, seed="", k=3):
    """The doctrine rules that match this target, deterministically. [] when the doctrine is absent."""
    try:
        import gnoc_doctrine
        text = " ".join([seed] + _scope_hosts(program))[:400]
        return [f"{rid}: {txt.splitlines()[0][:180]}" for rid, txt in gnoc_doctrine.moves(phase="A", terms=text, k=k)]
    except Exception:  # noqa: BLE001
        return []


def untested_routes(program, limit=6):
    """Routes the inventory named that NO capture shows answering yet, in inventory order.

    "Untested" is decided the same way the hunt decides it: gnoc_hunt.norm_path() over the routes
    the captures show, so /v1/orders/7 and /v1/orders/{id} are one route and a probed route is never
    counted as untested.
    """
    import gnoc_hunt
    named = []
    for ln in _inventory_lines(program):
        ln = ln.strip()
        if ln.startswith("- /"):
            route = ln[2:].strip().split(" ", 1)[0]
            if route and route not in named:
                named.append(route)
    try:
        touched = {gnoc_hunt.norm_path(r) for r in gnoc_hunt.captured_paths(program)}
    except Exception:  # noqa: BLE001
        touched = set()
    todo = [r for r in named if gnoc_hunt.norm_path(r) not in touched]
    return todo[:max(0, limit)]


def attack_pass(program, seed="", say=None, http=None, limit=6):
    """THE ENGINE'S ATTACK PASS: one GET at every untested route the inventory named.

    This is the fan-out a weak model cannot do by itself: no turn per route, no forgotten call. Each
    request still goes through http_request - the program gate, the policy/rate path, the
    identification header and the raw capture are all the same ones a model's probe gets - and it is
    a GET, which needs no approval. A refusal stops the pass (the gate's answer is not something to
    route around). Returns [(route, first line of the answer)].
    """
    from urllib.parse import urlsplit
    if not http:
        return []
    hosts = _scope_hosts(program)
    if not hosts:
        return []
    host = hosts[0]
    scheme = urlsplit(seed).scheme if seed and "://" in seed else "https"
    out = []
    for route in untested_routes(program, limit=limit):
        url = f"{scheme}://{host}{route}"
        try:
            ans = str(http(url) or "")
        except Exception as e:  # noqa: BLE001 - one dead route must not end the pass
            out.append((route, f"(failed: {type(e).__name__}: {e})"))
            continue
        first = (ans.strip().splitlines() or ["(no answer)"])[0][:160]
        out.append((route, first))
        if say:
            say(f"    → {route}  {first[:100]}")
        if re.match(r"\s*(refused|not run|blocked)\b", first, re.I):
            out[-1] = (route, first + "   [pass stopped: the gate refused]")
            break
    return out



# ------------------------------------------------------------------ the bounded run
def _empty(ans):
    """No answer, or gnoc's own line saying the model gave none (a copied earlier answer is one)."""
    t = str(ans or "").strip()
    return not t or t.startswith(("(gnoc: the model ", "(the model ended the turn without an answer"))


def run(ctx, say, turn, program, goal="", max_turns=None, stop_file="", sleep=time.sleep,
        resume=False, sweep=None, mine=None, seed="", deep=False, build=None, http=None, add=None, recon=None,
        persistent=False):
    """Drive the bounded mission. Returns a dict; the only files it writes are report, state, draft.

    ctx     - the agent context (ctx.s["briefed"] is remembered, as /hunt does)
    say     - a print function
    turn    - the model turn (prompt) -> answer text
    stop_file - a STOP marker: appearing mid-mission stops it, exactly as it stops a hunt
    resume  - continue the last mission instead of starting its budgets from zero
    sweep/mine/recon - the deterministic inventory steps (see inventory())
    deep    - the one-shot that means it: bigger attack/hypothesis budgets (BUDGET_DEEP)
    persistent - round after round until Stop, the turn cap or three rounds with nothing new (see the loop)
    build   - the report-draft builder (t_build_report); called when a hypothesis is PROVEN
    http    - one request through http_request (url, method) -> answer text; drives attack/OPTIONS
    add     - the ledger's own hypothesis add (t_hunt_hypothesis action=add); used by synthesize()
    """
    import gnoc_hunt
    bud, top = budgets(deep), cap(deep)
    max_turns = max_turns or top
    state = getattr(ctx, "s", None)
    if not isinstance(state, dict):
        state = {}
    prior = load_state(program) if resume else {}
    used = dict(prior.get("turns") or {}) if resume else {}
    order = list(prior.get("phases") or []) if resume else []
    rounds = int(prior.get("rounds") or 0) if resume else 0
    started = prior.get("started") or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    if say and resume and prior:
        say(f"  resuming the mission on {program}: {rounds} turn(s) already spent "
            f"({', '.join(f'{k}×{v}' for k, v in used.items()) or 'none'})")

    inv = inventory(program, seed=seed, say=say, sweep=sweep, mine=mine, ctx=ctx, recon=recon) if not resume or not prior else {"hosts": [], "routes": [], "sweep": ""}
    moves = doctrine_moves(program, seed or (inv.get("routes") or [""])[0])
    # THE ATTACK PASS runs before the first turn: the engine GETs every untested route the inventory
    # named (through http_request, so gate/rate/capture are unchanged), and the model then reasons
    # over the captures instead of spending a turn per route.
    attack = []
    if http and (not resume or not prior):
        todo = untested_routes(program, limit=12 if deep else 3)
        if todo and say:
            say(f"  attack pass: {len(todo)} untested route(s) the inventory named")
        attack = attack_pass(program, seed=seed, say=say, http=http, limit=12 if deep else 3)
    # SAFE method discovery: OPTIONS changes nothing and tells the mutation plan what is possible
    options = []
    if http and (not resume or not prior):
        options = options_pass(program, seed=seed, say=say, http=http, limit=3)
    plan = mutation_plan(program) if http else []
    briefed = bool((state.get("briefed") or {}).get(program))
    stopped = "budget"
    # PERSISTENT: when a round's budget is spent the hunt does not end. Its report is written, the phase budgets
    # start again, the engine fires its next untested routes, and the model takes the next round. It ends on Stop,
    # on the turn cap (GNOC_PERSIST_MAX_TURNS, default 400) or after three rounds that captured nothing new.
    persist_cap = max(1, int(os.environ.get("GNOC_PERSIST_MAX_TURNS") or 400))
    # a callable is read at each round's end: gnoc code's switch turned off mid-hunt ends it after this round
    _persist = persistent if callable(persistent) else (lambda: bool(persistent))
    round_no, idle, empties, bare = 1, 0, 0, 0
    mark = len(_capture_files(program) or [])
    while True:
        round_turns = 0
        round_stop = "budget"
        while round_turns < max(1, int(max_turns or top)):
            if stop_file and os.path.exists(stop_file):
                round_stop = "STOP"
                break
            prompt = gnoc_hunt.directive(program, goal, briefed=briefed)
            phase = phase_of(prompt) or "PROBE"
            if phase in _AFTER:
                round_stop = f"{phase} (beyond a mission)"
                break
            if used.get(phase, 0) >= bud.get(phase, 2):
                # the phase has spent its turns and the ledger still asks for it: the round is over
                round_stop = f"{phase} budget"
                break
            used[phase] = used.get(phase, 0) + 1
            if not order or order[-1] != phase:
                order.append(phase)
            if phase == "HYPOTHESIZE" and moves:
                # the engine hands the model the doctrine moves for THIS target: a weak model still gets
                # a concrete mandate instead of an empty "think of something" turn
                prompt += ("\nENGINE-SEEDED DOCTRINE (use these, do not invent a parallel set):\n"
                           + "\n".join("- " + m for m in moves) + "\n")
            if (attack or options or plan or inv.get("routes")) and not used.get("_sweep_shown"):
                # the routes and what the engine already fired go to the FIRST turn of a round, whatever its
                # phase: a lead with no route list invented api.github.com and probed it (2026-12-14)
                used["_sweep_shown"] = 1
                if inv.get("routes"):
                    prompt += ("\nROUTES THIS SITE'S OWN SCRIPTS NAME (the only paths worth probing; every other "
                               "host is out of scope):\n" + "\n".join("- " + r for r in inv["routes"][:40]) + "\n")
                if attack:
                    prompt += ("\nENGINE SWEEP - the engine already fired these GETs (the answers are in the"
                               " captures); read them, do not re-fire them:\n"
                               + "\n".join(f"- {r}  {ans}" for r, ans in attack[:12]) + "\n")
                if options:
                    prompt += ("ENGINE OPTIONS - safe method discovery, already answered:\n"
                               + "\n".join(f"- {r}  {ans}" for r, ans in options[:6]) + "\n")
                if plan:
                    prompt += ("MUTATION PLAN (engine-built; these are the writes worth trying, each one a"
                               " probe through http_request so the approval path applies):\n"
                               + "\n".join(plan[:6]) + "\n")
            # ANALYSIS IN CODE, every turn: what the wire and the ledger actually contain (parameters,
            # response keys, routes, hypothesis states), so the model reasons over facts, not memory
            digest = evidence_digest(program, seed=seed)
            if digest:
                prompt += digest
            say(f"  ▶ {phase}  (turn {used[phase]} of {bud.get(phase, 2)}"
                + (f", round {round_no}" if round_no > 1 or _persist() else "") + ")")
            try:
                ans = str(turn(prompt) or "")
            except KeyboardInterrupt:
                # Ctrl-C inside a mission still produces the report: that is the whole point of "stop"
                round_stop = "interrupted"
                break
            rounds += 1
            round_turns += 1
            briefed = True
            if re.search(r"(?m)^\s*READY:", ans):
                round_stop = "READY (draft written)"
                break
            if re.search(r"(?m)^\s*NEEDS:", ans):
                round_stop = "NEEDS (waiting on him)"
                break
            if _empty(ans):
                # one empty turn is a weak model's stumble, not the end of the hunt (it ended a mission after
                # three turns, 2026-12-14): the next directive goes out; three in a row end the round
                empties += 1
                if empties >= 3:
                    round_stop = "3 empty answers in a row"
                    break
                say("  ⎿  ✻ no answer this turn; going on with the next step")
                continue
            empties = 0
            if rounds >= persist_cap and _persist():
                break
            sleep(0)
        stopped = round_stop
        # NEEDS: is waiting on the person: a persistent hunt stops there too, it does not go round asking again
        if not _persist() or round_stop in ("STOP", "interrupted") or round_stop.startswith("NEEDS"):
            break
        # a round with no model turn (the ledger's phase is past a mission, or its budget is spent at once) still
        # fired the engine's attack pass: two such rounds in a row end the hunt, so it never loops on the engine
        # alone, firing 12 requests a round until the routes run out (QAQC 2026-12-14)
        bare = bare + 1 if round_turns == 0 else 0
        if bare >= 2:
            stopped = f"persistent: no step left for the model ({round_stop})"
            break
        if rounds >= persist_cap:
            stopped = f"persistent turn cap ({persist_cap} turns)"
            break
        now = len(_capture_files(program) or [])
        idle = 0 if now > mark else idle + 1
        mark = now
        if idle >= 3:
            stopped = "persistent: 3 rounds captured nothing new"
            break
        if round_stop.startswith("READY") and build:
            auto_draft(program, say=say, build=build)
        write_report(program, order, used, rounds, f"round {round_no} ended ({round_stop}); the hunt goes on",
                     goal, inv=inv, moves=moves, attack=attack, options=options, plan=plan)
        round_no += 1
        say(f"  ↻ round {round_no - 1} done ({round_stop}); round {round_no}: the next untested routes")
        sleep(1)
        used, empties = {}, 0
        attack = attack_pass(program, seed=seed, say=say, http=http, limit=12) if http else []
        plan = mutation_plan(program) if http else []
        options = []
    state.setdefault("briefed", {})[program] = True
    res = {"phases": order, "turns": used, "rounds": rounds, "stopped": stopped, "deep": deep,
           "persistent": _persist(), "round": round_no,
           "started": started, "finished": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "goal": goal[:300], "inventory": inv, "moves": moves, "draft": "", "attack": attack,
           "options": options, "plan": plan, "synth": synthesize(program, seed, say=say, add=add,
                                                                  limit=3 if deep else 2)}
    # FINDINGS: a proven hypothesis is the only reason to spend the draft builder here. It is the
    # same tool /report uses, so what it writes is a real draft (report.md + GATES.md + evidence),
    # and a refusal is reported as a refusal, never dressed up as a finding.
    if build:
        res["draft"] = auto_draft(program, say=say, build=build)
    res["report"] = write_report(program, order, used, rounds, stopped, goal, inv=inv, moves=moves,
                                 draft=res["draft"], attack=attack, options=options, plan=plan,
                                 synth=res["synth"])
    res["state"] = _state_path(program)
    save_state(program, {k: res[k] for k in ("phases", "turns", "rounds", "stopped", "started",
                                             "finished", "goal", "deep")})
    return res


def auto_draft(program, say=None, build=None):
    """Build the report draft when the ledger holds a PROVEN hypothesis. Best effort, never raising.

    Empty result when nothing is proven: a mission with no finding must not produce a draft that
    looks like one.
    """
    import gnoc_hunt
    hyps = (gnoc_hunt.load(program) or {}).get("hypotheses") or []
    proven = [h for h in hyps if str(h.get("status")) == "proven"]
    if not proven or not build:
        return ""
    h = proven[-1]
    slug = str(h.get("slug") or h.get("id") or "finding")
    try:
        out = str(build(slug) or "")
    except Exception as e:  # noqa: BLE001 - a draft failure must not lose the mission
        out = f"refused: the draft builder failed ({type(e).__name__}: {e})"
    if say:
        first = (out.strip().splitlines() or ["(no answer)"])[0][:200]
        say(f"  draft ({h.get('id')} proven): {first}")
    return out


# ------------------------------------------------------------------ the report
def _coverage(program):
    """(dict, text): the graph's coverage for this program, best effort."""
    try:
        import gnoc_graph
        c = gnoc_graph.coverage(program)
        pct = (100.0 * c.get("covered", 0) / c["in_scope"]) if c.get("in_scope") else 0.0
        return c, (f"{c.get('in_scope', 0)} in scope, {c.get('covered', 0)} covered "
                   f"({pct:.0f}%), {c.get('touched', 0)} touched, {c.get('untested', 0)} untested")
    except Exception as e:  # noqa: BLE001
        return {}, f"(graph not initialised for this program: {type(e).__name__})"


def _not_tested(program, hosts):
    """In-scope hosts with no capture of their own: the honest 'what we did not touch' list.

    The host comes from each capture's request URL, so a probe of one host does not make its
    neighbours look covered.
    """
    from urllib.parse import urlsplit
    seen = set()
    for p in _capture_files(program):
        try:
            with open(p, encoding="utf-8", errors="replace") as fh:
                d = json.load(fh)
            url = str(((d or {}).get("request") or {}).get("url") or "")
            h = urlsplit(url).hostname
            if h:
                seen.add(h.lower())
        except (OSError, ValueError):
            continue
    return [h for h in hosts if h and h.lower() not in seen]


def write_report(program, order, used, rounds, stopped, goal="", inv=None, moves=None, draft="",
                 attack=None, options=None, plan=None, synth=None):
    """targets/<program>/HUNT-REPORT.md: what was run, what was found, what is NOT tested.

    A file, because "did it find anything" must survive the terminal. It is a HUNT report, not a
    filing: a proven finding still needs /report and the ship gates before anything is submitted.
    """
    import gnoc_hunt
    d = gnoc_hunt.load(program)
    hyps = d.get("hypotheses") or []
    proven = [h for h in hyps if str(h.get("status")) == "proven"]
    openish = [h for h in hyps if str(h.get("status")) in ("open", "probing", "lead", "candidate")]
    parked = [h for h in hyps if "park" in str(h.get("status"))]
    hosts = (inv or {}).get("hosts") or _scope_hosts(program)
    cov, cov_text = _coverage(program)
    untested = _not_tested(program, hosts)
    lines = [
        f"# hunt report: {program}",
        "",
        f"- when: {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}",
        f"- mission: {' → '.join(order) if order else 'nothing ran'}  "
        f"({rounds} turn(s); " + ", ".join(f"{k}×{v}" for k, v in used.items()) + ")",
        f"- stopped because: {stopped}",
    ]
    if goal:
        lines.append(f"- focus asked for: {goal[:300]}")
    lines += [
        f"- in scope ({len(hosts)} host(s)): " + (", ".join(hosts) if hosts else "none on disk"),
        f"- captures on disk: {_captures(program)}",
        f"- coverage: {cov_text}",
        f"- route coverage: {coverage_text(program)}",
        "",
        "## what was found",
    ]
    if proven:
        for h in proven[:10]:
            lines.append(f"- **{h.get('id')} {h.get('title')}** - crown {h.get('crown')}, "
                         f"{int(h.get('probes') or 0)} probes, status proven")
    else:
        lines.append("- nothing proven yet. A mission that proves nothing is a result: the hypotheses "
                     "below were tested and did not survive, or were not reached inside the budget.")
    lines.append("")
    lines.append("## hypotheses")
    if hyps:
        for h in hyps[:20]:
            ev = len(h.get("evidence") or [])
            lines.append(f"- {h.get('id')} [{h.get('status')}] {h.get('title')}  "
                         f"(crown {h.get('crown')}, probes {int(h.get('probes') or 0)}, evidence {ev})")
    else:
        lines.append("- none recorded (the HYPOTHESIZE turn did not get there inside the budget)")
    if parked:
        lines += ["", "## parked"] + [f"- {h.get('id')} {h.get('title')} ({h.get('status')})" for h in parked[:10]]
    inv_lines = _inventory_lines(program)
    if inv_lines:
        lines += ["", "## inventory"] + inv_lines
    if untested:
        lines += ["", f"## NOT tested ({len(untested)} in-scope host(s) with no capture)"]
        lines += [f"- {h}" for h in untested[:40]]
    if synth:
        lines += ["", f"## hypotheses the engine synthesised ({len(synth)})"]
        lines += [f"- {s['rule']} on {s['route']}" + (f"  {s['answer']}" if s.get("answer") else "")
                  for s in synth]
    if plan:
        lines += ["", "## mutation plan (safe to prepare, fired through the approval path)"]
        lines += list(plan[:10])
    if attack:
        lines += ["", f"## attack pass ({len(attack)} route(s) the engine probed itself)"]
        lines += [f"- {r}  {ans}" for r, ans in attack[:20]]
    if options:
        lines += ["", "## method discovery (OPTIONS, no state changed)"]
        lines += [f"- {r}  {ans}" for r, ans in options[:10]]
    if moves:
        lines += ["", "## doctrine the engine seeded"] + [f"- {m}" for m in moves]
    if openish:
        lines += ["", "## still open (a /hunt continues from here)"]
        lines += [f"- {h.get('id')} {h.get('title')} [{h.get('status')}]" for h in openish[:10]]
    if draft:
        lines += ["", "## draft built by the mission"]
        lines += ["- " + ln.strip() for ln in draft.strip().splitlines()[:12] if ln.strip()]
    lines += [
        "",
        "## next",
        "- this is a HUNT report, not a filing. A proven finding needs /report, the evidence panels and",
        "  the ship gates before anything is submitted; nothing was sent anywhere by this mission.",
        f"- `/mission resume` continues this mission ({rounds} turn(s) spent); "
        f"`/hunt {program}` continues the endless loop from the same ledger.",
        "",
    ]
    p = os.path.join(_targets(program), "HUNT-REPORT.md")
    os.makedirs(os.path.dirname(p), exist_ok=True)
    tmp = p + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))
    os.replace(tmp, p)
    return p
