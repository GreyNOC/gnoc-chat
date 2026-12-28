"""gnoc_core/hostround.py - /hunt works through the live hosts of a target one at a time.

/hunt used to find a target's subdomains and leave it to the model whether any of them was ever tested; a small model
stayed on the first host for the whole hunt. The order is kept here, in code, in the program's ledger:

  * the live in-scope hosts, the one the person named first, then the names that are usually applications
  * one of them is the FOCUS: new hypotheses and probes go to it (gnoc_hunt.directive carries the line)
  * a host that runs dry (its ideas are closed, or DRY_TURNS turns brought no new one) is done, and the next one is
    mined for routes and becomes the focus
  * when none is left the hunt goes on without a focus, as it always did

Scope is not decided here: every host is asked of lib_scope, and every request goes through the gated tools.
"""
from __future__ import annotations

import os
import re
import time

CLOSED_ENOUGH = 3      # hypotheses closed on a host, none open: it is dry
DRY_TURNS = 6          # working turns on a host with nothing open on it: it is dry
MAX_TURNS = 24         # working turns on one host before the others get their go, unless it holds a lead
SWEEP = 40             # hosts asked for a sign of life at a time (host_sweep's own default cap)
RETRY_S = 24 * 3600    # a host that did not answer is asked again after a day
QUIET_S = 600          # a sweep nobody answered is not repeated sooner than this
# turns that work on a host; COMPREHEND, ESCALATE, CHAIN, CONTROL and SHIP belong to the target or to one finding
WORK = {"HYPOTHESIZE", "PROBE", "SURFACE", "VERDICT"}
_APPISH = ("api", "app", "auth", "login", "sso", "account", "admin", "portal", "dashboard", "graphql", "dev", "staging",
           "stage", "test", "beta")


def _H():
    import gnoc_hunt
    return gnoc_hunt


def _rot(d):
    r = d.setdefault("host_round", {})
    r.setdefault("hosts", {})
    return r


def _main_host(program):
    try:
        import gnoc_endpoint
        return str((gnoc_endpoint.profile(program, _H().WS) or {}).get("host") or "").lower()
    except Exception:  # noqa: BLE001 - no endpoint module: a program has no single host
        return ""


def _front(host):
    return "https://" + host + "/"


def candidates(program):
    """Every in-scope host known on disk (SCOPE.txt rows, recon's in-scope.txt), best first. lib_scope has the last word."""
    from bbtools import lib_scope
    ws, main = _H().WS, _main_host(program)
    names = [main] if main else []
    names += lib_scope.exact_hosts(program, ws)
    rdir = os.path.join(ws, "targets", program, "recon")
    try:
        runs = sorted(n for n in os.listdir(rdir) if n.startswith("gnoc-"))
    except OSError:
        runs = []
    for run in reversed(runs):
        try:
            with open(os.path.join(rdir, run, "in-scope.txt"), encoding="utf-8", errors="replace") as fh:
                names += [ln.strip().lower() for ln in fh if ln.strip()]
        except OSError:
            continue
    out = [h for h in dict.fromkeys(names) if re.fullmatch(r"[a-z0-9.-]+\.[a-z0-9-]+", h)
           and lib_scope.program_allows(_front(h), program, ws)[0]]

    def rank(h):
        words = re.split(r"[.-]", h)
        return (h != main, next((i for i, w in enumerate(_APPISH) if w in words), len(_APPISH)))
    return sorted(out, key=rank)          # stable: the scope's own order decides the rest


def answered(sweep_text):
    """(answered, silent) hosts in a host_sweep result: any HTTP status is an answer."""
    up, down = [], []
    for ln in str(sweep_text or "").splitlines():
        m = re.match(r"^([a-z0-9][a-z0-9.-]*\.[a-z0-9-]+)\s+(\S.*)$", ln)
        if not m:
            continue
        # the sender's result is a dict, printed as one: {'status': 200, 'headers': ...
        bad = not re.match(r"(?:\{.*?['\"]status['\"]: |HTTP\S* )[1-5]\d\d\b", m.group(2))
        (down if bad else up).append(m.group(1))
    return up, down


def record(program, up, down):
    """Keep what a sweep said. All silent may be this machine's connection, not the target: nothing is written off,
    and the sweep is not repeated for QUIET_S."""
    at = int(time.time())

    def _set(d):
        r = _rot(d)
        if not up:
            r["quiet_until"] = at + QUIET_S
            return
        for state, group in (("todo", up), ("silent", down)):
            for h in group:
                if r["hosts"].get(h, {}).get("state") not in ("testing", "done"):
                    r["hosts"][h] = {"state": state, "turns": 0, "at": at}
    _H().modify(program, _set)


def _unasked(rot, names):
    now = time.time()
    if now < float(rot.get("quiet_until") or 0):
        return []
    return [h for h in names if h not in rot["hosts"]
            or (rot["hosts"][h].get("state") == "silent" and now - float(rot["hosts"][h].get("at") or 0) > RETRY_S)]


def _named_in(text, names):
    text = str(text or "").lower()
    return [h for h in names if re.search(r"(?<![\w.-])" + re.escape(h) + r"(?![\w-]|\.\w)", text)]


def _assign(program, names, focus):
    """Give each hypothesis the host it is about: the one its request names, the one its probes hit, else the focus
    it was written under."""
    H = _H()

    def _set(d):
        for h in d["hypotheses"]:
            if h.get("host"):
                continue
            said = _named_in(f"{h.get('violation') or ''} {h.get('title') or ''}", names)
            hit = [str(r).split("/", 1)[0].lower() for r in (h.get("routes") or {})]
            hit = [x for x in hit if x in names]
            h["host"] = said[0] if said else hit[0] if hit else (focus or names[0])
    if any(not h.get("host") for h in H.load(program)["hypotheses"]):
        H.modify(program, _set)


def _dry(d, host, turns):
    """'' while there is work on `host`, else why the hunt moves on."""
    mine = [h for h in d["hypotheses"] if h.get("host") == host]
    held = [h for h in mine if h["status"] in ("lead", "candidate") and h.get("escalation") != "exhausted"]
    live = [h for h in mine if h["status"] in ("open", "probing")]
    closed = [h for h in mine if h["status"] in ("dead", "unfired")]
    probes = sum(int(h.get("probes") or 0) for h in mine)
    tested = f"{probes} probe(s) on {len(mine)} idea(s)" if probes else "NOT tested: no idea got as far as a probe"
    if held:
        return ""
    if live:
        return f"{turns} turns spent, {len(live)} idea(s) left open; {tested}" if turns >= MAX_TURNS else ""
    if len(closed) >= CLOSED_ENOUGH:
        return f"every idea on it is closed; {tested}"
    return f"no open idea after {turns} turns; {tested}" if turns >= DRY_TURNS else ""


def tick(program, host, phase, tools=1):
    """One hunt turn was spent. Only a turn that worked on hosts, and called a tool, counts against the host."""
    if not host or phase not in WORK or not tools:
        return

    def _set(d):
        row = _rot(d)["hosts"].get(host)
        if row:
            row["turns"] = int(row.get("turns") or 0) + 1
    _H().modify(program, _set)


def step(program, goal="", say=None, sweep=None, mine=None):
    """The host this turn works on, moving on first when the current one is dry. '' = no focus: one host, or all done.

    sweep(hosts) -> host_sweep's text; mine(url) reads a new host's scripts for routes. A goal that names one
    in-scope host other than the target's own keeps the hunt on that host."""
    say = say or (lambda _t: None)
    H, names = _H(), candidates(program)
    if len(names) < 2:
        return ""
    asked = [h for h in _named_in(goal, names) if h != _main_host(program)]
    pinned = asked[0] if len(asked) == 1 else ""
    focus = pinned or _rot(H.load(program)).get("focus") or ""
    _assign(program, names, focus if focus in names else "")
    if pinned:
        return pinned
    while True:
        d = H.load(program)
        rot = _rot(d)
        hosts, focus = rot["hosts"], rot.get("focus") or ""
        if focus in names and focus in hosts:
            why = _dry(d, focus, int(hosts[focus].get("turns") or 0))
            if not why:
                return focus

            def _close(dd, f=focus, w=why):
                r = _rot(dd)
                r["hosts"][f].update(state="done", why=w)
                r.pop("focus", None)
            H.modify(program, _close)
            say(f"  {focus} is done: {why}")
            continue
        todo = [h for h in names if hosts.get(h, {}).get("state") in ("todo", "testing")]
        if not todo:
            new = _unasked(rot, names)[:SWEEP]
            if new and sweep:
                up, down = answered(sweep(new))
                record(program, up, down)
                if up:
                    continue
            if hosts and not rot.get("finished"):
                H.modify(program, lambda dd: _rot(dd).__setitem__("finished", True))
                say(f"  every live host has had its turn ({summary(program)}); the hunt goes on across all of them")
            return ""
        host = todo[0]

        def _start(dd, h=host):
            r = _rot(dd)
            r["focus"] = h
            r["hosts"][h]["state"] = "testing"
            r.pop("finished", None)
        H.modify(program, _start)
        if _dry(H.load(program), host, 0):
            continue                      # tested in an earlier hunt: the top of the loop closes it, with the reason
        live = [h for h in names if hosts.get(h, {}).get("state") in ("todo", "testing", "done")]
        say(f"  host {live.index(host) + 1} of {len(live)}: {host}")
        if mine and host not in H.mined_hosts(program):
            try:
                mine(_front(host))
            except Exception as e:  # noqa: BLE001 - no routes from its scripts: the turn starts from its front page
                say(f"  (its scripts could not be read: {type(e).__name__})")
        return host


def summary(program):
    """'2 done, 1 being tested, 4 to go, 3 did not answer' for the hosts of this program, '' when there is no round."""
    hosts = _rot(_H().load(program))["hosts"].values()
    words = {"done": "done", "testing": "being tested", "todo": "to go", "silent": "did not answer"}
    n = {s: sum(1 for r in hosts if r.get("state") == s) for s in words}
    return ", ".join(f"{n[s]} {words[s]}" for s in words if n[s])


def recon_first(program, ctx, say, tools, may_recon):
    """The RECON turn's work, done in code before the model's first turn. False = it is left to the model's RECON turn
    (nothing to do, recon needs an approval, or no host answered).

    tools: {"recon": fn(domain), "sweep": fn(hosts), "mine": fn(url)}, each the gated tool itself."""
    H = _H()
    from . import mission
    if "PHASE RECON" not in H.directive(program, briefed=True, peek=True):
        return False
    import gnoc_endpoint
    from bbtools import lib_scope
    prof = gnoc_endpoint.profile(program, H.WS) or {}
    if gnoc_endpoint.adopts_subdomains(program, H.WS):
        domains = [str(prof.get("host"))]
    else:
        domains = lib_scope.wildcard_apexes(program, H.WS)[:4]
    if domains and not all(may_recon(x) for x in domains):
        return False
    say("  finding the target's hosts first (certificate logs, then which ones answer); Ctrl-C stops it")
    swept = []

    def sweep(hosts):
        text = tools["sweep"](hosts)
        swept.append(answered(text))
        return text
    p = os.path.join(H.WS, "targets", program, "recon", "INVENTORY.md")
    try:
        with open(p, encoding="utf-8", errors="replace") as fh:
            old = fh.read()
        if "no model involved" not in old[:300]:      # someone's own notes: kept beside the new file
            os.replace(p, os.path.join(os.path.dirname(p), f"INVENTORY.{int(time.time())}.md"))
    except OSError:
        pass
    mission.inventory(program, seed=str(prof.get("seed") or ""), say=say, sweep=sweep, mine=tools["mine"], ctx=ctx,
                      recon=(lambda: "\n".join(str(tools["recon"](x)) for x in domains)) if domains else None,
                      hosts=lambda: candidates(program)[:SWEEP])
    for up, down in swept:
        record(program, up, down)
    if not any(up for up, _ in swept):
        return False
    H.modify(program, lambda d: d.__setitem__("recon_turns", H.RECON_TURNS))
    return True
