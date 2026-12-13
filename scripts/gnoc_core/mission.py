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
MAX_TURNS = 10                      # a hard cap on the whole mission, whatever the phases say
_AFTER = {"CHAIN", "CONTROL", "SHIP", "ESCALATE"}   # beyond a mission: that is /hunt's endless loop
_PHASE = re.compile(r"PHASE\s+([A-Z]+)")
STATE = "MISSION.json"


def phase_of(directive):
    """The phase a directive asks for ("PHASE VERDICT PARKED H3" -> VERDICT), or ''."""
    m = _PHASE.search(str(directive or ""))
    return m.group(1) if m else ""


# ------------------------------------------------------------------ workspace helpers
def _targets(program):
    """targets/<program>/ - taken from gnoc_hunt's WS, so a test that points gnoc_hunt at a temp tree
    keeps the mission (and its report) inside it."""
    import gnoc_hunt
    return os.path.join(gnoc_hunt.WS, "targets", program)


def _scope_hosts(program):
    try:
        from bbtools import lib_scope
        import gnoc_hunt
        return lib_scope.exact_hosts(program, gnoc_hunt.WS)[:40]
    except Exception:  # noqa: BLE001
        return []


def _inventory_lines(program):
    """The INVENTORY.md the inventory step writes, as the lines worth carrying into the report."""
    p = os.path.join(_targets(program), "recon", "INVENTORY.md")
    try:
        with open(p, encoding="utf-8", errors="replace") as fh:
            return [ln.rstrip() for ln in fh if ln.strip()][:60]
    except OSError:
        return []


def _captures(program):
    import gnoc_hunt
    try:
        return len(gnoc_hunt.captured_paths(program))
    except Exception:  # noqa: BLE001
        return 0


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
def inventory(program, seed="", say=None, sweep=None, mine=None, ctx=None):
    """RECON + INVENTORY in code, before any model turn. Best effort, never raising.

    sweep(hosts)   -> the liveness text (t_host_sweep)
    mine(url)      -> the JS/route text (t_js_mine)
    Both are injected so a test (and an offline chat) runs the same step without the network. The
    result is written to targets/<program>/recon/INVENTORY.md, which is what "inventory" means here:
    a file the next turn and the report both read.
    """
    hosts = _scope_hosts(program)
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
    for ln in mine_text.splitlines():
        ln = ln.strip(" -*\t")
        if re.match(r"^/[\w./{}:-]+$", ln) and ln not in routes:
            routes.append(ln)
    lines = [
        f"# inventory: {program}",
        f"# {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} (mission, no model involved)",
        "",
        f"## in scope ({len(hosts)})",
    ] + [f"- {h}" for h in hosts] or ["- none on disk"]
    if sweep_text:
        lines += ["", "## liveness"] + ["- " + ln.strip() for ln in sweep_text.splitlines() if ln.strip()][:40]
    if routes:
        lines += ["", f"## routes named by the seed's bundles ({len(routes)})"]
        lines += [f"- {r}" for r in routes[:60]]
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
            + (", sweep done" if sweep_text else ""))
    return {"hosts": hosts, "routes": routes, "sweep": sweep_text, "inventory": p}


def doctrine_moves(program, seed="", k=3):
    """The doctrine rules that match this target, deterministically. [] when the doctrine is absent."""
    try:
        import gnoc_doctrine
        text = " ".join([seed] + _scope_hosts(program))[:400]
        return [f"{rid}: {txt.splitlines()[0][:180]}" for rid, txt in gnoc_doctrine.moves(phase="A", terms=text, k=k)]
    except Exception:  # noqa: BLE001
        return []


# ------------------------------------------------------------------ the bounded run
def run(ctx, say, turn, program, goal="", max_turns=MAX_TURNS, stop_file="", sleep=time.sleep,
        resume=False, sweep=None, mine=None, seed=""):
    """Drive the bounded mission. Returns a dict; the only file it writes is the report (and state).

    ctx     - the agent context (ctx.s["briefed"] is remembered, as /hunt does)
    say     - a print function
    turn    - the model turn (prompt) -> answer text
    stop_file - a STOP marker: appearing mid-mission stops it, exactly as it stops a hunt
    resume  - continue the last mission instead of starting its budgets from zero
    sweep/mine - the deterministic inventory steps (see inventory())
    """
    import gnoc_hunt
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

    inv = inventory(program, seed=seed, say=say, sweep=sweep, mine=mine, ctx=ctx) if not resume or not prior else {"hosts": [], "routes": [], "sweep": ""}
    moves = doctrine_moves(program, seed or (inv.get("routes") or [""])[0])
    briefed = bool((state.get("briefed") or {}).get(program))
    stopped = "budget"
    while rounds < max(1, int(max_turns or MAX_TURNS)):
        if stop_file and os.path.exists(stop_file):
            stopped = "STOP"
            break
        prompt = gnoc_hunt.directive(program, goal, briefed=briefed)
        phase = phase_of(prompt) or "PROBE"
        if phase in _AFTER:
            stopped = f"{phase} (beyond a mission)"
            break
        if used.get(phase, 0) >= BUDGET.get(phase, 2):
            # the phase has spent its turns and the ledger still asks for it: the mission is over
            stopped = f"{phase} budget"
            break
        used[phase] = used.get(phase, 0) + 1
        if not order or order[-1] != phase:
            order.append(phase)
        if phase == "HYPOTHESIZE" and moves:
            # the engine hands the model the doctrine moves for THIS target: a weak model still gets
            # a concrete mandate instead of an empty "think of something" turn
            prompt += ("\nENGINE-SEEDED DOCTRINE (use these, do not invent a parallel set):\n"
                       + "\n".join("- " + m for m in moves) + "\n")
        say(f"  ▶ {phase}  (turn {used[phase]} of {BUDGET.get(phase, 2)})")
        try:
            ans = str(turn(prompt) or "")
        except KeyboardInterrupt:
            # Ctrl-C inside a mission still produces the report: that is the whole point of "stop"
            stopped = "interrupted"
            break
        rounds += 1
        briefed = True
        if re.search(r"(?m)^\s*READY:", ans):
            stopped = "READY (draft written)"
            break
        if re.search(r"(?m)^\s*NEEDS:", ans):
            stopped = "NEEDS (waiting on him)"
            break
        if not ans.strip():
            stopped = "empty answer"
            break
        sleep(0)
    state.setdefault("briefed", {})[program] = True
    res = {"phases": order, "turns": used, "rounds": rounds, "stopped": stopped,
           "started": started, "finished": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "goal": goal[:300], "inventory": inv, "moves": moves}
    res["report"] = write_report(program, order, used, rounds, stopped, goal, inv=inv, moves=moves)
    res["state"] = _state_path(program)
    save_state(program, {k: res[k] for k in ("phases", "turns", "rounds", "stopped", "started", "finished", "goal")})
    return res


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
    """In-scope hosts with no capture of their own: the honest 'what we did not touch' list."""
    import gnoc_hunt
    try:
        seen = " ".join(gnoc_hunt.captured_paths(program))
    except Exception:  # noqa: BLE001
        seen = ""
    low = seen.lower()
    return [h for h in hosts if h and h.lower() not in low]


def write_report(program, order, used, rounds, stopped, goal="", inv=None, moves=None):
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
    if moves:
        lines += ["", "## doctrine the engine seeded"] + [f"- {m}" for m in moves]
    if openish:
        lines += ["", "## still open (a /hunt continues from here)"]
        lines += [f"- {h.get('id')} {h.get('title')} [{h.get('status')}]" for h in openish[:10]]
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
