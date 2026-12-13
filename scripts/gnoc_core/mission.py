#!/usr/bin/env python3
"""gnoc_core/mission.py - a BOUNDED red-team run: recon, inventory, hypotheses, attack, stop, report.

`/hunt` and `/redteam` are endless: they keep taking turns until he interrupts, a draft is ready,
or the agent says NEEDS:. A mission is the point-and-shoot run with an END: it walks the hunt's own
phase order (RECON -> COMPREHEND/INVENTORY -> HYPOTHESIZE -> PROBE/attack -> VERDICT), spends a
fixed budget per phase, stops on its own, and writes targets/<program>/HUNT-REPORT.md - so the
answer to "hunt this endpoint" is a report on disk, not a loop that is still running.

The phases, the directive text and the ledger are gnoc_hunt's: this module never invents hunt
doctrine, it bounds and reports it. Chaining (PHASE CHAIN / CONTROL / SHIP) belongs to /hunt and is
deliberately NOT part of a mission.
"""
from __future__ import annotations

import os
import re
import time

# the mission's order, and how many turns each phase may take before it is over
PHASES = ("RECON", "COMPREHEND", "HYPOTHESIZE", "PROBE", "VERDICT")
BUDGET = {"RECON": 2, "COMPREHEND": 2, "HYPOTHESIZE": 2, "PROBE": 3, "VERDICT": 1}
MAX_TURNS = 10                      # a hard cap on the whole mission, whatever the phases say
_AFTER = {"CHAIN", "CONTROL", "SHIP", "ESCALATE"}   # beyond a mission: that is /hunt's endless loop
_PHASE = re.compile(r"PHASE\s+([A-Z]+)")


def phase_of(directive):
    """The phase a directive asks for ("PHASE VERDICT PARKED H3" -> VERDICT), or ''."""
    m = _PHASE.search(str(directive or ""))
    return m.group(1) if m else ""


def run(ctx, say, turn, program, goal="", max_turns=MAX_TURNS, stop_file="", sleep=time.sleep):
    """Drive the bounded mission. Returns a dict; writes nothing itself except the report at the end.

    ctx     - the agent context (ctx.s["briefed"] is remembered, as /hunt does)
    say     - a print function
    turn    - the model turn (prompt) -> answer text
    stop_file - a STOP marker: appearing mid-mission stops it, exactly as it stops a hunt
    """
    import gnoc_hunt
    state = getattr(ctx, "s", None)
    if not isinstance(state, dict):
        state = {}
    briefed = bool((state.get("briefed") or {}).get(program))
    used, order, rounds, stopped = {}, [], 0, "budget"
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
    report = write_report(program, order, used, rounds, stopped, goal)
    return {"phases": order, "turns": used, "rounds": rounds, "stopped": stopped, "report": report}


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
    """The INVENTORY.md the RECON phase writes, as the lines worth carrying into the report."""
    p = os.path.join(_targets(program), "recon", "INVENTORY.md")
    try:
        with open(p, encoding="utf-8", errors="replace") as fh:
            return [ln.rstrip() for ln in fh if ln.strip()][:40]
    except OSError:
        return []


def _captures(program):
    import gnoc_hunt
    try:
        return len(gnoc_hunt.captured_paths(program))
    except Exception:  # noqa: BLE001
        return 0


def write_report(program, order, used, rounds, stopped, goal=""):
    """targets/<program>/HUNT-REPORT.md: what was run, what was found, what is still open.

    A file, because "did it find anything" must survive the terminal. It is a HUNT report, not a
    filing: a proven finding still needs /report and the ship gates before anything is submitted.
    """
    import gnoc_hunt
    d = gnoc_hunt.load(program)
    hyps = d.get("hypotheses") or []
    proven = [h for h in hyps if str(h.get("status")) == "proven"]
    openish = [h for h in hyps if str(h.get("status")) in ("open", "probing", "lead", "candidate")]
    parked = [h for h in hyps if "park" in str(h.get("status"))]
    hosts = _scope_hosts(program)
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
    inv = _inventory_lines(program)
    if inv:
        lines += ["", "## inventory"] + inv
    if openish:
        lines += ["", "## still open (a /hunt continues from here)"]
        lines += [f"- {h.get('id')} {h.get('title')} [{h.get('status')}]" for h in openish[:10]]
    lines += [
        "",
        "## next",
        "- this is a HUNT report, not a filing. A proven finding needs /report, the evidence panels and",
        "  the ship gates before anything is submitted; nothing was sent anywhere by this mission.",
        "- `gnoc chat` then `/hunt " + str(program) + "` continues the endless loop from this ledger.",
        "",
    ]
    p = os.path.join(_targets(program), "HUNT-REPORT.md")
    os.makedirs(os.path.dirname(p), exist_ok=True)
    tmp = p + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))
    os.replace(tmp, p)
    return p
