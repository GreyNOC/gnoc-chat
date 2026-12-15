#!/usr/bin/env python3
"""The request rate a program is hunted at, set by the person: /rate [n|off] [program].

    /rate                  what the active program runs at, and why
    /rate 2                2 requests per second for the active program
    /rate 0.5 <program>    for another program
    /rate off              back to the program's own rate (PROGRAM.md, or the default 3 per second)

It is stored in targets/<program>/RATE.json, which lib_policy reads, so every path that paces by the policy keeps it:
http_request, probe_matrix, sweep, host_sweep, js_mine's bundle fetches, race's quiet time and recon's httpx. On an
endpoint engagement (the person's own site) the number is the rate, up to lib_policy.OWN_RATE_MAX. On an intaken
bug bounty program it can only slow the hunt down: the program's own rate stays the ceiling.
"""
import json
import os
import re

from bbtools import lib_policy

_HANDLE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,120}$")


def _ws():
    return os.environ.get("GNOC_WORKSPACE") or lib_policy.WS_ROOT


def _dir(program, ws=None):
    return os.path.join(ws or _ws(), "targets", program)


def get(program, ws=None):
    """The rate set with /rate for this program, or None."""
    try:
        with open(os.path.join(_dir(program, ws), lib_policy.RATE_FILE), encoding="utf-8") as fh:
            v = float(json.load(fh).get("rps"))
        return v if v > 0 else None
    except (OSError, ValueError, TypeError, AttributeError):
        return None


def set_rate(program, rps, ws=None):
    d = _dir(program, ws)
    if not os.path.isdir(d):
        raise ValueError(f"no program {program} in this workspace")
    tmp = os.path.join(d, lib_policy.RATE_FILE + ".tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump({"rps": float(rps)}, fh)
    os.replace(tmp, os.path.join(d, lib_policy.RATE_FILE))


def clear(program, ws=None):
    try:
        os.remove(os.path.join(_dir(program, ws), lib_policy.RATE_FILE))
    except FileNotFoundError:
        pass


def effective(program, ws=None):
    """{"rps", "user", "own"}: the rate requests to this program are paced at now, the /rate number, own site?"""
    ws = ws or _ws()
    pol = lib_policy.policy(program, ws)
    own = os.path.isfile(os.path.join(_dir(program, ws), "ENDPOINT.json"))
    return {"rps": float(pol.get("rps") or 3.0), "user": get(program, ws), "own": own}


def describe(program, ws=None):
    e = effective(program, ws)
    if e["user"]:
        why = (f"set with /rate ({e['user']:g}/s)" if e["own"] or e["user"] <= e["rps"] + 1e-9
               else f"set with /rate ({e['user']:g}/s), held to the program's own {e['rps']:g}/s")
    else:
        why = "the program's own rate (PROGRAM.md, or the default)"
    return f"  rate for {program}: {e['rps']:g} request(s) per second - {why}"


def command(rest, program, state=None):
    """The /rate command. state is the chat's own dict: a rate set with no program active is kept there as the
    rate for the next hunt (gnoc code's rate box is set before the hunt begins). -> the text to show."""
    state = state if isinstance(state, dict) else {}
    words = str(rest or "").split()
    if len(words) >= 2 and _HANDLE.match(words[-1]) and not re.match(r"^\d", words[-1]):
        program, words = words[-1], words[:-1]
    if not words:
        if program:
            return describe(program) + "\n  /rate <n> sets it, /rate off goes back"
        d = state.get("hunt_rate")
        return (f"  rate for the next hunt: {d:g} request(s) per second (set with /rate)" if d
                else "  rate for the next hunt: the program's own (3 per second unless its policy says less)")
    arg = words[0].lower()
    if arg in ("off", "default", "clear", "reset"):
        if "hunt_rate" in state:
            state["hunt_rate"] = None    # kept, not popped: gnoc code changes it beside a turn's save (QAQC 2026-12-14)
        if program:
            clear(program)
            return describe(program)
        return "  rate for the next hunt: the program's own"
    try:
        n = float(arg[:-2] if arg.endswith("/s") else arg)
    except ValueError:
        return "  usage: /rate [requests per second | off] [program]   e.g. /rate 2"
    if not n > 0:
        return "  the rate must be above 0 (use /stophunt to stop a hunt)"
    state["hunt_rate"] = n
    if not program:
        return f"  rate for the next hunt: {n:g} request(s) per second"
    try:
        set_rate(program, n)
    except (OSError, ValueError) as e:
        return f"  the rate was not set: {e}"
    return describe(program)


def adopt(program, state, ws=None):
    """At the start of a hunt: the chat's rate for the next hunt becomes this program's, unless it has its own."""
    want = (state or {}).get("hunt_rate") if isinstance(state, dict) else None
    if want and program and get(program, ws) is None:
        try:
            set_rate(program, want, ws)
        except (OSError, ValueError):
            pass


def status(program, state=None):
    """For gnoc code's rate box: {"rps", "user", "program"} or the next hunt's rate when no program is active."""
    if program:
        e = effective(program)
        return {"program": program, "rps": e["rps"], "user": e["user"]}
    d = (state or {}).get("hunt_rate") if isinstance(state, dict) else None
    return {"program": "", "rps": d, "user": d}
