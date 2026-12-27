"""What the hunt loop concludes from one finished turn: nudges for the next directive, lines for the user, and
whether to hand control back.

Agent.hunt used to do this inline: five detectors, each born from a measured waste, sharing loose session keys. Two
detectors firing in one turn overwrote each other's nudge (the ledger keeps one), and the counters were saved as
settings, so a new chat inherited the last hunt's counts. Here the state is one plain dict the caller keeps per hunt,
every input is passed in, and nothing is written: the caller applies the Outcome. Stdlib only.
"""
import re
from dataclasses import dataclass, field

NEXT_REPEAT_STOP = 6   # identical NEXT lines, the named tool never called, before the hunt loop hands control back
EMPTY_STOP = 3         # ("three" in its message) turns in a row with no answer before the hunt pauses (lead model down, or looping)
NUDGE_CAP = 1200       # the joined nudge; each detector's own text is under 700

THIN_PHASES = ("PROBE", "ESCALATE", "CHAIN", "CONTROL")
NOPROVE_PHASES = ("PROBE", "ESCALATE", "CHAIN")

_HANDOFF = re.compile(r"(?m)^\s*(NEEDS|READY):")
_READY = re.compile(r"(?m)^\s*\**READY:")
_NEXT = re.compile(r"(?m)^\W*NEXT:\s*(.+)$")
# turn() ends a turn whose model looped twice with this line of gnoc's own, which is not an answer
_GNOC_NO_ANSWER = "(gnoc: the model "


IDLE_STOP = 4      # turns in a row with no tool call at all before the hunt hands back control


def fresh():
    """A new hunt's watch state. A plain dict so the session file can hold it."""
    return {"thin": 0, "idle": 0, "noprove": 0, "next": "", "next_reps": 0, "empty": 0}


@dataclass
class Turn:
    """One finished hunt turn, as the watchers see it."""
    ans: str
    phase: str
    tools: int = 0                 # tool calls the turn ran
    probes: int = 0                # of those, requests to the target
    called: tuple = ()             # names of the tools the turn ran
    known_tools: tuple = ()        # every tool name, so a NEXT line's tool can be recognised
    ready_draft: bool = False      # a READY: line backed by a draft on disk


@dataclass
class Outcome:
    notes: list = field(default_factory=list)    # (level, text): level is "warn", "stop" or "hint"
    nudges: list = field(default_factory=list)   # texts the next directive must carry, in detector order
    stop: str = ""                               # "next" or "empty": hand control back
    backoff: int = 0                             # seconds to wait before the next turn (no answer)

    def nudge_text(self):
        """All of this turn's nudges as the ONE string gnoc_hunt.nudge stores, or ""."""
        return " | ".join(self.nudges)[:NUDGE_CAP]


def stuck_next(ans, last, repeats, called=(), tools=()):
    """Read a hunt turn's NEXT: line against the previous one. Returns (nxt, repeats, tool): the normalised NEXT
    text, how many turns in a row before this one ended on that same line without doing it, and the tool the line
    names (or "").

    A repeat counts only when the turn did NOT call the tool its NEXT line names: on 2026-12-12 a 4B lead wrote
    "NEXT: Call hunt_brief" after a turn that did call hunt_brief, and the old count (text equality alone) nudged
    it for doing what it said."""
    m = _NEXT.search(ans or "")
    nxt = re.sub(r"\s+", " ", m.group(1)).strip().lower()[:160] if m else ""
    known = set(tools)
    tool = next((w for w in re.findall(r"[a-z][a-z0-9_]{2,}", nxt) if w in known), "")
    if not nxt or nxt != last or (tool and tool in set(called)):
        return nxt, 0, tool
    return nxt, int(repeats or 0) + 1, tool


def after_turn(state, turn, noprove):
    """Update `state` (from fresh()) with one finished turn and return what the loop must do about it.
    `noprove` is the regex of "still a lead / not proven" answers (gnoc_core.intent._NOPROVE)."""
    out = Outcome()
    ans = turn.ans or ""
    handoff = bool(_HANDOFF.search(ans))

    # THIN TURN (2026-10-23): 17 of 25 ESCALATE turns on one program ran ONE tool (a hunt_edge add) and ended, each a
    # full prompt for zero probes; launch #15 the same day ran 55 tools and 0 probes, reading ledger.json by hand.
    # Idle or busy, a hunting turn without a request is thin.
    if turn.phase in THIN_PHASES and (turn.tools < 2 or turn.tools >= 15) and turn.probes == 0 and not handoff:
        state["thin"] = int(state.get("thin") or 0) + 1
        if state["thin"] >= 2:
            out.notes.append(("warn", f"{state['thin']} thin turns in a row ({turn.tools} tool, 0 probes); nudging"))
            out.nudges.append(f"Your last {state['thin']} turns ran {turn.tools} tool call and fired NO request. "
                              "Recording an edge or a note is not hunting. This turn: fire the request that tests the "
                              "hop (http_request / probe_matrix / race with a negative control) and record the bytes.")
    else:
        state["thin"] = 0

    # STUCK NEXT (2026-10-23, the same NEXT line 19 turns in a row; 2026-12-12, 25 turns of "NEXT: Call
    # hypothesize"). Three undone repeats get a nudge; NEXT_REPEAT_STOP of them hand control back, because a nudge
    # ignored that often will be ignored again and each further turn is a full prompt for nothing.
    nxt, reps, tool = stuck_next(ans, state.get("next"), state.get("next_reps"), turn.called, turn.known_tools)
    state["next"], state["next_reps"] = nxt, reps
    if reps + 1 >= NEXT_REPEAT_STOP:
        out.notes.append(("stop", f"the same NEXT line {reps + 1} turns in a row and it was never done; hunt paused"))
        out.notes.append(("hint", f"NEXT: {nxt[:100]}  - this model is not acting on its own plan: /model for "
                                  "another lead, or /hunt to try again"))
        state["next"], state["next_reps"] = "", 0
        out.stop = "next"
    elif reps >= 2:
        out.notes.append(("warn", f"the same NEXT line {reps + 1} turns in a row; nudging"))
        if tool:
            # "fire that exact request with http_request" is an order a model cannot map onto "NEXT: Call hunt_brief"
            out.nudges.append(f"You ended the last {reps + 1} turns with the same NEXT line ({nxt[:100]!r}) and never "
                              f"called {tool}. Writing a NEXT line does not run anything. This turn: make the {tool} "
                              "tool call itself, or do something else and end on a different NEXT line.")
        else:
            out.nudges.append(f"You ended the last {reps + 1} turns with the same NEXT line ({nxt[:100]!r}) and did "
                              "not do it. This turn: fire that exact request now with http_request and record the "
                              "result, or mark the hypothesis dead/exhausted with its negatives and pick another.")

    # NOTHING RAN, in any phase (2026-12-27): RECON is not a thin phase, so a lead whose tool calls did not arrive as
    # calls went round on the same directive with zero tools and every turn counted as fine. A turn with a NEXT line
    # is the check above's.
    if turn.tools == 0 and ans.strip() and not nxt and not handoff and not turn.ready_draft:
        state["idle"] = int(state.get("idle") or 0) + 1
        if state["idle"] >= IDLE_STOP:
            out.notes.append(("stop", f"{state['idle']} turns in a row in which no tool ran; hunt paused"))
            out.notes.append(("hint", "this model is writing about the work, not doing it: /model for another lead, "
                                      "then /hunt"))
            state["idle"], out.stop = 0, "next"
        elif state["idle"] >= 2:
            out.notes.append(("warn", f"{state['idle']} turns in a row in which no tool ran; nudging"))
            out.nudges.append("No tool ran in your last turns, so nothing happened. This turn: make one tool call for "
                              "the current phase through the tool interface. Text that describes a call runs nothing.")
    else:
        state["idle"] = 0

    # NO PROGRESS (2026-10-24): a 3-5-tool, 0-probe turn that re-concludes "still a lead / not proven" and re-tries
    # the refused promotion slips past both checks above. After two, force a decision so the hunt pivots.
    if turn.phase in NOPROVE_PHASES and turn.probes == 0 and noprove.search(ans) and not handoff:
        state["noprove"] = int(state.get("noprove") or 0) + 1
        if state["noprove"] >= 2:
            out.notes.append(("warn", f"{state['noprove']} turns re-concluding 'still a lead' with no new probe; "
                                      "forcing a decision"))
            out.nudges.append("You have spent several turns re-concluding the same thing is still a LEAD / not proven "
                              "WITHOUT firing a new probe to capture the missing terminal. Stop re-analysing and "
                              "re-marking that edge. This turn do exactly ONE: (a) fire the single request that would "
                              "capture the terminal bytes - name it and run http_request / probe_matrix / race with a "
                              "negative control - or (b) record this hypothesis as a LEAD with its captured negatives "
                              "and switch to a DIFFERENT hypothesis or surface. Do not update the same edge again.")
            state["noprove"] = 0
    else:
        state["noprove"] = 0

    # READY WITHOUT A DRAFT (drive cycle 8, 2026-10-26): "READY: The hunt is live on the ... seam". A READY line is a
    # draft on disk, nothing else; without one it is a thin turn, not a stop.
    if _READY.search(ans) and not turn.ready_draft:
        out.notes.append(("warn", "READY: without a draft on disk; ignored (build_report writes one)"))
        out.nudges.append("You said READY: but no reports/drafts/<program>/<slug>/report.md exists. READY means "
                          "build_report has written a draft from proven edges with controls. Keep hunting; do not "
                          "say READY again until it has.")

    # NO ANSWER: turn() returns "" on a lead model error (the loop once restarted at once, forever), and gnoc's own
    # "(gnoc: the model repeated itself twice ...)" is no answer either (2026-12-12).
    if not ans.strip() or ans.lstrip().startswith(_GNOC_NO_ANSWER):
        state["empty"] = int(state.get("empty") or 0) + 1
        if state["empty"] >= EMPTY_STOP:
            if not out.stop:
                out.stop = "empty"
            out.notes.append(("stop", "three turns in a row with no answer (lead model down?); hunt paused"))
            out.notes.append(("hint", "check: gnoc chat /gpus   then /hunt to resume"))
        else:
            out.backoff = 5 * state["empty"]
    else:
        state["empty"] = 0
    return out
