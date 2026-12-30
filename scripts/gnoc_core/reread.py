"""Re-reading: what a shortened file read leaves behind, and when a turn that only re-reads has to stop.

Compaction shortens the older tool results of the turn it is in. A file cut to its first 300 characters keeps the
imports and loses everything the model read it for, so the lead read it again, which pushed the next file out. On a
Windows laptop (2026-12-30) one question about a web page became 47 read_file calls over the same 14 files and no
answer, until Ctrl-C. No breaker fired: a read that was cut is allowed again on purpose (llmwire.WINDOW_CUTS), the
exact-repeat guard passes three, and `offset=1` made a fresh call of the same read.

Three parts, all deterministic:
  outline()    a shortened read keeps the file's structure (definitions and headings, with line numbers)
  canon()      the same read written another way (offset=1, "250") is the same call
  note_step()  counts the steps that showed the model nothing new, by the LINES that came back
"""
import json
import re

# a step made only of these can be a re-read; any other tool is work
LOOK_TOOLS = {"read_file", "list_dir", "grep", "find_file", "find_symbol", "repo_map", "bash"}
NUDGE_AT = 3        # steps in a row with nothing new: say so once
STOP_AT = 6         # ...and here the tools go off and the turn ends on an answer
STOP_TOTAL = 10     # the same, counted since the last real work when a new line now and then resets the row
_SEEN_MAX = 40000   # line hashes kept for one turn

_DEFAULTS = {"read_file": {"offset": 1, "limit": 250}}
_NUMBERED = re.compile(r"^ *(\d+)\t(.*)$")
_STRUCTURE = re.compile(
    r"^\s*(?:(?:async\s+)?def\s+\w|class\s+\w|(?:export\s+)?(?:default\s+)?(?:async\s+)?function\b|"
    r"(?:export\s+)?(?:const|let|var)\s+\w+\s*=\s*(?:async\s*)?(?:\(|function\b)|(?:pub\s+)?(?:fn|struct|enum|impl|trait)\s|"
    r"func\s+[\w(]|(?:public|private|protected)\s+[\w<>\[\], ]+\(|(?:export\s+)?(?:interface|type)\s+\w|#{1,4}\s+\S|"
    r"[A-Z][A-Z0-9_]{3,}\s*=)")


def canon(name, args):
    """The call with a tool's default arguments left out and its numbers as numbers."""
    d = _DEFAULTS.get(name)
    if not d or not isinstance(args, dict):
        return args
    out = {}
    for k, v in args.items():
        if k in d:
            try:
                v = int(v if v not in (None, "") else d[k])
            except (TypeError, ValueError):
                pass
            if v == d[k]:
                continue
        elif k == "question" and not v:
            continue
        out[k] = v
    return out


def outline(content, cap):
    """The structure of a numbered read_file result in at most `cap` characters, or "" when it is not one. Text from
    outside (fenced captures) does not start with a line number and is never outlined: it would lose its fence."""
    lines = str(content or "").split("\n")
    if not lines or not _NUMBERED.match(lines[0]):
        return ""
    first, picked, last = "", [], 0
    for ln in lines:
        m = _NUMBERED.match(ln)
        if not m:
            continue
        last = int(m.group(1))
        text = m.group(2).rstrip()
        if not first and len(text.strip(" \"'#/*")) > 8 and not text.startswith("#!"):
            first = f"{last}: {text.strip()[:160]}"
        elif _STRUCTURE.match(text):
            picked.append(f"{last}: {text.strip()[:90]}")
    if not picked:
        return ""       # prose or data: its head says more than an empty outline
    out = first
    for i, p in enumerate(picked):
        if len(out) + len(p) + 24 > cap:
            out += f"\n(+{len(picked) - i} more)"
            break
        out += "\n" + p
    return out.lstrip("\n")


OUTLINE_NOTE = ("you read this file; this is its outline with line numbers. For a detail, grep it or read only those "
                "lines (offset, limit), not the whole file again")


def drop_copies(msgs, tag):
    """Of several identical read_file results keep the newest; the older copies become one line. Returns how many."""
    seen, n = set(), 0
    for m in reversed(msgs):
        if m.get("role") != "tool" or m.get("tool_name") != "read_file":
            continue
        c = m.get("content") or ""
        if len(c) < 400 or "tool output trimmed]" in c:
            continue
        if c in seen:
            m["content"] = f"(the same text as a later read_file result in this chat)\n[{tag}]"
            n += 1
        seen.add(c)
    return n


def _sig(name, args):
    return name + json.dumps(canon(name, args), sort_keys=True, default=str)


def note_step(s, calls, results):
    """After a step's calls ran: '' (it showed something new, or did work), 'nudge' or 'stop'.

    Judged on what came BACK, not on the arguments: a shifted offset, or a listing sorted another way, is the same
    lines again. bash is judged on the command as well, because `mkdir a` and `mkdir b` both print the same line."""
    st = s.setdefault("_reread", {"calls": [], "lines": set(), "row": 0, "total": 0, "nudged": False})
    if not calls or len(calls) != len(results):
        return ""
    work = fresh = False
    for (name, args), res in zip(calls, results):
        text = str(res or "")
        if name not in LOOK_TOOLS:
            if not re.match(r"\s*(?:refused|not run|bad arguments|unknown or unavailable)\b", text, re.I):
                work = True
            continue
        sig = _sig(name, args)
        again = sig in st["calls"]
        if not again:
            st["calls"].append(sig)
        if "your reply reached the output limit" in text:
            fresh = True    # the reply was cut while it wrote the call: that is a full window, not a loop
            continue
        if re.match(r"\s*refused\b", text, re.I):
            continue
        got = {hash(ln.strip()) for ln in text.split("\n") if ln.strip()}
        new = got - st["lines"]
        if len(st["lines"]) < _SEEN_MAX:
            st["lines"] |= got
        if name == "bash" or len(got) < 4:
            fresh = fresh or not again or (name == "bash" and bool(new))
        else:
            fresh = fresh or len(new) > max(2, len(got) // 10)
    if work:
        # an edit, a test run, a fetch: looking at the files again after it is reasonable
        st.update(calls=[], lines=set(), row=0, total=0, nudged=False)
        return ""
    if fresh:
        st["row"] = 0
        return ""
    st["row"] += 1
    st["total"] += 1
    if st["row"] >= STOP_AT or st["total"] >= STOP_TOTAL:
        return "stop"
    if st["row"] >= NUDGE_AT and not st["nudged"]:
        st["nudged"] = True
        return "nudge"
    return ""


NUDGE = ("Your last steps only showed text you had already read this turn; nothing new came back. Older results are "
         "shortened to outlines to fit the window, so reading whole files again only pushes out the others. If one "
         "detail is missing, grep for it or read just those lines. If the user named a page or a URL and you have not "
         "opened it, open it now. Otherwise answer the user's request.")

STOP = ("Stop calling tools: your last steps only read again what you had already read. Your tools are off for the rest "
        "of this turn. Answer the user's request (their last message before this notice) from what you read, the "
        "outlines included. Do not mention this notice. Say plainly what you did not open or could not check.")
