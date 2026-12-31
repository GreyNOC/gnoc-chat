"""Where the time of a message goes: one line per call to a model this computer runs, with what the engine itself measured
(loading, the prompt it read, the part it still had), and `/perf` to show it. Numbers only, never any text."""
import contextlib
import json
import os
import threading
import time

KEEP = 400           # lines kept; the file is cut back to this when it reaches twice as many
_lock = threading.Lock()


def path():
    from .state import STATE
    return os.path.join(STATE.agent_dir, "turn-times.jsonl")


def note(model, host, done, first, total, tools=0):
    """done: the engine's closing row ({} when the answer was cut off). Never raises: a log must not cost an answer."""
    with contextlib.suppress(Exception):
        n = int(done.get("prompt_eval_count") or 0)
        cached = min(n, int(done.get("prompt_cached_count") or 0))
        row = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "pid": os.getpid(), "job": _job(), "model": model, "host": host,
               "tools": tools, "prompt": n, "cached": cached if "prompt_cached_count" in done else None,
               "load_s": _s(done.get("load_duration")), "read_s": _s(done.get("prompt_eval_duration")),
               "first_s": round(first, 2) if first else None, "total_s": round(total, 2),
               "out": int(done.get("eval_count") or 0)}
        with _lock:
            p = path()
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "a", encoding="utf-8") as f:
                f.write(json.dumps(row) + "\n")
            if os.path.getsize(p) > KEEP * 2 * 300:
                rows = read(KEEP)
                with open(p, "w", encoding="utf-8") as f:
                    f.writelines(json.dumps(r) + "\n" for r in rows)


def _s(ns):
    return round(int(ns or 0) / 1e9, 2)


def _job():
    """"chat" for the answer the person waits for, else the background job's name."""
    t = threading.current_thread()
    return "chat" if t is threading.main_thread() else "side"


def read(n=20):
    try:
        with open(path(), encoding="utf-8") as f:
            lines = f.readlines()[-n:]
    except OSError:
        return []
    out = []
    for ln in lines:
        with contextlib.suppress(ValueError):
            r = json.loads(ln)
            if isinstance(r, dict):
                out.append(r)
    return out


def table(rows):
    """The rows as text, and a line saying what was slow when something was."""
    if not rows:
        return "no model call on this computer has been timed yet"
    out = [f"{'time':9}{'for':6}{'model':22}{'prompt':>8}{'cached':>8}{'new':>7}{'load':>7}{'read':>7}{'first':>7}{'total':>7}"]
    for r in rows:
        n, c = r.get("prompt") or 0, r.get("cached")
        first = r.get("first_s")
        out.append(f"{str(r.get('ts'))[11:19]:9}{str(r.get('job')):6}{str(r.get('model')).split('/')[-1][:20]:22}{n:>8}"
                   f"{'?' if c is None else c:>8}{'?' if c is None else n - c:>7}{r.get('load_s') or 0:>7.1f}"
                   f"{r.get('read_s') or 0:>7.1f}{'-' if first is None else format(first, '.1f'):>7}{r.get('total_s') or 0:>7.1f}")
    loads = sum((r.get("load_s") or 0) > 0.5 for r in rows[1:])
    if loads:
        out.append(f"the model was loaded {loads} more time(s) after the first of these calls")
    return "\n".join(out)
