"""gnoc_swarm.py - a managed swarm: a task DAG, workers, budgets, retries, a shared blackboard and a report.

WHY THIS FILE EXISTS. `delegate`, `fan_out` and `team` run a FLAT batch of independent tasks once and return
their digests. Long hunts and SWE jobs need more than a batch: tasks whose answers feed later tasks, a
place to keep what the swarm has already proven so every worker and the next turn can read it, retries that
carry the failure context, bounded attempts and budgets, cancellation/resume, follow-up tasks raised from a
worker's own `open_questions`, and ONE synthesis the lead reads instead of a pile of digests.

This module owns the state and the scheduler only. It is standard-library-only (like gnoc_mesh) so it can
be tested with a fake runner and no model or GPU. The tool integration in gnoc_tools/agents.py supplies the
real runner (`run_worker` / `run_builder` under `gnoc_subagents.POOL`) and the lead-facing tool.

State lives in one JSON file per swarm under `.claude/state/orch/swarm/<id>.json` (GNOC_SWARM_DIR moves it;
`isolated()` points tests at a throwaway directory). The shape:

    {id, created, updated, goal, program, kind, status, max_workers, max_tasks, max_attempts,
     max_followups, budget: {max_tokens, wall_seconds},
     tasks: [{id, title, brief, role, kind, priority, depends_on, isolated, status, attempts,
              created, updated, started, finished, result, error, tokens}],
     facts: [{ts, task, text, evidence}], open: [str], followups_made, report}

Task states: pending -> running -> done | failed, plus blocked (a dependency failed) and cancelled.
Nothing here probes, runs a model or writes outside the state file and the swarm outcome ledger.
"""
from __future__ import annotations

import contextlib
import json
import os
import re
import tempfile
import threading
import time
from datetime import datetime, timezone

WS = (os.environ.get("GNOC_WORKSPACE") or os.environ.get("GNOC_WS")
      or os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DIR = os.environ.get("GNOC_SWARM_DIR") or os.path.join(WS, ".claude/state/orch/swarm")
# the measured history (same directory as the lesson book), read by gnoc_learn.technique_stats
OUTCOMES = os.environ.get("GNOC_SWARM_OUTCOMES") or os.path.join(WS, ".claude/state/orch/agent/swarm-outcomes.jsonl")
KINDS = ("hunt", "swe", "review", "general")
ROLES = ("hunter", "analyst", "builder", "reviewer", "tester", "researcher", "architect", "security", "docs",
         "worker")
STATES = ("pending", "running", "done", "failed", "blocked", "cancelled")
SWARM_STATES = ("open", "running", "done", "cancelled")
MAX_TASKS_LIMIT = 64
MAX_WORKERS_LIMIT = 8
MAX_ATTEMPTS_LIMIT = 4
DEFAULT_MAX_TASKS = 24
DEFAULT_MAX_WORKERS = 3
DEFAULT_MAX_ATTEMPTS = 2
DEFAULT_MAX_FOLLOWUPS = 6
_ID_RE = re.compile(r"^(T\d{1,4}|sw-[A-Za-z0-9._-]{4,60})$")
_TID_RE = re.compile(r"^T\d+$")
_lock = threading.Lock()
_counter = [0]


# ------------------------------------------------------------------ small helpers

def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def safe(text, limit: int = 4000) -> str:
    """Untrusted / model-written text made safe for one JSON line and bounded."""
    s = str(text or "")
    out = []
    for ch in s:
        if ch in "\r\n\t":
            out.append(" ")
        elif ord(ch) < 32 or ord(ch) == 127:
            continue
        else:
            out.append(ch)
    return " ".join("".join(out).split())[:limit]


def _clamp_int(value, default: int, lo: int, hi: int) -> int:
    try:
        n = int(value)
    except (TypeError, ValueError):
        n = default
    return max(lo, min(hi, n))


def _words(text) -> set[str]:
    return {w for w in re.findall(r"[a-z0-9][a-z0-9._/-]{2,}", str(text or "").lower())}


def _similar(a, b) -> float:
    wa, wb = _words(a), _words(b)
    return len(wa & wb) / max(1, len(wa | wb))


@contextlib.contextmanager
def isolated(path=None):
    """Point the whole swarm store (and its outcome ledger) at a throwaway directory; restore on exit."""
    global DIR, OUTCOMES
    saved = (DIR, OUTCOMES)
    d = path or tempfile.mkdtemp(prefix="gnoc-swarm-")
    os.makedirs(d, exist_ok=True)
    DIR = d
    OUTCOMES = os.path.join(d, "swarm-outcomes.jsonl")
    try:
        yield d
    finally:
        DIR, OUTCOMES = saved


def _path(sid: str) -> str:
    if not _ID_RE.match(str(sid or "")):
        raise ValueError(f"bad swarm id: {safe(sid, 60)!r}")
    return os.path.join(DIR, sid + ".json")


def new_id() -> str:
    with _lock:
        _counter[0] += 1
        n = _counter[0]
    stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
    return f"sw-{stamp}-{os.getpid() % 10000:04d}{n:02d}"


# ------------------------------------------------------------------ state

def _valid(sw) -> bool:
    return isinstance(sw, dict) and bool(_ID_RE.match(str(sw.get("id") or ""))) \
        and isinstance(sw.get("tasks"), list) and sw.get("status") in SWARM_STATES


def load(sid: str):
    """One swarm by id, or None when missing/unreadable/invalid (never raises on a corrupt file)."""
    try:
        p = _path(sid)
        with open(p, encoding="utf-8") as fh:
            sw = json.load(fh)
    except (OSError, ValueError):
        return None
    if not _valid(sw) or sw.get("id") != sid:
        return None
    for t in sw["tasks"]:
        if isinstance(t, dict) and t.get("status") not in STATES:
            t["status"] = "pending"
    return sw


def save(sw: dict) -> dict:
    if not _valid(sw):
        raise ValueError("not a swarm")
    sw["updated"] = now()
    os.makedirs(DIR, exist_ok=True)
    p = _path(sw["id"])
    tmp = f"{p}.{os.getpid()}.{threading.get_ident()}.tmp"
    with _lock:
        with open(tmp, "w", encoding="utf-8") as fh:
            # a worker's result can quote a token it read; the state file and its blackboard are on disk, so they
            # go through the secret scrubber like the saved chats do (QAQC 2026-12-14)
            json.dump(_redacted(sw), fh, indent=1, ensure_ascii=False)
        os.replace(tmp, p)
    return sw


def _redacted(obj):
    try:
        import gnoc_secrets
        return gnoc_secrets.redact_tree(obj)
    except Exception:  # noqa: BLE001 - no scrubber (a bare test): the object as it is
        return obj


def list_swarms(limit: int = 20) -> list[dict]:
    """Newest-first summaries: id, goal, status, counts, updated."""
    rows = []
    try:
        names = [n for n in os.listdir(DIR) if n.endswith(".json") and _ID_RE.match(n[:-5])]
    except OSError:
        return []
    for name in names:
        sw = load(name[:-5])
        if not sw:
            continue
        c = counts(sw)
        rows.append({"id": sw["id"], "goal": sw.get("goal", "")[:120], "kind": sw.get("kind", ""),
                     "program": sw.get("program", ""), "status": sw.get("status", ""), "updated": sw.get("updated", ""),
                     "tasks": len(sw["tasks"]), **c})
    rows.sort(key=lambda r: str(r.get("updated") or ""), reverse=True)
    return rows[:max(1, int(limit or 20))]


def latest(open_only: bool = False):
    """The most recently updated swarm (an open one when open_only)."""
    try:
        names = [n for n in os.listdir(DIR) if n.endswith(".json") and _ID_RE.match(n[:-5])]
    except OSError:
        return None
    best = None
    for name in names:
        sw = load(name[:-5])
        if not sw or (open_only and sw.get("status") not in ("open", "running")):
            continue
        if best is None or str(sw.get("updated") or "") > str(best.get("updated") or ""):
            best = sw
    return best


def get(sid: str = "", open_only: bool = False):
    """A swarm by exact id, or the latest one (raises ValueError when there is none)."""
    if sid:
        sw = load(sid)
        if not sw:
            raise ValueError(f"no swarm {safe(sid, 60)!r}; /swarm list shows the ids")
        return sw
    sw = latest(open_only=open_only)
    if not sw:
        raise ValueError("no swarm yet: create one with the swarm tool or /swarm")
    return sw


def counts(sw: dict) -> dict:
    out = {s: 0 for s in STATES}
    for t in sw.get("tasks") or []:
        st = t.get("status") if t.get("status") in out else "pending"
        out[st] += 1
    return out


# ------------------------------------------------------------------ task intake

def _deps(value) -> list[str]:
    if value in (None, "", [], {}):
        return []
    vals = value if isinstance(value, (list, tuple)) else re.split(r"[,\s]+", str(value))
    out = []
    for v in vals:
        v = str(v or "").strip().upper()
        if not v:
            continue
        if v.isdigit():
            v = "T" + v
        if _TID_RE.match(v) and v not in out:
            out.append(v)
    return out


def norm_task(raw, default_kind: str = "general") -> dict | None:
    """One task dict from a string or object; None for an empty/too-short entry."""
    if isinstance(raw, dict):
        title = safe(raw.get("title") or raw.get("role") or "", 160)
        brief = safe(raw.get("brief") or raw.get("task") or raw.get("text") or raw.get("content") or "", 4000)
        role = safe(raw.get("role") or "worker", 24).lower()
        kind = safe(raw.get("kind") or default_kind, 16).lower()
        deps = _deps(raw.get("depends_on") if raw.get("depends_on") is not None else raw.get("deps"))
        iso = bool(raw.get("isolated", False))
        priority = _clamp_int(raw.get("priority"), 0, -100, 100)
    else:
        title = ""
        brief = safe(raw, 4000)
        role = "worker"
        kind = default_kind
        deps, iso, priority = [], False, 0
    if len(brief) < 12 and len(title) < 12:
        return None
    if not title:
        title = brief[:120]
    if role not in ROLES:
        role = "worker"
    if kind not in KINDS:
        kind = default_kind if default_kind in KINDS else "general"
    if kind == "swe" and role in ("builder", "implementer", "fixer"):
        iso = True
    return {"title": title, "brief": brief or title, "role": role, "kind": kind, "priority": priority,
            "depends_on": deps, "isolated": iso}


def _new_task(tid: str, item: dict, origin: str = "") -> dict:
    t = {"id": tid, "title": item["title"], "brief": item["brief"], "role": item["role"], "kind": item["kind"],
         "priority": item["priority"], "depends_on": list(item["depends_on"]), "isolated": bool(item["isolated"]),
         "status": "pending", "attempts": 0, "created": now(), "updated": now(), "started": "", "finished": "",
         "result": None, "error": "", "tokens": 0}
    if origin:
        t["origin"] = origin
    return t


def _next_tid(sw: dict) -> str:
    nums = [int(t["id"][1:]) for t in sw.get("tasks") or []
            if isinstance(t, dict) and _TID_RE.match(str(t.get("id") or ""))]
    return f"T{max(nums or [0]) + 1}"


def _existing_titles(sw: dict) -> list[str]:
    return [str(t.get("title") or "") + " " + str(t.get("brief") or "") for t in sw.get("tasks") or []
            if isinstance(t, dict) and t.get("status") not in ("cancelled", "failed")]


def add_tasks(sw: dict, raw) -> list[dict]:
    """Append tasks to a swarm (deduped, capped). Returns the tasks added. Mutates sw; caller saves."""
    if isinstance(raw, str):
        try:
            parsed = json.loads(raw)
            raw = parsed if isinstance(parsed, (list, tuple)) else [raw]
        except ValueError:
            raw = [x.strip() for x in raw.splitlines() if x.strip()]
    items = list(raw or []) if isinstance(raw, (list, tuple)) else []
    have = list(sw.get("tasks") or [])
    existing = _existing_titles(sw)
    cap = int(sw.get("max_tasks") or DEFAULT_MAX_TASKS)
    nums = [int(t["id"][1:]) for t in have if isinstance(t, dict) and _TID_RE.match(str(t.get("id") or ""))]
    nxt = max(nums or [0]) + 1
    added = []
    for entry in items:
        if len(have) + len(added) >= cap:
            break
        item = norm_task(entry, sw.get("kind") or "general")
        if not item:
            continue
        txt = item["title"] + " " + item["brief"]
        if any(_similar(txt, old) >= 0.88 for old in existing):
            continue
        t = _new_task(f"T{nxt}", item)
        nxt += 1
        added.append(t)
        existing.append(txt)
    # dependencies may name a task added in THIS batch as well as an existing one; drop anything else
    all_tids = {t["id"] for t in have if isinstance(t, dict) and t.get("id")} | {t["id"] for t in added}
    for t in added:
        t["depends_on"] = [d for d in t.get("depends_on") or [] if d in all_tids and d != t["id"]]
    sw.setdefault("tasks", []).extend(added)
    if added:
        sw["updated"] = now()
    return added


def create(goal: str = "", program: str = "", kind: str = "general", tasks=None, max_workers=None,
           max_tasks=None, max_attempts=None, max_followups=None, budget=None, sid=None) -> dict:
    """Create and persist a swarm. Tasks may be strings or {title, brief, role, depends_on, isolated}."""
    kind = safe(kind or "general", 16).lower()
    if kind not in KINDS:
        kind = "general"
    sw = {
        "id": safe(sid, 60) if sid else new_id(),
        "created": now(), "updated": now(),
        "goal": safe(goal, 400) or "swarm",
        "program": safe(program, 80),
        "kind": kind,
        "status": "open",
        "max_workers": _clamp_int(max_workers, DEFAULT_MAX_WORKERS, 1, MAX_WORKERS_LIMIT),
        "max_tasks": _clamp_int(max_tasks, DEFAULT_MAX_TASKS, 1, MAX_TASKS_LIMIT),
        "max_attempts": _clamp_int(max_attempts, DEFAULT_MAX_ATTEMPTS, 1, MAX_ATTEMPTS_LIMIT),
        "max_followups": _clamp_int(max_followups, DEFAULT_MAX_FOLLOWUPS, 0, 16),
        "budget": {"max_tokens": _clamp_int((budget or {}).get("max_tokens") if isinstance(budget, dict) else None,
                                            0, 0, 10 ** 9),
                   "wall_seconds": _clamp_int((budget or {}).get("wall_seconds") if isinstance(budget, dict) else None,
                                              0, 0, 86400)},
        "tasks": [], "facts": [], "open": [], "followups_made": 0, "report": "",
    }
    if not _ID_RE.match(sw["id"]):
        raise ValueError("bad swarm id")
    if tasks:
        add_tasks(sw, tasks)
    if not sw["tasks"] and not str(goal or "").strip():
        raise ValueError("a swarm needs a goal or at least one task")
    save(sw)
    return sw


# ------------------------------------------------------------------ the graph

def advance(sw: dict) -> None:
    """Mark a pending task blocked when any dependency failed, was cancelled or is blocked; persist changes."""
    by_id = {t["id"]: t for t in sw.get("tasks") or [] if isinstance(t, dict) and t.get("id")}
    changed = False
    for t in sw.get("tasks") or []:
        if t.get("status") != "pending":
            continue
        deps = t.get("depends_on") or []
        if any((by_id.get(d) or {}).get("status") in ("failed", "cancelled", "blocked") for d in deps):
            t["status"] = "blocked"
            t["updated"] = now()
            changed = True
    if changed:
        sw["updated"] = now()
        save(sw)


def ready(sw: dict) -> list[dict]:
    """Pending tasks whose dependencies are all done, highest priority first then creation order."""
    by_id = {t["id"]: t for t in sw.get("tasks") or [] if isinstance(t, dict) and t.get("id")}
    out = []
    for t in sw.get("tasks") or []:
        if not isinstance(t, dict) or t.get("status") != "pending":
            continue
        if all((by_id.get(d) or {}).get("status") == "done" for d in t.get("depends_on") or []):
            out.append(t)
    order = {t["id"]: i for i, t in enumerate(sw.get("tasks") or []) if isinstance(t, dict) and t.get("id")}
    out.sort(key=lambda t: (-int(t.get("priority") or 0), order.get(t["id"], 0)))
    return out


def claim(sw: dict, tid: str) -> dict | None:
    """Mark one ready task running and count an attempt. Returns the task, or None if not claimable."""
    for t in sw.get("tasks") or []:
        if isinstance(t, dict) and t.get("id") == tid:
            if t.get("status") != "pending":
                return None
            t["status"] = "running"
            t["attempts"] = int(t.get("attempts") or 0) + 1
            t["started"] = t.get("started") or now()
            t["updated"] = now()
            sw["updated"] = now()
            save(sw)
            return t
    return None


def _unclaim(sw: dict, tid: str) -> None:
    """An interrupted slot did not run: give the attempt back and make the task pausable again."""
    for t in sw.get("tasks") or []:
        if isinstance(t, dict) and t.get("id") == tid and t.get("status") == "running":
            t["status"] = "pending"
            t["attempts"] = max(0, int(t.get("attempts") or 0) - 1)
            t["updated"] = now()
            sw["updated"] = now()
            save(sw)
            return


# ------------------------------------------------------------------ summary parsing

def _fallback_parse(text) -> dict:
    """Last balanced {...} with a `result` key, trailing commas tolerated; else the whole text as result."""
    raw = str(text or "").strip()
    spans, depth, start, in_str, esc = [], 0, -1, False, False
    for i, ch in enumerate(raw):
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"' and depth:
            in_str = True
        elif ch == "{":
            if depth == 0:
                start = i
            depth += 1
        elif ch == "}" and depth:
            depth -= 1
            if depth == 0:
                spans.append(raw[start:i + 1])
    for c in reversed(spans):
        for attempt in (c, re.sub(r",\s*([}\]])", r"\1", c)):
            try:
                obj = json.loads(attempt)
            except ValueError:
                continue
            if isinstance(obj, dict) and "result" in obj:
                out = {"result": safe(obj.get("result"), 8000), "evidence": [safe(x, 400) for x in
                       (obj.get("evidence") if isinstance(obj.get("evidence"), list) else [])][:20],
                       "files": [safe(x, 400) for x in (obj.get("files") if isinstance(obj.get("files"), list) else [])][:30],
                       "open_questions": [safe(x, 400) for x in
                                          (obj.get("open_questions") if isinstance(obj.get("open_questions"), list) else [])][:10]}
                return out
    return {"result": safe(raw, 8000), "evidence": [], "files": [], "open_questions": []}


def parse_summary(raw) -> dict:
    """{result, evidence, files, open_questions, needs_approval, tokens, status} from a worker answer."""
    if isinstance(raw, dict):
        out = {"result": safe(raw.get("result"), 8000),
               "evidence": [safe(x, 400) for x in (raw.get("evidence") if isinstance(raw.get("evidence"), list)
                                                    else [])][:20],
               "files": [safe(x, 400) for x in (raw.get("files") if isinstance(raw.get("files"), list) else [])][:30],
               "open_questions": [safe(x, 400) for x in (raw.get("open_questions") if isinstance(
                   raw.get("open_questions"), list) else [])][:10],
               "needs_approval": [safe(x, 300) for x in (raw.get("needs_approval") if isinstance(
                   raw.get("needs_approval"), list) else [])][:10],
               "tokens": _clamp_int(raw.get("tokens"), 0, 0, 10 ** 9),
               "status": safe(raw.get("status") or "done", 20)}
        return out
    try:
        import gnoc_subagents as SA
        got = SA.parse_summary(raw)
    except Exception:   # noqa: BLE001 - standalone fallback
        got = _fallback_parse(raw)
    return {"result": safe(got.get("result"), 8000),
            "evidence": [safe(x, 400) for x in (got.get("evidence") or [])][:20],
            "files": [safe(x, 400) for x in (got.get("files") or [])][:30],
            "open_questions": [safe(x, 400) for x in (got.get("open_questions") or [])][:10],
            "needs_approval": [], "tokens": 0, "status": "done"}


# ------------------------------------------------------------------ completion, retries, follow-ups

def _spawn_followups(sw: dict, task: dict, qs: list[str]) -> list[dict]:
    """Queue up to 2 follow-up tasks per done task from its open_questions, capped by max_followups."""
    room = int(sw.get("max_followups") or 0) - int(sw.get("followups_made") or 0)
    if room <= 0 or not qs:
        return []
    added = []
    existing = _existing_titles(sw)
    for q in qs:
        if room <= 0:
            break
        q = safe(q, 400)
        if len(q) < 12 or any(_similar(q, old) >= 0.8 for old in existing):
            continue
        item = {"title": safe("follow-up: " + q, 160), "brief": safe(f"Follow up on task {task['id']} "
                                                                   f"({task.get('title', '')}): {q}", 4000),
                "role": task.get("role") or "worker", "kind": task.get("kind") or sw.get("kind") or "general",
                "priority": int(task.get("priority") or 0), "depends_on": [], "isolated": False}
        t = _new_task(_next_tid(sw), item, origin=task["id"])
        sw.setdefault("tasks", []).append(t)
        added.append(t)
        existing.append(q)
        sw["followups_made"] = int(sw.get("followups_made") or 0) + 1
        room -= 1
        if len(added) >= 2:
            break
    return added


def finish(sw: dict, tid: str, raw, *, error: str = "", elapsed: float = 0.0) -> dict:
    """Record one worker's result: success, a retry when attempts remain, or a final failure."""
    task = next((t for t in sw.get("tasks") or [] if isinstance(t, dict) and t.get("id") == tid), None)
    if task is None:
        raise ValueError(f"no task {tid}")
    if error:
        res = {"result": safe(error, 4000), "evidence": [], "files": [], "open_questions": [],
               "needs_approval": [], "tokens": 0, "status": "failed"}
    elif raw is None:
        _unclaim(sw, tid)
        return task
    elif isinstance(raw, BaseException):
        res = {"result": f"worker failed: {type(raw).__name__}: {safe(raw, 500)}", "evidence": [], "files": [],
               "open_questions": [], "needs_approval": [], "tokens": 0, "status": "failed"}
    else:
        res = parse_summary(raw)
    task["tokens"] = int(task.get("tokens") or 0) + int(res.get("tokens") or 0)
    task["updated"] = now()
    task["finished"] = now()
    st = str(res.get("status") or "done").lower()
    text = str(res.get("result") or "")
    # a worker that ran out of time, tokens or steps, or was refused, did NOT do its task: it was marked done and its
    # partial text became a "proven fact" its dependents built on (QAQC 2026-12-14)
    failed = error != "" or st in ("failed", "cancelled", "refused", "time_limit", "token_limit", "step_limit",
                                   "timeout", "timed_out", "error", "interrupted") \
        or text.startswith(("worker failed", "bot failed", "refused:", "bad arguments:", "not run:"))
    if st == "cancelled" and not error:
        _unclaim(sw, tid)
        return task
    if failed:
        task["error"] = safe(text or st, 1000)
        task["attempts"] = int(task.get("attempts") or 1)
        if task["attempts"] < int(sw.get("max_attempts") or DEFAULT_MAX_ATTEMPTS):
            task["status"] = "pending"      # retry; the retry brief carries task['error']
            task["result"] = res
        else:
            task["status"] = "failed"
            task["result"] = res
        sw["updated"] = now()
        save(sw)
        return task
    task["status"] = "done"
    task["error"] = ""
    task["result"] = res
    facts = sw.setdefault("facts", [])
    if text:
        facts.append({"ts": now(), "task": tid, "text": safe(text, 600), "evidence": list(res.get("evidence") or [])[:5]})
    opened = sw.setdefault("open", [])
    for q in res.get("open_questions") or []:
        if q and q not in opened:
            opened.append(q)
    if len(facts) > 200:
        del facts[:len(facts) - 200]
    if len(opened) > 60:
        del opened[:len(opened) - 60]
    _spawn_followups(sw, task, list(res.get("open_questions") or []))
    sw["updated"] = now()
    save(sw)
    return task


# ------------------------------------------------------------------ the scheduler

def _default_parallel(funcs, max_workers, timeouts=None):
    """Ordered results for zero-arg callables without depending on gnoc_agent._parallel."""
    import concurrent.futures as cf
    out = [None] * len(funcs)
    n = max(1, min(int(max_workers or 1), max(1, len(funcs))))
    with cf.ThreadPoolExecutor(max_workers=n) as ex:
        futs = []
        for fn in funcs:
            def run(fn=fn):
                try:
                    return fn()
                except BaseException as e:  # noqa: BLE001 - carried back in the slot, never swallowed
                    return e
            futs.append(ex.submit(run))
        for i, fut in enumerate(futs):
            try:
                out[i] = fut.result(timeout=(timeouts[i] if timeouts else None))
            except Exception as e:  # noqa: BLE001
                out[i] = e
    return out


def run(sw, runner, *, parallel=None, should_stop=None, max_rounds=None, on_event=None) -> dict:
    """Drive the swarm until every runnable task is done/failed/blocked, or should_stop() turns true.

    runner(task, swarm) -> str or summary dict (or raise). parallel(funcs, max_workers, timeouts=None) -> list.
    The runner is responsible for its own per-task sandbox and pool slot; this scheduler bounds the number
    of tasks in flight to sw['max_workers'], never retries past max_attempts, and persists after every batch.
    """
    sw = load(sw) if isinstance(sw, str) else sw
    if not sw:
        raise ValueError("no such swarm")
    if sw.get("status") == "cancelled":
        return sw
    par = parallel or _default_parallel
    for t in sw["tasks"]:
        # a task still "running" when a run starts was left by a run that died (Stop, a crash): it never finished,
        # and its dependents waited on it forever (QAQC 2026-12-14). One runner drives a swarm at a time.
        if isinstance(t, dict) and t.get("status") == "running":
            t["status"] = "pending"

    def cancelled_on_disk():
        # /swarm cancel from another terminal writes the file; this run kept its own copy and saved over it
        disk = load(sw["id"])
        return bool(disk and disk.get("status") == "cancelled")

    user_stop = should_stop or (lambda: False)

    def stop():
        if user_stop():
            return True
        if cancelled_on_disk():
            sw["status"] = "cancelled"
            return True
        return False
    rounds_cap = _clamp_int(max_rounds, max(8, len(sw["tasks"]) * int(sw.get("max_attempts") or 2) + 6), 1, 500)
    sw["status"] = "running"
    started = time.time()
    ran_any = False
    rounds = 0
    while rounds < rounds_cap and not stop():
        rounds += 1
        advance(sw)
        todo = ready(sw)
        if not todo:
            break
        width = max(1, min(int(sw.get("max_workers") or DEFAULT_MAX_WORKERS), len(todo)))
        batch = todo[:width]
        claimed = []
        for t in batch:
            got = claim(sw, t["id"])
            if got:
                claimed.append(json.loads(json.dumps(got)))
        if not claimed:
            break
        save(sw)
        if on_event:
            with contextlib.suppress(Exception):
                on_event("batch", claimed)
        budget_tokens = int((sw.get("budget") or {}).get("max_tokens") or 0)
        used = sum(int(t.get("tokens") or 0) for t in sw["tasks"] if isinstance(t, dict))
        if budget_tokens and used >= budget_tokens:
            for t in claimed:
                _unclaim(sw, t["id"])
            break

        def one(task):
            if stop():
                return None
            return runner(task, sw)

        got = par([(lambda task=task: one(task)) for task in claimed], width)
        stop_after = stop()
        for task, res in zip(claimed, got):
            if stop_after and res is None:
                _unclaim(sw, task["id"])
                continue
            if isinstance(res, BaseException):
                finish(sw, task["id"], None, error=f"worker failed: {type(res).__name__}: {safe(res, 500)}")
            elif res is None:
                _unclaim(sw, task["id"])
            else:
                finish(sw, task["id"], res)
            ran_any = True
            if on_event:
                with contextlib.suppress(Exception):
                    on_event("task", next((t for t in sw["tasks"] if t.get("id") == task["id"]), task))
        save(sw)
    advance(sw)
    if sw.get("status") == "cancelled":
        for t in sw["tasks"]:
            if isinstance(t, dict) and t.get("status") in ("pending", "blocked", "running"):
                t["status"] = "cancelled"
                t["updated"] = now()
    left = [t for t in sw["tasks"] if t.get("status") in ("pending", "running", "blocked")]
    if not left and sw.get("status") != "cancelled":
        sw["status"] = "done"
    elif sw.get("status") == "running":
        sw["status"] = "open"
    sw["report"] = report_text(sw)
    save(sw)
    if ran_any:
        record_outcome(sw, elapsed=time.time() - started)
    return sw


def cancel(sid: str, why: str = "") -> dict:
    """Cancel a swarm: pending and blocked tasks become cancelled; finished work is kept."""
    sw = get(sid)
    for t in sw.get("tasks") or []:
        if isinstance(t, dict) and t.get("status") in ("pending", "blocked", "running"):
            t["status"] = "cancelled"
            t["error"] = safe(why or "cancelled", 300)
            t["updated"] = now()
    sw["status"] = "cancelled"
    sw["report"] = report_text(sw)
    return save(sw)


# ------------------------------------------------------------------ reporting and the outcome ledger

def status_text(sw: dict) -> str:
    c = counts(sw)
    bits = [f"SWARM {sw['id']} [{sw.get('status')}] {sw.get('kind')}"
            + (f" program={sw.get('program')}" if sw.get("program") else "")]
    bits.append(f"  goal: {sw.get('goal', '')[:160]}")
    bits.append("  tasks: " + ", ".join(f"{k}={v}" for k, v in c.items() if v)
                + f" · tokens {sum(int(t.get('tokens') or 0) for t in sw.get('tasks') or [] if isinstance(t, dict))}")
    nxt = ready(sw)
    if nxt:
        bits.append("  next: " + "; ".join(f"{t['id']} {t.get('title', '')[:70]}" for t in nxt[:4]))
    run = [t for t in sw.get("tasks") or [] if isinstance(t, dict) and t.get("status") == "running"]
    if run:
        bits.append("  running: " + ", ".join(t.get("id", "?") for t in run))
    bad = [t for t in sw.get("tasks") or [] if isinstance(t, dict) and t.get("status") in ("failed", "blocked")]
    if bad:
        bits.append("  failed/blocked: " + "; ".join(f"{t['id']} {t.get('error', '')[:80]}" for t in bad[:4]))
    return "\n".join(bits)


def report_text(sw: dict, cap: int = 10000) -> str:
    """One synthesis the lead can read: every task's outcome, the blackboard facts and what is still open."""
    lines = [status_text(sw), "", "RESULTS:"]
    for t in sw.get("tasks") or []:
        if not isinstance(t, dict):
            continue
        res = t.get("result") if isinstance(t.get("result"), dict) else {}
        head = f"- {t.get('id')} [{t.get('status')}, {t.get('role')}, {t.get('attempts', 0)} try] {t.get('title', '')[:120]}"
        lines.append(head)
        if t.get("status") == "done":
            txt = safe(res.get("result"), 600)
            if txt:
                lines.append(f"    {txt}")
            ev = res.get("evidence") or []
            if ev:
                lines.append("    evidence: " + " | ".join(safe(x, 160) for x in ev[:4]))
            fs = res.get("files") or []
            if fs:
                lines.append("    files: " + ", ".join(safe(x, 120) for x in fs[:6]))
            if res.get("needs_approval"):
                lines.append("    HELD FOR APPROVAL: " + "; ".join(safe(x, 160) for x in res["needs_approval"][:4]))
        elif t.get("status") in ("failed", "blocked"):
            lines.append(f"    {safe(t.get('error'), 240) or t.get('status')}")
    open_q = sw.get("open") or []
    if open_q:
        lines.append("")
        lines.append("OPEN QUESTIONS:")
        lines.extend("- " + safe(q, 240) for q in open_q[:12])
    facts = sw.get("facts") or []
    if facts:
        lines.append("")
        lines.append(f"BLACKBOARD ({len(facts)} fact(s), newest last):")
        lines.extend(f"- [{f.get('task', '?')}] {safe(f.get('text'), 220)}" for f in facts[-10:])
    out = "\n".join(lines)
    return out[:cap] + ("\n[... report cut]" if len(out) > cap else "")


def record_outcome(sw: dict, elapsed: float = 0.0) -> bool:
    """Append one ledger row per run for the learning loop; best effort, never fails a turn."""
    c = counts(sw)
    row = {"ts": round(time.time(), 3), "sid": sw.get("id"), "goal": safe(sw.get("goal"), 200),
           "program": sw.get("program", ""), "kind": sw.get("kind", ""), "status": sw.get("status", ""),
           "tasks": c,
           "tokens": sum(int(t.get("tokens") or 0) for t in sw.get("tasks") or [] if isinstance(t, dict)),
           "seconds": round(float(elapsed or 0), 1), "followups": int(sw.get("followups_made") or 0),
           "results": [{"id": t.get("id"), "role": t.get("role"), "kind": t.get("kind"),
                        "status": t.get("status"), "tokens": t.get("tokens", 0),
                        "title": safe(t.get("title"), 120)} for t in sw.get("tasks") or []
                       if isinstance(t, dict)][:64]}
    try:
        os.makedirs(os.path.dirname(OUTCOMES), exist_ok=True)
        with _lock, open(OUTCOMES, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(_redacted(row), ensure_ascii=False) + "\n")
        return True
    except OSError:
        return False


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(description="managed swarm state")
    ap.add_argument("cmd", nargs="?", default="list", choices=("list", "status", "report"))
    ap.add_argument("sid", nargs="?", default="")
    ns = ap.parse_args()
    if ns.cmd == "list":
        print(json.dumps(list_swarms(20), indent=1))
    else:
        sw = get(ns.sid)
        print(report_text(sw) if ns.cmd == "report" else status_text(sw))
