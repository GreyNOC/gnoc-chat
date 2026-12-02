"""CPU mode: notice when a local model answers from the CPU and run the chat accordingly.

A laptop with no usable GPU reads a prompt at 10-40 tokens a second, not thousands. Everything tuned for a card
then fails the same way, with the model working the whole time: the 360 s silence wall cut the first request
while the prompt was still being read (and the retry started the read again), the spinner turned red at 25 s
("stalled · check gnoc gpus"), the reasoning pass doubled every answer, and a tool list re-ranked per turn made
the server re-read the whole prompt on every message. The old check only saw a model that was ALREADY loaded
with nothing in GPU memory, so the first and slowest turn never got it (the user 2026-12-02: "it keeps stalling
on cpu laptops. the harness should auto check if its being offloaded to cpu and act accordingly").

offload(host, model) answers 'cpu', 'partial', 'gpu' or None (cannot tell), from, in order:
  1. GNOC_CPU_MODE (on/off; unset or 'auto' = detect)
  2. the server's own /api/ps row for the model (Ollama and gnoc's engine): how much of it is in GPU memory
  3. before it is loaded: what the last chat saw for this model (cpu-mode.json), else whether this computer has
     a graphics card a model can run on at all
What the rest of the harness asks of it: read_timeout (a silence wall sized to the prompt and the measured
speed), keep_alive, cap_think, tool_budget, stable_tools (one tool list for the chat, so the prompt cache holds),
and the spinner's stall_after / quiet_hint. Nothing here raises into a model call.
"""
import json
import os
import shutil
import subprocess
import sys
import threading
import time
import urllib.request

import llm_endpoints

PS_TTL = 60.0          # a verdict read from the server
GUESS_TTL = 10.0       # a guess made before the model was loaded: look again soon
SAVED_MAX_AGE = 30 * 86400
CPU_FRACTION = 0.5     # under this share of the model in GPU memory, it is treated as on the CPU
GPU_FRACTION = 0.9     # at or over this, it is on the GPU
DEFAULT_PROMPT_TPS = {"cpu": 12.0, "partial": 60.0}   # until this computer's own speed has been measured
LOAD_S = 90.0          # reading the model file into memory, before the prompt is read at all
WALL_MAX = float(os.environ.get("GNOC_CPU_TIMEOUT_MAX") or 3600)
CPU_KEEP_ALIVE = "30m"
STALL_AFTER_FIRST_TOKEN = 180.0   # a tool call is buffered whole by the server: minutes of quiet at 4 tok/s
STATE_FILE = "cpu-mode.json"

_lock = threading.Lock()
_verdicts = {}    # (host, model) -> (checked_at, ttl, state)
_rates = {}       # (host, model) -> {"prompt": tok/s, "gen": tok/s}
_gpu_here = []    # [True|False|None], probed once
_call = {"until": 0.0, "first": 0.0, "state": None, "expect": 0.0}   # the model call in flight, for the spinner


def _mode():
    raw = (os.environ.get("GNOC_CPU_MODE") or "").strip().lower()
    if raw in ("1", "on", "true", "yes", "cpu", "force"):
        return "cpu"
    if raw in ("0", "off", "false", "no", "gpu"):
        return "off"
    return "auto"


def _addr(host):
    try:
        if llm_endpoints.is_cloud(host):
            return None
        return llm_endpoints.HOSTS.get(host) if host != "split" else None
    except Exception:  # noqa: BLE001
        return None


def _is_loopback(addr):
    h = str(addr or "").rsplit(":", 1)[0].strip("[]").lower()
    return h in ("127.0.0.1", "localhost", "::1", "0.0.0.0", "")


def _ps_state(addr, model):
    """The state the server reports for a LOADED model, else None (not loaded, unreachable, no size_vram)."""
    try:
        with urllib.request.urlopen(f"http://{addr}/api/ps", timeout=2) as r:
            rows = json.loads(r.read().decode()).get("models") or []
    except Exception:  # noqa: BLE001 - unknown is not CPU
        return None
    if not isinstance(rows, list):
        return None
    for row in rows:
        if not isinstance(row, dict) or model not in (row.get("name"), row.get("model")):
            continue
        try:
            size = int(row.get("size") or 0)
            if "size_vram" not in row or size <= 0:
                return None
            share = int(row.get("size_vram") or 0) / size
        except (TypeError, ValueError):
            return None
        return "cpu" if share < CPU_FRACTION else ("gpu" if share >= GPU_FRACTION else "partial")
    return None


_DEDICATED = ("nvidia", "geforce", "rtx", "gtx", "quadro", "radeon rx", "radeon pro", "intel(r) arc", "intel arc")


def gpu_here():
    """True when this computer has a graphics card a model can run on, False when it clearly has none (integrated
    graphics only, or nothing), None when it cannot tell. Probed once a process."""
    if _gpu_here:
        return _gpu_here[0]
    got = None
    try:
        if sys.platform == "darwin":
            got = True                      # Metal, on Apple silicon and on the Intel Macs alike
        elif shutil.which("nvidia-smi"):
            out = subprocess.run(["nvidia-smi", "--query-gpu=memory.total", "--format=csv,noheader,nounits"],
                                 capture_output=True, text=True, timeout=5)
            got = True if (out.returncode == 0 and any(x.strip().isdigit() for x in out.stdout.split())) else None
        if got is None and os.path.isdir("/sys/class/drm"):
            best = 0
            for card in os.listdir("/sys/class/drm"):
                try:
                    with open(f"/sys/class/drm/{card}/device/mem_info_vram_total") as f:
                        best = max(best, int(f.read()))
                except (OSError, ValueError):
                    pass
            # AMD says how much memory the card has; an integrated chip reports its small shared slice
            got = best >= (3 << 30)
        if got is None and os.name == "nt":
            out = subprocess.run(["powershell", "-NoProfile", "-Command",
                                  "(Get-CimInstance Win32_VideoController).Name"],
                                 capture_output=True, text=True, timeout=8)
            names = out.stdout.lower()
            if out.returncode == 0 and names.strip():
                got = any(k in names for k in _DEDICATED)
    except Exception:  # noqa: BLE001 - cannot tell
        got = None
    _gpu_here.append(got)
    return got


def _state_path():
    try:
        from .runtime import bind
        return os.path.join(bind("AGENT_DIR")[0], STATE_FILE)
    except Exception:  # noqa: BLE001
        return None


def _saved(host, model):
    path = _state_path()
    if not path:
        return None
    try:
        with open(path, encoding="utf-8") as f:
            row = (json.load(f) or {}).get(f"{host}|{model}") or {}
        if time.time() - float(row.get("at") or 0) < SAVED_MAX_AGE and row.get("state") in ("cpu", "partial", "gpu"):
            return row["state"]
    except Exception:  # noqa: BLE001
        pass
    return None


def _save(host, model, state):
    path = _state_path()
    if not path or "unittest" in sys.modules or "pytest" in sys.modules:
        return   # a test's made-up model must not become the next real chat's first guess
    try:
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
            if not isinstance(data, dict):
                data = {}
        except (OSError, ValueError):
            data = {}
        key = f"{host}|{model}"
        if (data.get(key) or {}).get("state") == state and time.time() - float(data[key].get("at") or 0) < 86400:
            return
        data[key] = {"state": state, "at": int(time.time())}
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f)
        os.replace(tmp, path)
    except Exception:  # noqa: BLE001 - a hint, never a failure
        pass


def offload(host, model):
    """'cpu' | 'partial' | 'gpu' | None for this model on this host (see the module text for the order)."""
    mode = _mode()
    if mode == "off":
        return "gpu"
    addr = _addr(host)
    if not addr or not model:
        return None
    if mode == "cpu":
        return "cpu"
    key = (host, model)
    now = time.time()
    with _lock:
        hit = _verdicts.get(key)
    if hit and now - hit[0] < hit[1]:
        return hit[2]
    state, ttl = _ps_state(addr, model), PS_TTL
    if state:
        _save(host, model, state)
    else:
        ttl = GUESS_TTL   # not loaded yet: the first request is the slowest one, so guess rather than wait
        state = _saved(host, model)
        if state is None and _is_loopback(addr) and gpu_here() is False:
            state = "cpu"
    with _lock:
        _verdicts[key] = (now, ttl, state)
    return state


def is_cpu(host, model):
    return offload(host, model) == "cpu"


def forget():
    """Drop every cached verdict (tests, and after the engine restarts on another build)."""
    with _lock:
        _verdicts.clear()
        _rates.clear()
    _gpu_here.clear()
    _call.update(until=0.0, first=0.0, state=None, expect=0.0)


# ---- the measured speed -------------------------------------------------------------------------------------------

def note_rates(host, model, chunk):
    """Learn this computer's speed from a finished call's own counters (Ollama and gnoc's engine both send them)."""
    try:
        row = _rates.setdefault((host, model), {})
        for name, n_key, d_key, floor in (("prompt", "prompt_eval_count", "prompt_eval_duration", 64),
                                          ("gen", "eval_count", "eval_duration", 16)):
            n, ns = int(chunk.get(n_key) or 0), int(chunk.get(d_key) or 0)
            if n >= floor and ns > 0:
                tps = n / (ns / 1e9)
                row[name] = tps if name not in row else row[name] * 0.6 + tps * 0.4
    except Exception:  # noqa: BLE001
        pass


def rates(host, model):
    return dict(_rates.get((host, model)) or {})


def _est_tokens(body):
    try:
        return int(len(json.dumps([body.get("messages") or [], body.get("tools") or []], default=str)) / 3.2)
    except Exception:  # noqa: BLE001
        return 8000


def expected_read_s(host, model, body, state=None):
    """Seconds until the first token is likely, when the whole prompt has to be read."""
    state = state or offload(host, model)
    tps = (_rates.get((host, model)) or {}).get("prompt") or DEFAULT_PROMPT_TPS.get(state or "", 400.0)
    return LOAD_S + _est_tokens(body) / max(tps, 1.0)


def read_timeout(host, model, timeout, default, body):
    """The silence wall for this call. Unchanged on a GPU. On the CPU (or a mostly-CPU split) it grows to cover
    reading this prompt at this computer's speed, because a cut request is read again from the start."""
    base = float(timeout or default)
    try:
        state = offload(host, model)
        if state not in ("cpu", "partial"):
            return base
        if timeout is None and os.environ.get("GNOC_LLM_TIMEOUT"):
            return base   # he set the wall himself
        need = expected_read_s(host, model, body, state) * 1.6
        return max(base, min(need, max(WALL_MAX, base)))
    except Exception:  # noqa: BLE001
        return base


def keep_alive(host, model, default):
    """Reloading is cheap; re-reading the whole prompt after an unload is minutes. Keep it longer on the CPU."""
    if os.environ.get("GNOC_KEEP_ALIVE"):
        return default
    try:
        return CPU_KEEP_ALIVE if offload(host, model) == "cpu" else default
    except Exception:  # noqa: BLE001
        return default


def cap_think(host, model, think):
    """The reasoning pass this model gets on the CPU: none for a Qwen3, the shallowest for gpt-oss (it cannot be
    turned off). Any other family, any other state and GNOC_THINK_ON_CPU=1 leave the caller's value alone."""
    if think in (None, False) or os.environ.get("GNOC_THINK_ON_CPU") == "1":
        return think
    try:
        if offload(host, model) != "cpu":
            return think
    except Exception:  # noqa: BLE001
        return think
    m = str(model).lower()
    if "gpt-oss" in m:
        return "low"
    if "qwen3" in m:
        return False
    return think


def tool_budget(host, model, budget, ctx):
    """Fewer schema tokens on the CPU: every one of them is read at 12 tok/s before the first answer. The pinned
    core and the tools the conversation already uses are never dropped for budget, so nothing needed is lost."""
    try:
        if offload(host, model) == "cpu":
            return min(int(budget), max(2500, int(ctx * 0.2)))
    except Exception:  # noqa: BLE001
        pass
    return budget


def stable_tools(store, host, model, candidates, fitted, budget, tokens):
    """One tool list for the whole chat, in one order, while the model is on the CPU.

    The chat template renders the tools before the conversation, and the server reuses what it has already read
    only up to the first changed token. fit_tools re-ranks by the words of each message, so the list changed
    order on every turn and the whole prompt was read again: minutes a message on a CPU. Here the last list is
    kept as it was, tools this turn newly needs are added at its end, and a tool this turn's kind withholds is
    left out. It starts over only when the list has outgrown the budget by half."""
    try:
        if offload(host, model) != "cpu" or not isinstance(store, dict):
            return fitted

        def name(t):
            return (t.get("function") or {}).get("name")
        by = {name(t): t for t in candidates if name(t)}
        want = [name(t) for t in fitted if name(t) in by]
        prev = [n for n in (store.get("_cpu_tools") or []) if n in by]
        order = {n: i for i, n in enumerate(by)}
        merged = prev + sorted((n for n in want if n not in prev), key=order.get)
        if not prev or tokens([by[n] for n in merged]) > budget * 1.5:
            merged = sorted(want, key=order.get)   # registry order: the same set is the same bytes every turn
        store["_cpu_tools"] = list(merged)
        return [by[n] for n in merged]
    except Exception:  # noqa: BLE001
        return fitted


# ---- the call in flight, for the spinner --------------------------------------------------------------------------

def call_started(host, model, body):
    try:
        state = offload(host, model)
        slow = state in ("cpu", "partial")
        expect = expected_read_s(host, model, body, state) if slow else 0.0
        _call.update(state=state if slow else None, first=0.0, expect=expect, until=time.time() + expect * 1.6)
    except Exception:  # noqa: BLE001
        _call.update(state=None, first=0.0, expect=0.0, until=0.0)


def first_byte():
    if not _call["first"]:
        _call["first"] = time.time()


def call_ended():
    _call.update(state=None, first=0.0, expect=0.0, until=0.0)


def stall_after(default):
    """Seconds of quiet before the spinner may call the model stalled. On the CPU the quiet before the first
    token is the prompt being read, and the quiet after it is a tool call the server sends whole."""
    if _call["state"] and not _call["first"] and time.time() > _call["until"] + 30:
        call_ended()   # a call that failed before its first byte never said it ended
    if not _call["state"]:
        return default
    if _call["first"]:
        return max(default, STALL_AFTER_FIRST_TOKEN)
    return max(default, _call["expect"] * 1.6)


def quiet_hint(quiet, default=25):
    """What to say instead of 'stalled' while a slow model is quiet for a reason, else ''."""
    if not _call["state"] or quiet <= default:
        return ""
    where = "on the CPU" if _call["state"] == "cpu" else "partly on the CPU"
    if _call["first"]:
        return f"{where}: writing a tool call, nothing shows until it is whole"
    left = _call["expect"] - quiet
    if left > 20:
        return f"{where}: reading the prompt, about {_span(left)} more"
    return f"{where}: reading the prompt"


def _span(seconds):
    s = int(max(seconds, 0))
    return f"{s // 60} min" if s >= 90 else f"{s} s"


def note(host, model):
    """One line for them at the start of the first slow turn, else ''."""
    try:
        state = offload(host, model)
    except Exception:  # noqa: BLE001
        return ""
    if state not in ("cpu", "partial"):
        return ""
    short = str(model).split("/")[-1]
    if state == "partial":
        return (f"{short} is partly on the CPU, so answers are slower; waiting longer before calling it stalled. "
                "gnoc gpus shows what holds the card.")
    why = ("this computer has no graphics card it can use" if gpu_here() is False
           else "the graphics card is not being used (gnoc gpus says why)")
    return (f"CPU mode: {short} runs on the CPU ({why}). The first answer of a chat takes minutes while the prompt "
            "is read once; later ones reuse it. Reasoning is off, the tool list is short and fixed, and the wait "
            "limit is raised. A smaller model is faster: /model. GNOC_CPU_MODE=off turns this off.")
