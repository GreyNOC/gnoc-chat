"""What a model can do with its thinking: told by the model server, not by the model's name.

The effort dial, the reasoning switch and the sampling fix for loops all looked for "qwen3" or "gpt-oss" in the
model's name. A model saved under any other name ("my-coder", a GGUF added from disk, a newer family) got none of
them: /effort said one thing and the model did another (2026-12-27). The name is still read first, because
it is free; for every other name the server is asked once what the model file itself says (/api/show, which gnoc's
engine and Ollama both answer from the file).

think_kind(model, host):  'level'   takes a depth word (low / medium / high) and cannot be turned off: gpt-oss
                          'switch'  thinking is on or off: Qwen3 and later, DeepSeek R1 distills, most others
                          None      no thinking, or nobody could say
qwen3_like(model, host):  True for a model of the Qwen3 line, whatever it is saved as (gnoc_core.llm.sampling)
"""
import json
import threading
import time
import urllib.request

import llm_endpoints

FOUND_TTL = 3600.0    # a model's file does not change under its name often
MISS_TTL = 20.0       # the server was down or does not have it: ask again soon

_lock = threading.Lock()
_seen = {}            # (host, model) -> (until, {"kind":, "family":})


def _show(addr, model):
    """The server's /api/show row for this model; {} when it cannot say."""
    try:
        req = urllib.request.Request(f"http://{addr}/api/show", json.dumps({"model": model, "name": model}).encode(),
                                     {"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=2) as r:
            d = json.loads(r.read().decode())
        return d if isinstance(d, dict) else {}
    except Exception:  # noqa: BLE001 - not knowing is an answer
        return {}


def _lead_host():
    try:
        from .runtime import bind
        return llm_endpoints.split(bind("role_spec")[0]("lead"))[1]
    except Exception:  # noqa: BLE001
        return "local"


def _judge(row):
    tpl = str(row.get("template") or "")
    caps = row.get("capabilities") or []
    details = row.get("details") if isinstance(row.get("details"), dict) else {}
    family = str(details.get("family") or "").lower()
    if family in ("gpt-oss", "gptoss") or ("<|channel|>" in tpl and "reasoning_effort" in tpl):
        kind = "level"
    elif "enable_thinking" in tpl or "thinking" in caps:
        kind = "switch"
    else:
        kind = None
    return {"kind": kind, "family": family}


def look(model, host=None):
    """{"kind", "family"} for this model on this host, asked once and remembered."""
    host = host or _lead_host()
    key = (host, str(model))
    with _lock:
        hit = _seen.get(key)
    if hit and time.time() < hit[0]:
        return hit[1]
    try:
        addr = None if llm_endpoints.is_cloud(host) or host == "split" else llm_endpoints.HOSTS.get(host)
    except Exception:  # noqa: BLE001
        addr = None
    row = _show(addr, model) if addr and model else {}
    got = _judge(row)
    with _lock:
        _seen[key] = (time.time() + (FOUND_TTL if row else MISS_TTL), got)
    return got


def forget():
    with _lock:
        _seen.clear()


def think_kind(model, host=None):
    m = str(model or "").lower()
    if "gpt-oss" in m:
        return "level"
    if "qwen3" in m:
        return "switch"
    return look(model, host)["kind"]


def qwen3_like(model, host=None):
    return "qwen3" in str(model or "").lower() or look(model, host)["family"].startswith("qwen3")
