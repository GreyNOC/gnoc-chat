"""The lead model is loaded when the app opens, not by the first message, and freed when its last window closes.

The user 2026-12-28: "i want the agent spun up when the app is opened so we dont have to load it every time" and "close
the agents and free them on closing". opened() is called once by the terminal chat and once by the desktop window, and
closed() on every way out of either."""
import contextlib
import json
import os
import threading
import urllib.request

import llm_endpoints

LOAD_TIMEOUT = 900   # the first load of a big model from a slow disk; it runs in the background
_OPEN = [False]


def _open_dir():
    return os.path.join(llm_endpoints.WS, ".claude", "state", "orch", "open-windows")


def _born(pid):
    """When a process started, as text that never changes for it; "" when that cannot be told. A crashed chat's number
    is given to another program sooner or later, and that program then kept the model loaded for good."""
    with contextlib.suppress(Exception):
        from gnoc_compat import IS_WINDOWS
        if IS_WINDOWS:
            import ctypes
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)   # type: ignore[attr-defined]
            k32.OpenProcess.restype = ctypes.c_void_p
            h = k32.OpenProcess(0x1000, False, int(pid))
            if not h:
                return ""
            try:
                t = [ctypes.c_ulonglong() for _ in range(4)]
                ok = k32.GetProcessTimes(ctypes.c_void_p(h), *(ctypes.byref(x) for x in t))
                return str(t[0].value) if ok else ""
            finally:
                k32.CloseHandle(ctypes.c_void_p(h))
        if os.path.isdir("/proc/self"):
            with open(f"/proc/{int(pid)}/stat") as fh:
                return fh.read().rsplit(")", 1)[1].split()[19]
        import subprocess
        return " ".join(subprocess.run(["ps", "-o", "lstart=", "-p", str(int(pid))], capture_output=True, text=True,
                                       timeout=5, env={**os.environ, "LC_ALL": "C"}).stdout.split())
    return ""


def closing():
    """The process ids of chats that have said they are closing: still running, and no longer a reason to keep a model."""
    try:
        names = os.listdir(_open_dir())
    except OSError:
        return set()
    return {int(n[:-8]) for n in names if n.endswith(".closing") and n[:-8].isdigit()}


def others_open():
    """True when another chat or window is open. Each writes a file named after its process: the /proc scan this
    adds to sees nothing on Windows and macOS, so closing one chat unloaded the model under the other."""
    from gnoc_compat import pid_alive
    n = 0
    try:
        names = os.listdir(_open_dir())
    except OSError:
        return False
    for name in names:
        pid = name.removesuffix(".closing")
        if not pid.isdigit() or int(pid) == os.getpid():
            continue
        was = now = ""
        if pid_alive(int(pid)):
            with contextlib.suppress(OSError), open(os.path.join(_open_dir(), name)) as fh:
                was = fh.read().strip()
            now = _born(int(pid)) if was else ""
        if pid_alive(int(pid)) and (not was or not now or was == now):
            n += pid == name
        else:   # it crashed: its file must not keep the model loaded
            with contextlib.suppress(OSError):
                os.remove(os.path.join(_open_dir(), name))
    return n > 0


def _load(model, host):
    """Ask the model server to load `model` with the window the first message will ask for: another num_ctx would make
    it load twice. -> False when it was left alone."""
    from . import cpumode, llm
    from .runtime import bind
    ctx_for = bind("ctx_for")[0]
    if host == "local" and (others_open() or llm._other_chats_open()):
        held = llm._loaded_local_models()
        if held and not {model, model + ":latest"} & set(held):
            return False   # another chat is using a different model: do not take the memory from under it
    body = {"model": model, "keep_alive": cpumode.keep_alive(host, model, llm.KEEP_ALIVE),
            "options": {"num_ctx": ctx_for(host, model)}}
    if host == "local" and not (others_open() or llm._other_chats_open()):
        body["read_ahead"] = _greeting(model)     # beside another chat it would push that chat's conversation out
    if not _OPEN[0]:
        return False       # closed while this was getting ready: nothing would free it again
    req = urllib.request.Request(f"http://{llm_endpoints.HOSTS[host]}/api/generate", json.dumps(body).encode(),
                                 {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=LOAD_TIMEOUT) as r:
        r.read()
    return True


def _greeting(model):
    """The chat body of an opening "hello": read ahead, a first greeting of any wording is answered at once (0.4-1.1 s
    to the first word instead of 3.5 on a 35B). gnoc's own engine takes it; any other server ignores the field."""
    from .llm import _chat_think
    from .prompts import small_talk_system
    return {"messages": [{"role": "system", "content": small_talk_system(None)},    # it reads nothing from the chat
                         {"role": "user", "content": "hello"}],
            "think": _chat_think(model, True)}


def load_lead():
    """Load the lead in the background. A cloud lead and the split server have nothing to load. Quiet: whatever is
    wrong with the model, the first message says it properly. GNOC_PRELOAD=0 turns it off. -> the thread or None."""
    if os.environ.get("GNOC_PRELOAD", "1").strip().lower() in ("0", "off", "no", "false"):
        return None
    from . import llm

    def run():
        with contextlib.suppress(Exception):
            model, host = llm.resolve("lead", quiet=True)
            if model and llm_endpoints.HOSTS.get(host):
                _load(model, host)
    t = threading.Thread(target=run, daemon=True, name="gnoc-load-lead")
    t.start()
    return t


def bot_cmd(word):
    """`/bot off`: free the models on this computer now, not close_linger() after the last chat closes. An answer being
    written, here or in another chat, is finished first. `/bot on`: load the lead again. -> the line to show."""
    from . import llm
    if word == "on":
        if not _OPEN[0]:
            return "  the model loads when a chat opens: gnoc chat"
        return ("  loading the model in the background" if load_lead() else
                "  loading at start is turned off (GNOC_PRELOAD=0): the next message loads the model")
    names = [n for n in dict.fromkeys(llm._loaded_local_models()) if n]
    if not names:
        return "  no model is loaded on this computer"
    freed = [n for n in names if llm.set_keep_alive(n, 0)]
    left = [n for n in names if n not in freed]
    shown = ", ".join(n.removesuffix(":latest") for n in freed)
    return "\n".join(([f"  freeing {shown}: the memory is back within a minute. The next message loads it again, or /bot on "
                       "does it now"] if freed else [])
                     + ([f"  could not free {', '.join(left)}: the model server did not answer"] if left else []))


def opened(ready=True):
    """The app was opened: register this window and, when a model is set up, start loading it."""
    _OPEN[0] = True
    with contextlib.suppress(OSError):
        os.makedirs(_open_dir(), exist_ok=True)
        with contextlib.suppress(OSError):
            os.remove(os.path.join(_open_dir(), f"{os.getpid()}.closing"))
        with open(os.path.join(_open_dir(), str(os.getpid())), "w") as fh:
            fh.write(_born(os.getpid()))
    return load_lead() if ready else None


def closed():
    """This window is closing: free the models unless another one is open. Safe to call twice. -> models freed."""
    if not _OPEN[0]:
        return 0
    _OPEN[0] = False
    mine = os.path.join(_open_dir(), str(os.getpid()))
    with contextlib.suppress(OSError):      # said before looking for others: two chats closing at once saw each other
        os.replace(mine, mine + ".closing")
    from . import llm
    with contextlib.suppress(Exception):
        return llm.release_local_models()
    return 0
