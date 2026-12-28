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
        if not name.isdigit() or int(name) == os.getpid():
            continue
        if pid_alive(int(name)):
            n += 1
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
    req = urllib.request.Request(f"http://{llm_endpoints.HOSTS[host]}/api/generate", json.dumps(body).encode(),
                                 {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=LOAD_TIMEOUT) as r:
        r.read()
    return True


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


def opened(ready=True):
    """The app was opened: register this window and, when a model is set up, start loading it."""
    _OPEN[0] = True
    with contextlib.suppress(OSError):
        os.makedirs(_open_dir(), exist_ok=True)
        with open(os.path.join(_open_dir(), str(os.getpid())), "w"):
            pass
    return load_lead() if ready else None


def closed():
    """This window is closing: free the models unless another one is open. Safe to call twice. -> models freed."""
    if not _OPEN[0]:
        return 0
    _OPEN[0] = False
    with contextlib.suppress(OSError):
        os.remove(os.path.join(_open_dir(), str(os.getpid())))
    from . import llm
    with contextlib.suppress(Exception):
        return llm.release_local_models()
    return 0
