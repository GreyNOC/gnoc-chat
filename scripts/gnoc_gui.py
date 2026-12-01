#!/usr/bin/env python3
"""gnoc_gui.py - gnoc chat in a desktop window (`gnoc gui`, the "gnoc chat (window)" Start menu entry).

The same agent as the terminal chat (gnoc_agent.Agent), driven from a small page instead of a prompt. The window is
Microsoft Edge (or Chrome/Chromium) in app mode, so there is no address bar and no tab strip, and nothing to install
on Windows 10/11, where Edge is always present. Where neither is found the page opens in the default browser.

How it fits together:
  - a local HTTP server on 127.0.0.1 and a random port, answering only requests that carry this run's random token
    and the exact Host it was started on (so another site in a browser cannot reach it, not even by DNS rebinding);
  - one Agent, built non-interactive the way the messenger gateway builds it (gnoc_gateway/runner.py): every
    approval comes to the window as Allow / Deny buttons, and nothing runs until it is answered;
  - one turn at a time; Stop interrupts the turn the way Ctrl-C does in the terminal;
  - slash commands go to the same handler as the terminal chat (/help, /model <name>, /new, /resume ...); those that
    need a full-screen picker say so and leave the terminal to it;
  - two modes: Chat, and Code, where you open a project folder (Browse..., a path, a recent folder, or a GitHub
    owner/repo) and the agent works in it: reads its GNOC.md / CLAUDE.md / AGENTS.md, edits, runs its tests, with
    Changes / Review / Undo one click away (/repo, /changes, /review, /undo underneath);
  - "Terminal" and "OpenCode" buttons open the terminal chat, or OpenCode in the open folder, in a console window
    of their own, so the window and the CLI are two ways into the same install, used one or the other or both.

The window's conversation is saved like any chat (sessions/), under its own state folder so an open terminal chat
and the window never overwrite each other's settings. The process ends when the window closes (or, when it had to
use the default browser, a minute after the page stops polling).

    gnoc gui [--code [FOLDER]] [--port N] [--no-window]     --code opens in Code mode (in FOLDER when given)
"""
import contextlib
import ctypes
import http.server
import io
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gnoc_compat  # noqa: E402

gnoc_compat.install()

APP = os.path.dirname(HERE)
WIN = os.name == "nt"
ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07]*(\x07|\x1b\\)|[\x00-\x08\x0b-\x1f]")
IDLE_EXIT_S = 60          # default-browser mode: end when the page has not polled for this long
POLL_WAIT_S = 20


def _clean(text):
    """Terminal output as plain text: colours and cursor moves dropped, carriage-return redraws collapsed."""
    text = ANSI.sub(lambda m: "\n" if m.group(0) == "\n" else ("" if m.group(0) != "\r" else "\r"), str(text))
    return "\n".join(line.rsplit("\r", 1)[-1] for line in text.split("\n"))


class _Stream(io.TextIOBase):
    """stdout/stderr while a turn or command runs: everything printed becomes live progress in the window."""

    KEEP = 12000

    def __init__(self, on_text):
        super().__init__()
        self.text = ""
        self.on_text = on_text
        self._lock = threading.Lock()

    def writable(self):
        return True

    def isatty(self):
        return False

    def write(self, s):
        with self._lock:
            self.text = (self.text + str(s))[-self.KEEP:]
            text = self.text
        with contextlib.suppress(Exception):
            self.on_text(text)
        return len(s)

    def flush(self):
        return None


class Hub:
    """Events for the page (a numbered list it polls), the agent, and the approval in flight."""

    def __init__(self):
        self.events = []
        self.cond = threading.Condition()
        self.busy = False
        self.worker = None
        self.agent = None
        self.G = None
        self.pending = {}            # approval id -> [threading.Event, answer]
        self.last_poll = time.monotonic()
        self._last_progress = 0.0
        self._load_lock = threading.RLock()

    # ------------------------------------------------------------------ events
    def emit(self, kind, **data):
        with self.cond:
            data.update(n=len(self.events) + 1, kind=kind, t=time.time())
            self.events.append(data)
            if len(self.events) > 4000:   # keep numbering; drop the bodies of very old progress events
                for e in self.events[:-4000]:
                    if e.get("kind") == "progress":
                        e["text"] = ""
            self.cond.notify_all()

    def since(self, n, wait):
        self.last_poll = time.monotonic()
        with self.cond:
            if len(self.events) <= n:
                self.cond.wait(wait)
            out = self.events[n:]
        # successive progress events replace each other on the page: send only the newest of a run
        slim = []
        for e in out:
            if slim and e["kind"] == "progress" and slim[-1]["kind"] == "progress":
                slim[-1] = e
            else:
                slim.append(e)
        return slim, len(self.events)

    def progress(self, text):
        now = time.monotonic()
        if now - self._last_progress < 0.25:   # a fast-printing tool must not flood the page
            return
        self._last_progress = now
        self.emit("progress", text=_clean(text)[-6000:])

    # ------------------------------------------------------------------ the agent
    def _load(self):
        with self._load_lock:
            return self._load_locked()

    def _load_locked(self):
        if self.G is None:
            self.emit("status", busy=True, note="starting gnoc (first time takes a few seconds)")
            import gnoc_agent as G
            from gnoc_gateway import runner
            runner.configure(G, os.path.join(G.WS, ".claude", "state", "gui"))
            self.G = G
            self.emit("status", busy=self.busy)   # the "starting" note above must not leave the page looking busy
        if self.agent is None:
            self.agent = self.G.Agent(interactive=False)
            self.agent.ctx.remote_denied = frozenset()
        self.agent.ctx.remote_approver = self.approver
        return self.agent

    def approver(self, tool, detail):
        """Called by the agent's approval engine on the turn's thread: ask the window, wait for the click."""
        aid = secrets.token_hex(4)
        ev = threading.Event()
        self.pending[aid] = [ev, False]
        self.emit("approval", id=aid, tool=str(tool), detail=_clean(detail)[:4000])
        ev.wait()
        return self.pending.pop(aid, [None, False])[1] is True

    def answer(self, aid, yes):
        """The click. Only exactly True allows; the event for the page is sent here, before the waiting turn wakes,
        so a Stop that interrupts that turn cannot leave the buttons on screen."""
        slot = self.pending.get(aid)
        if not slot or slot[0].is_set():
            return False
        slot[1] = yes is True
        self.emit("approval_done", id=aid, yes=slot[1])
        slot[0].set()
        return True

    def submit(self, text):
        text = (text or "").strip()
        if not text:
            return "empty"
        if self.busy:
            return "busy"
        self.busy = True
        self.emit("user", text=text)
        self.emit("status", busy=True)
        self.worker = threading.Thread(target=self._run, args=(text,), daemon=True, name="gnoc-gui-turn")
        self.worker.start()
        return "ok"

    def _run(self, text):
        out = _Stream(self.progress)
        answer, err = "", None
        stdin = sys.stdin
        try:
            sys.stdin = io.StringIO("")   # a prompt nobody can answer from the window reads end-of-input: a "no"
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                a = self._load()
                if text.startswith("/"):
                    answer = self._slash(a, text, out)
                else:
                    a.s["_typed"] = text
                    answer = a.turn(text) or ""
                    if not answer.strip():
                        answer = next((m.get("content") or "" for m in reversed(a.s.get("history") or [])
                                       if m.get("role") == "assistant" and (m.get("content") or "").strip()), "")
        except KeyboardInterrupt:
            err = "stopped"
        except SystemExit:
            err = "that command tried to close gnoc; the window stays open"
        except Exception as e:  # noqa: BLE001 - the window survives; the error is the message
            err = f"{type(e).__name__}: {e}"
        finally:
            sys.stdin = stdin
            for aid in list(self.pending):   # nobody can answer an approval of a turn that ended
                self.answer(aid, False)
            self.busy = False
        if err:
            self.emit("error", text=err, log=_clean(out.text)[-3000:])
        else:
            said = _clean(out.text).strip()
            answer = _clean(answer).strip() or (said[-1500:] if said else "(no answer)")
            slash = text.startswith("/")   # a command's output is a terminal table: shown as such, once
            self.emit("answer", text=answer, log="" if slash else said[-6000:], mono=slash)
        self.emit("status", busy=False)

    def info(self):
        """What the page shows around the conversation: the models, the open folder, the saved conversations."""
        out = {"model": "", "worker": "", "folder": "", "code": False, "sid": "", "sessions": []}
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            with contextlib.suppress(Exception):
                self._load()
            G = self.G
            if G is None:
                return out
            with contextlib.suppress(Exception):
                out["model"], out["worker"] = str(G.role_spec("lead") or ""), str(G.role_spec("worker") or "")
            with contextlib.suppress(Exception):
                root = G._ACTIVE_ROOT[0] or G.WS
                out["folder"], out["code"] = root, os.path.realpath(root) != os.path.realpath(G.WS)
            with contextlib.suppress(Exception):
                out["sid"] = str((self.agent.s or {}).get("sid") or "")
            with contextlib.suppress(Exception):
                out["sessions"] = [{"sid": r["sid"], "title": _clean(r.get("title") or "")[:120], "n": int(r.get("n") or 0),
                                    "updated": str(r.get("updated") or "")}
                                   for r in G.list_sessions(40) if r.get("n")]
        return out

    def _emit_transcript(self):
        """The conversation the agent now holds (after /new, /resume, /fork), for the page to draw again: what the
        user typed and the answers, without tool calls, tool output or the harness's own injected messages."""
        msgs = []
        own = getattr(self.G, "_own_text", None)
        for m in (self.agent.s.get("history") or []) if self.agent else []:
            role, c = m.get("role"), m.get("content")
            if role not in ("user", "assistant") or not isinstance(c, str) or not c.strip():
                continue
            if role == "assistant" and m.get("tool_calls"):
                continue
            if role == "user" and own is not None and not own(c):
                continue
            msgs.append({"role": role, "text": _clean(c).strip()[:20000]})
        self.emit("transcript", messages=msgs[-200:])

    # ------------------------------------------------------------------ first-run setup (onboarding)
    def setup_status(self):
        """{'ready', 'how', 'providers', 'local'}: whether a model answers now, and the two ways to get one."""
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self._load()
            import gnoc_cloud
            import gnoc_setup
            G = self.G
            ok, how = gnoc_setup.usable(G.role_spec("lead"), G.role_spec("worker"))
            provs = [{"name": n, "model": row[2]} for n, row in gnoc_cloud.providers().items()]
            try:
                model, size, why = gnoc_setup.recommend(gnoc_setup.machine())
            except Exception:  # noqa: BLE001 - the card still offers the local path, unsized
                model, size, why = "qwen3:8b", "5.2 GB", "most computers"
        return {"ready": bool(ok), "how": how, "providers": provs,
                "local": {"model": model, "size": size, "why": why}}

    def setup(self, kind, provider="", key=""):
        """Run one setup path as a job (one at a time, like a turn), its progress streamed like a turn's."""
        if self.busy:
            return "busy"
        self.busy = True
        self.emit("status", busy=True, note="setting up your model…")
        self.worker = threading.Thread(target=self._setup_run, args=(kind, provider, key), daemon=True,
                                       name="gnoc-gui-setup")
        self.worker.start()
        return "ok"

    def _setup_run(self, kind, provider, key):
        out = _Stream(self.progress)
        ok, msg = False, ""
        stdin = sys.stdin
        try:
            sys.stdin = io.StringIO("")
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                self._load()
                import gnoc_setup
                G = self.G
                if kind == "local":
                    sio = gnoc_setup.Io(ask=_no_input, secret=_no_input)
                    ok = bool(gnoc_setup.auto(sio, G.set_role, assume_yes=True))
                elif kind == "cloud":
                    ok, msg = _cloud_setup(G, provider, key)
                if ok:
                    ok, msg = gnoc_setup.usable(G.role_spec("lead"), G.role_spec("worker"))
                    if ok:
                        gnoc_setup._remember(done=time.time(), skipped=0)
        except KeyboardInterrupt:
            msg = "setup stopped"
        except Exception as e:  # noqa: BLE001 - the window survives; the error is the message
            msg = f"{type(e).__name__}: {e}"
        finally:
            sys.stdin = stdin
            self.busy = False
        said = _clean(out.text).strip()
        if ok:
            self.emit("setup", ok=True, text=f"Ready: {msg}. Type what you want done.", log=said[-6000:])
        else:
            self.emit("setup", ok=False, text=msg or (said.splitlines()[-1] if said else "setup did not finish"),
                      log=said[-6000:])
        self.emit("status", busy=False)

    def _slash(self, a, line, out):
        cmd = line[1:].split(maxsplit=1)[0].lower() if len(line) > 1 else ""
        if cmd in ("exit", "quit", "q"):
            return "Close the window to leave. Your conversation is saved."
        if cmd in ("new", "clear"):
            self.agent = None
            self._load()
            self._emit_repo()
            self._emit_transcript()
            return "Started a new conversation."
        if cmd == "setup":   # the window's own setup panel instead of the terminal walk-through
            self.emit("onboard")
            return "Pick a model in the panel above."
        if cmd in ("repo", "code"):
            # Code mode: the same agent, pointed at a project folder (its GNOC.md / CLAUDE.md / AGENTS.md, edits,
            # tests, /changes, /review, /undo), every edit and command still asking first
            rest = line.split(maxsplit=1)[1].strip() if len(line.split(maxsplit=1)) > 1 else ""
            from gnoc_core.cli import set_repo
            set_repo(a, rest or "off")
            self._emit_repo()
            return _clean(out.text).strip() or "ok"
        # NOT marked as typed at gnoc's keyboard (agent._typed_line): the typed-only commands, /file above all, stay
        # with the terminal chat, the one place that marker is set (test_gnoc_file_command holds that list)
        from gnoc_core.commands import handle_slash
        handle_slash(a, line, {})
        if cmd in ("resume", "fork", "continue"):
            self._emit_transcript()
        return out.text

    def _emit_repo(self):
        """Tell the page which folder the agent works in: the workspace means Chat mode, anything else Code mode."""
        with contextlib.suppress(Exception):
            root = self.G._ACTIVE_ROOT[0] or self.G.WS
            ws = os.path.realpath(self.G.WS)
            self.emit("repo", path=root, code=os.path.realpath(root) != ws)

    def stop(self):
        """Ctrl-C for the window: interrupt the turn's thread, answer any open approval with no."""
        for aid in list(self.pending):
            self.answer(aid, False)
        th = self.worker
        if not (self.busy and th and th.is_alive()):
            return False
        with contextlib.suppress(Exception):
            self.G.INTERRUPT.set()
        ctypes.pythonapi.PyThreadState_SetAsyncExc(ctypes.c_ulong(th.ident), ctypes.py_object(KeyboardInterrupt))
        return True


def _no_input(*_a, **_k):
    raise EOFError("the window answers setup questions with its own buttons")


def _cloud_setup(G, provider, key):
    """The cloud path of gnoc_setup, without a terminal: save the key, prove it with one tiny call, point both roles
    at the provider's default model. -> (ok, message)."""
    import gnoc_cloud
    provider = str(provider or "").strip().lower()
    provs = gnoc_cloud.providers()
    if provider not in provs:
        return False, f"unknown provider {provider!r}"
    key = str(key or "").strip()
    if not key:
        return False, "paste the API key first"
    ok, msg = gnoc_cloud.save_key(provider, key)
    if not ok:
        return False, msg
    print("checking the key with one tiny request…", flush=True)
    ok, msg = gnoc_cloud.check(provider)
    if not ok:
        return False, f"the key did not work: {msg}"
    model = provs[provider][2]
    for role in ("lead", "worker"):
        err = G.set_role(role, f"{model}@{provider}")
        if err:
            return False, f"could not set {role}: {err}"
    return True, f"{model} on {provider}"


# ---------------------------------------------------------------------- side windows: gnoc code, terminal chat
def open_console(args, cwd=None):
    """Run `gnoc <args>` in a console window of its own. Returns a line for the page."""
    gnoc = os.path.join(HERE, "gnoc")
    argv = [sys.executable.replace("pythonw.exe", "python.exe"), gnoc] + list(args)
    title = "gnoc " + " ".join(args)
    try:
        if WIN:
            wt = shutil.which("wt")
            if wt:
                subprocess.Popen([wt, "new-tab", "--title", title] + argv, cwd=cwd)
            else:
                subprocess.Popen(argv, cwd=cwd, creationflags=subprocess.CREATE_NEW_CONSOLE)
            return f"opened {title} in a new window"
        if sys.platform == "darwin":
            script = " ".join(_sh_quote(x) for x in argv)
            subprocess.Popen(["osascript", "-e", f'tell application "Terminal" to do script "{script}"'])
            return f"opened {title} in Terminal"
        for term in ("x-terminal-emulator", "gnome-terminal", "konsole", "xterm"):
            exe = shutil.which(term)
            if exe:
                subprocess.Popen([exe, "--"] + argv if term == "gnome-terminal" else [exe, "-e"] + argv, cwd=cwd)
                return f"opened {title} in {term}"
    except OSError as e:
        return f"could not open a terminal ({e}); run  gnoc {' '.join(args)}  yourself"
    return f"no terminal program found; run  gnoc {' '.join(args)}  in a terminal"


def pick_folder(start=""):
    """The system's own folder dialog, in a child process (Tk wants the main thread, the server has none to spare).
    Returns the chosen folder, or "" when cancelled or when this Python has no Tk."""
    code = ("import sys, tkinter, tkinter.filedialog as f\n"
            "r = tkinter.Tk(); r.withdraw(); r.attributes('-topmost', True)\n"
            "print(f.askdirectory(initialdir=sys.argv[1] or None, title='Open a project folder in gnoc code') or '')")
    exe = sys.executable.replace("pythonw.exe", "python.exe")
    try:
        kw = {"creationflags": subprocess.CREATE_NO_WINDOW} if WIN else {}
        r = subprocess.run([exe, "-c", code, start or os.path.expanduser("~")], capture_output=True, text=True,
                           timeout=600, **kw)
        return os.path.normpath(r.stdout.strip()) if r.stdout.strip() else ""
    except (OSError, subprocess.TimeoutExpired):
        return ""


def _sh_quote(s):
    return "'" + str(s).replace("'", "'\\''") + "'"


# ---------------------------------------------------------------------- the browser window
def find_browser():
    """Edge first (every Windows 10/11 has it), then Chrome / Chromium. None: use the default browser."""
    cands = []
    if WIN:
        for var in ("ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"):
            base = os.environ.get(var)
            if base:
                cands += [os.path.join(base, "Microsoft", "Edge", "Application", "msedge.exe"),
                          os.path.join(base, "Google", "Chrome", "Application", "chrome.exe")]
    elif sys.platform == "darwin":
        cands += ["/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
                  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                  "/Applications/Chromium.app/Contents/MacOS/Chromium"]
    for c in cands:
        if os.path.isfile(c):
            return c
    for name in ("microsoft-edge", "google-chrome", "chromium", "chromium-browser", "msedge", "chrome"):
        exe = shutil.which(name)
        if exe:
            return exe
    return None


def profile_dir():
    base = (os.path.join(os.environ.get("LOCALAPPDATA") or os.path.expanduser("~"), "gnoc-chat") if WIN
            else os.path.join(os.path.expanduser("~"), ".local", "share", "gnoc-chat"))
    return os.path.join(base, "gui-profile")


def open_window(url):
    """The app window's process (wait on it to know when the window closed), or None when the default browser
    was used instead."""
    exe = find_browser()
    if exe:
        try:
            return subprocess.Popen([exe, f"--app={url}", f"--user-data-dir={profile_dir()}", "--no-first-run",
                                     "--no-default-browser-check", "--window-size=1100,820"],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except OSError:
            pass
    import webbrowser
    webbrowser.open(url)
    return None


# ---------------------------------------------------------------------- HTTP
def make_handler(hub, token, host_ok):
    class Handler(http.server.BaseHTTPRequestHandler):
        server_version = "gnoc-gui"

        def log_message(self, *_a):
            return

        def _ok_origin(self):
            return self.headers.get("Host", "") in host_ok

        def _json(self, code, obj):
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            u = urllib.parse.urlsplit(self.path)
            q = urllib.parse.parse_qs(u.query)
            if not self._ok_origin():
                return self._json(403, {"error": "host"})
            if u.path == "/":
                if not secrets.compare_digest(q.get("t", [""])[0], token):
                    return self._json(403, {"error": "token"})
                body = PAGE.replace("__TOKEN__", token).encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Security-Policy",
                                 "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                                 "img-src data:; connect-src 'self'; frame-ancestors 'none'")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if not secrets.compare_digest(self.headers.get("X-Gnoc-Token", ""), token):
                return self._json(403, {"error": "token"})
            if u.path == "/api/setup":
                try:
                    return self._json(200, hub.setup_status())
                except Exception as e:  # noqa: BLE001 - the page then offers setup anyway
                    return self._json(200, {"ready": False, "how": f"{type(e).__name__}: {e}", "providers": [],
                                            "local": {}})
            if u.path == "/api/info":
                return self._json(200, hub.info())
            if u.path == "/api/events":
                try:
                    after = int(q.get("after", ["0"])[0])
                except ValueError:
                    after = 0
                evs, last = hub.since(after, POLL_WAIT_S)
                return self._json(200, {"events": evs, "last": last, "busy": hub.busy})
            return self._json(404, {"error": "not found"})

        def do_POST(self):
            if not self._ok_origin() or not secrets.compare_digest(self.headers.get("X-Gnoc-Token", ""), token):
                return self._json(403, {"error": "token"})
            try:
                n = min(int(self.headers.get("Content-Length") or 0), 1 << 20)
                data = json.loads(self.rfile.read(n) or b"{}")
            except (ValueError, OSError):
                return self._json(400, {"error": "bad json"})
            path = urllib.parse.urlsplit(self.path).path
            if path == "/api/send":
                return self._json(200, {"result": hub.submit(str(data.get("text", ""))[:100000])})
            if path == "/api/approve":
                return self._json(200, {"result": hub.answer(str(data.get("id", "")), data.get("yes") is True)})
            if path == "/api/stop":
                return self._json(200, {"result": hub.stop()})
            if path == "/api/setup":
                return self._json(200, {"result": hub.setup(str(data.get("kind", "")), str(data.get("provider", "")),
                                                            str(data.get("key", ""))[:4000])})
            if path == "/api/pickfolder":
                return self._json(200, {"path": pick_folder(str(data.get("start") or ""))})
            if path == "/api/open":
                which = data.get("what")
                if which == "code":
                    folder = str(data.get("folder") or "").strip()
                    args = ["code"] + ([folder] if folder else [])
                    return self._json(200, {"result": open_console(args)})
                if which == "chat":
                    return self._json(200, {"result": open_console(["chat"])})
                return self._json(400, {"error": "what"})
            return self._json(404, {"error": "not found"})

    return Handler


def _std_streams():
    """pythonw (the Start menu window) has no console: give it streams that accept writes and read as empty."""
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")
    if sys.stdin is None:
        sys.stdin = io.StringIO("")


def main(argv):
    _std_streams()
    port = 0
    if "--port" in argv:
        i = argv.index("--port")
        port = int(argv[i + 1])
    token = secrets.token_urlsafe(24)
    hub = Hub()
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), None)
    port = srv.server_address[1]
    srv.RequestHandlerClass = make_handler(hub, token, {f"127.0.0.1:{port}", f"localhost:{port}"})
    srv.daemon_threads = True
    url = f"http://127.0.0.1:{port}/?t={token}"
    if "--code" in argv:
        i = argv.index("--code")
        folder = argv[i + 1] if i + 1 < len(argv) and not argv[i + 1].startswith("--") else ""
        url += "&mode=code" + ("&folder=" + urllib.parse.quote(os.path.abspath(folder)) if folder else "")
    threading.Thread(target=srv.serve_forever, daemon=True, name="gnoc-gui-http").start()
    print(f"gnoc gui: {url}", flush=True)
    headless = "--no-window" in argv
    win = None if headless else open_window(url)
    started = time.monotonic()
    try:
        while True:
            time.sleep(1)
            if win is not None and win.poll() is not None:
                if time.monotonic() - started > 5:
                    break      # the window closed
                win = None     # Edge handed the window to a browser already running: watch the page's polling
            if win is None and not headless and time.monotonic() - hub.last_poll > IDLE_EXIT_S:
                break
    except KeyboardInterrupt:
        pass
    hub.stop()
    srv.shutdown()
    return 0


def _page():
    """The window's page (gnoc_gui.html, next to this file): read once, at import."""
    with open(os.path.join(HERE, "gnoc_gui.html"), encoding="utf-8") as f:
        return f.read()


PAGE = _page()

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
