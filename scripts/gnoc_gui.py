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
APPROVAL_SHOW = 20000     # characters of an approval question the window shows; a longer one says it was cut
MAX_BODY = 1 << 20

# Characters that change what an approval question LOOKS like without being visible themselves: C0/C1 controls (a
# carriage return let "Remove-Item -Recurse $HOME\rGet-ChildItem" show as just "Get-ChildItem"), bidi overrides and
# isolates (Trojan Source: the text renders in a different order than it runs), zero-width and invisible format
# characters, the line/paragraph separators, and Unicode tag characters. In an approval each one is shown as a
# visible <U+XXXX> marker instead (GUI security pass, 2026-12-01).
_HIDDEN = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f\u00ad\u061c\u115f\u1160\u180e\u200b-\u200f\u2028-\u202e"
                     "\u2060-\u2064\u2066-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff9-\ufffb"
                     "\U000e0000-\U000e007f]")
_NAMES = {"\r": "CR", "\x1b": "ESC", "\x00": "NUL", "\x08": "BS", "\x7f": "DEL"}


def _clean(text):
    """Terminal output as plain text: colours and cursor moves dropped, carriage-return redraws collapsed."""
    text = ANSI.sub(lambda m: "\n" if m.group(0) == "\n" else ("" if m.group(0) != "\r" else "\r"), str(text))
    return "\n".join(line.rsplit("\r", 1)[-1] for line in text.split("\n"))


def _visible(text, limit=APPROVAL_SHOW):
    """An approval question exactly as it will run, for the window: nothing interpreted, nothing hidden.

    _clean() is right for progress output (it applies colour codes and carriage-return redraws the way a terminal
    would) and wrong for a question the user says yes to, because applying them is how text gets hidden. Here every
    control or invisible character becomes a visible <CR> / <U+202E> marker, and a question longer than the window
    shows says so. -> (text, warnings)."""
    text = str(text).replace("\r\n", "\n")
    warn = []
    found = sorted({m.group(0) for m in _HIDDEN.finditer(text)})
    if found:
        names = ", ".join(_NAMES.get(c) or f"U+{ord(c):04X}" for c in found[:8])
        warn.append(f"This request contains hidden or control characters ({names}). They are shown as <...> "
                    "markers below. Deny unless you expected them.")
        text = _HIDDEN.sub(lambda m: "<" + (_NAMES.get(m.group(0)) or f"U+{ord(m.group(0)):04X}") + ">", text)
    if "[TRUNCATED:" in text or len(text) > limit:
        warn.append("This request is longer than the window shows. Deny unless you know the whole request.")
    if len(text) > limit:
        text = text[:limit] + f"\n[TRUNCATED: {len(text) - limit} more characters not shown]"
    return text, warn


class _Stream(io.TextIOBase):
    """stdout/stderr while a turn or command runs: everything printed becomes live progress in the window."""

    KEEP = 12000
    # A slash command's output IS its answer: /help alone is about 26,000 characters, and keeping only the tail
    # showed it starting mid-sentence (QA 2026-12-01). The whole of it is kept up to this cap; progress still only
    # ever sends the tail.
    KEEP_ALL = 400000

    def __init__(self, on_text):
        super().__init__()
        self.text = ""
        self._all = []
        self._all_n = 0
        self.on_text = on_text
        self._lock = threading.Lock()

    def writable(self):
        return True

    def isatty(self):
        return False

    def write(self, s):
        s = str(s)
        with self._lock:
            self.text = (self.text + s)[-self.KEEP:]
            if self._all_n < self.KEEP_ALL:
                self._all.append(s[:self.KEEP_ALL - self._all_n])
                self._all_n += len(self._all[-1])
            text = self.text
        with contextlib.suppress(Exception):
            self.on_text(text)
        return len(s)

    @property
    def all_text(self):
        """Everything written, from the start (up to KEEP_ALL), for a command whose output is the answer."""
        with self._lock:
            return "".join(self._all)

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
        # Stop raises KeyboardInterrupt in the job's thread. It may only land while the job is inside its own try
        # block: one that arrived in the finally (or after it) killed the thread before it said "not busy", and the
        # page stayed on "working…" with a Stop button that did nothing. _armed says where the job is; both sides
        # change it only under _stop_lock.
        self._stop_lock = threading.Lock()
        self._armed = False
        # contextlib.redirect_stdout swaps the process-wide sys.stdout. The setup check (an HTTP thread) did that
        # while a turn had it redirected too, and whichever finished second restored the other's stream for good.
        # A job holds this for its whole redirect; the check redirects only when it can take it at once.
        self._io_lock = threading.Lock()
        self._trimmed = 0

        def ask(tool, detail):
            return self.approver(tool, detail)
        # the window has room for the whole question (gnoc_core.approval._remote_answer cuts to detail_limit and
        # says when it did; a phone keeps its 1500 characters and 12 diff rows)
        ask.detail_limit = APPROVAL_SHOW
        ask.preview_rows = 400
        self.ask = ask

    # ------------------------------------------------------------------ events
    def emit(self, kind, **data):
        with self.cond:
            data.update(n=len(self.events) + 1, kind=kind, t=time.time())
            self.events.append(data)
            # keep numbering; drop the bodies of very old progress events. Only the newly old ones are visited:
            # walking the whole list on every emit made a long session slower with every line of progress.
            while len(self.events) - self._trimmed > 4000:
                e = self.events[self._trimmed]
                if e.get("kind") == "progress":
                    e["text"] = ""
                self._trimmed += 1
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
            try:
                import gnoc_agent as G
                from gnoc_gateway import runner
                runner.configure(G, os.path.join(G.WS, ".claude", "state", "gui"))
                self.G = G
            finally:
                # the page's first call (the setup check) loads the agent outside any turn, and nothing else
                # cleared that "busy": every launch sat on "starting gnoc" with Send hidden (QA 2026-12-01)
                self.emit("status", busy=self.busy)
        if self.agent is None:
            self.agent = self.G.Agent(interactive=False)
            self.agent.ctx.remote_denied = frozenset()
        self.agent.ctx.remote_approver = self.ask
        return self.agent

    def approver(self, tool, detail):
        """Called by the agent's approval engine on the turn's thread: ask the window, wait for the click."""
        aid = secrets.token_hex(4)
        ev = threading.Event()
        self.pending[aid] = [ev, False]
        shown, warn = _visible(detail)
        tool, twarn = _visible(tool, 200)
        self.emit("approval", id=aid, tool=tool, detail=shown, warn=warn + twarn)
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

    # ------------------------------------------------------------------ Stop's window
    def _arm(self):
        with self._stop_lock:
            self._armed = True

    def _disarm(self):
        """Close Stop's window for this thread, and drop an interrupt that was raised for it but not delivered yet.
        Retried because that interrupt can still arrive while this runs; once _armed is False no new one is sent."""
        while True:
            try:
                with self._stop_lock:
                    self._armed = False
                    ctypes.pythonapi.PyThreadState_SetAsyncExc(ctypes.c_ulong(threading.get_ident()), None)
                return
            except KeyboardInterrupt:
                continue

    def _sid(self):
        with contextlib.suppress(Exception):
            return (self.agent.s or {}).get("sid")
        return None

    def _transcript(self):
        """The open conversation as the page shows it: what the user typed and gnoc's answers, without tool calls,
        tool output or the harness's own injected messages."""
        rows = []
        own = getattr(self.G, "_own_text", None)
        with contextlib.suppress(Exception):
            for m in (self.agent.s.get("history") or []) if self.agent else []:
                role, c = m.get("role"), m.get("content")
                if role not in ("user", "assistant") or not isinstance(c, str) or not c.strip():
                    continue
                if role == "assistant" and m.get("tool_calls"):
                    continue
                if role == "user" and own is not None and not own(c):
                    continue
                rows.append({"role": role, "text": _clean(c).strip()[:20000]})
        return rows[-200:]

    def _run(self, text):
        out = _Stream(self.progress)
        answer, err = "", None
        stdin = sys.stdin
        before = self.agent
        sid = self._sid()
        slash = text.startswith("/")
        try:
            self._arm()
            with self._io_lock:
                sys.stdin = io.StringIO("")   # a prompt nobody can answer from the window reads end-of-input: a no
                try:
                    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                        a = self._load()
                        if before is None:   # the first job builds the agent: its conversation is the start
                            sid = self._sid()
                        if slash:
                            answer = self._slash(a, text, out)
                        else:
                            a.s["_typed"] = text
                            answer = a.turn(text) or ""
                            if not answer.strip():
                                answer = next((m.get("content") or "" for m in reversed(a.s.get("history") or [])
                                               if m.get("role") == "assistant" and (m.get("content") or "").strip()),
                                              "")
                finally:
                    sys.stdin = stdin
        except KeyboardInterrupt:
            err = "stopped"
            self._after_interrupt()
        except SystemExit:
            err = "that command tried to close gnoc; the window stays open"
        except Exception as e:  # noqa: BLE001 - the window survives; the error is the message
            err = f"{type(e).__name__}: {e}"
        finally:
            self._disarm()
            for aid in list(self.pending):   # nobody can answer an approval of a turn that ended
                self.answer(aid, False)
            self.busy = False
        if err:
            self.emit("error", text=err, log=_clean(out.text)[-3000:])
        else:
            said = _clean(out.all_text if slash else out.text).strip()
            answer = _clean(answer).strip() or (said[-1500:] if said else "(no answer)")
            if slash and self._sid() != sid:
                # /new, /resume, /fork: the page shows the conversation it switched to, not the one it left
                self.emit("transcript", messages=self._transcript())
            self.emit("answer", text=answer, log="" if slash else said[-6000:], mono=slash)
        self.emit("status", busy=False)

    def _after_interrupt(self):
        """What Ctrl-C does in the terminal chat besides stopping the turn (gnoc_core/cli.py)."""
        with contextlib.suppress(Exception):
            self.agent.interrupted = True
        with contextlib.suppress(Exception):
            from gnoc_core.agent import _stop_claude_workers
            n = _stop_claude_workers()
            if n:
                self.emit("note", text=f"stopped {n} claude worker(s)")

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
        """The conversation the agent now holds, for the page to draw again."""
        self.emit("transcript", messages=self._transcript())

    # ------------------------------------------------------------------ first-run setup (onboarding)
    def setup_status(self):
        """{'ready', 'how', 'providers', 'local'}: whether a model answers now, and the two ways to get one."""
        quiet = self._io_lock.acquire(blocking=False)
        try:
            if quiet:
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    return self._setup_status()
            return self._setup_status()   # a job owns stdout: anything printed here joins its log, nothing worse
        finally:
            if quiet:
                self._io_lock.release()

    def _setup_status(self):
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
            self._arm()
            with self._io_lock:
                sys.stdin = io.StringIO("")
                try:
                    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                        self._load()
                        import gnoc_setup
                        G = self.G
                        if kind == "local":
                            sio = gnoc_setup.Io(ask=_no_input, secret=_no_input)
                            ok = bool(gnoc_setup.auto(sio, G.set_role, assume_yes=True))
                        elif kind == "cloud":
                            ok, msg = _cloud_setup(G, provider, key)
                        else:
                            msg = f"unknown setup {kind!r}"
                        if ok:
                            ok, msg = gnoc_setup.usable(G.role_spec("lead"), G.role_spec("worker"))
                            if ok:
                                gnoc_setup._remember(done=time.time(), skipped=0)
                finally:
                    sys.stdin = stdin
        except KeyboardInterrupt:
            msg = "setup stopped"
        except Exception as e:  # noqa: BLE001 - the window survives; the error is the message
            msg = f"{type(e).__name__}: {e}"
        finally:
            self._disarm()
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
            return _clean(out.all_text).strip() or "ok"
        # NOT marked as typed at gnoc's keyboard (agent._typed_line): the typed-only commands, /file above all, stay
        # with the terminal chat, the one place that marker is set (test_gnoc_file_command holds that list)
        from gnoc_core.commands import handle_slash
        handle_slash(a, line, {})
        return out.all_text   # /resume, /fork: _run sends the conversation switched to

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
        with self._stop_lock:
            if not self._armed:   # the job is already past its try block: it is ending by itself
                return True
            self._armed = False   # one interrupt per job: a second click must not land in its except handler
            ctypes.pythonapi.PyThreadState_SetAsyncExc(ctypes.c_ulong(th.ident),
                                                       ctypes.py_object(KeyboardInterrupt))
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
    undo = _key_snapshot(gnoc_cloud, provider)
    ok, msg = gnoc_cloud.save_key(provider, key)
    if not ok:
        return False, msg
    print("checking the key with one tiny request…", flush=True)
    ok, msg = gnoc_cloud.check(provider)
    if not ok:
        # a mistyped key must not replace the one that worked (re-running setup to switch models with a bad paste
        # used to leave gnoc with no working key at all), nor stay behind when there was none
        with contextlib.suppress(Exception):
            undo()
        return False, f"the key did not work: {msg}"
    model = provs[provider][2]
    for role in ("lead", "worker"):
        err = G.set_role(role, f"{model}@{provider}")
        if err:
            return False, f"could not set {role}: {err}"
    return True, f"{model} on {provider}"


def _key_snapshot(gnoc_cloud, provider):
    """Where the provider's key lives now, exactly, and a function that puts it back. A built-in provider's key is a
    line of secrets.env plus the live environment variable (which may have come from the user's own environment and
    must not be copied to disk); a custom provider's key sits inline in cloud-providers.json."""
    if provider in gnoc_cloud._custom_read():
        old = gnoc_cloud.key_for(provider)

        def undo_custom():
            if old:
                gnoc_cloud.save_key(provider, old)
            else:
                gnoc_cloud.clear_key(provider)
        return undo_custom
    env = gnoc_cloud.providers()[provider][1]
    had_env, old_env = env in os.environ, os.environ.get(env)
    try:
        with open(gnoc_cloud.SECRETS, encoding="utf-8", errors="replace") as fh:
            old_file = fh.read()
    except OSError:
        old_file = None

    def undo():
        if old_file is None:
            with contextlib.suppress(OSError):
                os.remove(gnoc_cloud.SECRETS)
        else:
            gnoc_cloud._write_private(gnoc_cloud.SECRETS, old_file)
        if had_env:
            os.environ[env] = old_env or ""
        else:
            os.environ.pop(env, None)
    return undo


# ---------------------------------------------------------------------- side windows: gnoc code, terminal chat
def _wt_escape(arg):
    """Windows Terminal reads `;` anywhere on its command line as "start another tab/pane here", so a folder named
    `a ; new-tab calc` opened a second command. `\\;` is its escape for a literal semicolon."""
    return str(arg).replace(";", "\\;")


def _applescript_string(text):
    """`text` as an AppleScript string literal body: a `"` or `\\` in a folder name used to end the literal and
    let the rest of the name run as AppleScript (`do shell script ...`)."""
    return str(text).replace("\\", "\\\\").replace('"', '\\"')


def code_folder(folder):
    """The folder for `gnoc code <folder>` from the page, or None. Only an existing directory, made absolute, so it
    can never start with "-" and be read as an option of gnoc code or OpenCode."""
    folder = str(folder or "").strip()
    if not folder or "\x00" in folder or len(folder) > 4096:
        return None
    folder = os.path.abspath(os.path.expanduser(folder))
    return folder if os.path.isdir(folder) else None


def open_console(args, cwd=None):
    """Run `gnoc <args>` in a console window of its own. Returns a line for the page."""
    gnoc = os.path.join(HERE, "gnoc")
    argv = [sys.executable.replace("pythonw.exe", "python.exe"), gnoc] + list(args)
    title = "gnoc " + " ".join(args)
    try:
        if WIN:
            wt = shutil.which("wt")
            if wt:
                subprocess.Popen([wt, "new-tab", "--title", _wt_escape(title)] + [_wt_escape(a) for a in argv],
                                 cwd=cwd)
            else:
                subprocess.Popen(argv, cwd=cwd, creationflags=subprocess.CREATE_NEW_CONSOLE)
            return f"opened {title} in a new window"
        if sys.platform == "darwin":
            script = _applescript_string(" ".join(_sh_quote(x) for x in argv))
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
def _same(given, token):
    """Constant-time token check that cannot raise: compare_digest on str refuses non-ASCII, which turned a header
    like "X-Gnoc-Token: é" into an unhandled exception instead of a 403."""
    try:
        return secrets.compare_digest(str(given).encode("utf-8", "surrogateescape"), token.encode())
    except (TypeError, ValueError):
        return False


def _csp(nonce):
    # Only this response's own <script nonce> runs: model output that ever slipped past esc() could not run script
    # ('unsafe-inline' allowed any injected handler). Nothing loads from anywhere but this server.
    return (f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'unsafe-inline'; img-src data:; "
            "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")


def make_handler(hub, token, host_ok):
    origins_ok = {"http://" + h for h in host_ok}

    class Handler(http.server.BaseHTTPRequestHandler):
        server_version = "gnoc-gui"

        def log_message(self, *_a):
            return

        def _ok_origin(self):
            """The Host must be the one this server was started on (DNS rebinding), and a browser that says where
            the request came from must say it came from this page (any other site, tab or frame is refused even
            before the token is looked at)."""
            if self.headers.get("Host", "") not in host_ok:
                return False
            origin = self.headers.get("Origin")
            if origin is not None and origin not in origins_ok:
                return False
            site = self.headers.get("Sec-Fetch-Site")
            return site is None or site in ("same-origin", "none")

        def _headers(self, ctype, length):
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(length))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")   # the page's URL carries the token
            self.send_header("Cross-Origin-Resource-Policy", "same-origin")
            self.send_header("Cross-Origin-Opener-Policy", "same-origin")

        def _json(self, code, obj):
            body = json.dumps(obj).encode()
            self.send_response(code)
            self._headers("application/json", len(body))
            self.end_headers()
            # a window closed mid long-poll: the answer has nobody to go to, and a traceback per closed window
            # on stderr helps nobody
            with contextlib.suppress(BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                self.wfile.write(body)

        def do_GET(self):
            u = urllib.parse.urlsplit(self.path)
            q = urllib.parse.parse_qs(u.query)
            if not self._ok_origin():
                return self._json(403, {"error": "host"})
            if u.path == "/":
                if not _same(q.get("t", [""])[0], token):
                    return self._json(403, {"error": "token"})
                nonce = secrets.token_urlsafe(18)
                body = PAGE.replace("__TOKEN__", token).replace("__NONCE__", nonce).encode()
                self.send_response(200)
                self._headers("text/html; charset=utf-8", len(body))
                self.send_header("Content-Security-Policy", _csp(nonce))
                self.end_headers()
                self.wfile.write(body)
                return
            if not _same(self.headers.get("X-Gnoc-Token", ""), token):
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
            if not self._ok_origin() or not _same(self.headers.get("X-Gnoc-Token", ""), token):
                return self._json(403, {"error": "token"})
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                n = -1
            if n < 0 or n > MAX_BODY:
                # a negative length used to reach rfile.read(-1), which reads until the client hangs up; an
                # oversized one was cut to 1 MB and then failed as bad JSON anyway
                self.close_connection = True
                return self._json(413 if n > MAX_BODY else 400, {"error": "length"})
            try:
                data = json.loads(self.rfile.read(n) or b"{}")
                if not isinstance(data, dict):
                    raise ValueError("not an object")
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
                    raw = str(data.get("folder") or "").strip()
                    folder = code_folder(raw)
                    if raw and not folder:
                        return self._json(200, {"result": "that folder does not exist; open a project folder first"})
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
        try:
            port = int(argv[i + 1])
            if not 0 <= port <= 65535:
                raise ValueError(port)
        except (IndexError, ValueError):
            print("gnoc gui: --port needs a number from 0 to 65535 (0 picks a free one)", file=sys.stderr)
            return 2
    token = secrets.token_urlsafe(24)
    hub = Hub()
    try:
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), None)
    except OSError as e:   # --port N already taken (an open gnoc gui on it, most likely)
        print(f"gnoc gui: cannot listen on 127.0.0.1:{port} ({e}); leave out --port to pick a free one",
              file=sys.stderr)
        return 2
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
