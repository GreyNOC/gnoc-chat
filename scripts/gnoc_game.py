"""gnoc_game.py - the `game` tool: start a browser game from a working base, and PLAY it before calling it done.

The browser tool opens a bounty program's pages and refuses everything on this machine, so a game gnoc wrote had never
been opened by gnoc: "it works" was read off the source (2026-12-28). playtest() opens the page in a real browser with
the network closed, starts the game, holds each key and says what it changed, plays on until something ends the run,
starts again, tries a phone screen, and reports what a player would run into.

A game that sets window.__game = {snapshot: () => ({state, score, x, y, ...})} (kit.js does) gets the full report. Any
other page gets what can be seen from outside: errors, whether the picture moves, listeners, frame rate, screenshots.
"""
import contextlib
import functools
import hashlib
import html
import http.server
import os
import posixpath
import re
import subprocess
import threading
import time
import urllib.parse

import gnoc_game_kit as K

FROZEN_S = 25        # nothing in a game that works keeps the page from answering for this long
FROZEN = ("the game froze: the page stopped answering, which is what a loop that never finishes does (a while or for whose "
          "condition stays true, a function that calls itself). Look at what runs %s")
NAN = "%s became NaN (not a number)%s: something was divided by zero, or used before it was given a value"
UNSURE = "could not tell what %s does: %s moves by itself all the time. Say what the key changes in watch() (speed, lane), then play again"
STILL = "the picture stopped changing while the game was being played"
STILL_OK = STILL + ": right for a game that waits for the player, otherwise something stopped"
OWN_KEYS = ("KeyP", "KeyM", "Escape")      # the kit's own: pause and sound
SCROLLS = "the page scrolls under the game: fit the canvas to the window and call preventDefault on the keys it uses"
NO_HOOK = ("window.__game.snapshot() is missing, so controls and rules could not be checked: add window.__game = "
           "{snapshot: () => ({state: 'title' | 'play' | 'over', score, x, y})}")
NO_FIELDS = " (the snapshot has only the state and score: add the player's position to watch())"
TOO_SHORT = ("could not judge: %s. The run was over within a second of starting, each time: give a new player longer than "
             "that, and a start where nothing can kill or finish it")
NO_END = ("no end was reached in %d s of clumsy play: check that a new player can lose (or finish), and that it gets "
          "harder")
OUTSIDE = ("it loads from the internet, which this test keeps closed: %s. Keep every file in the project, so the game works "
           "offline and nothing can disappear from under it")
_LOCAL = ("127.0.0.1", "localhost", "::1")
# words the lead uses -> the browser's key names
KEYS = {"left": "ArrowLeft", "right": "ArrowRight", "up": "ArrowUp", "down": "ArrowDown", "space": "Space", "jump": "Space",
        "enter": "Enter", "return": "Enter", "esc": "Escape", "escape": "Escape", "shift": "ShiftLeft", "ctrl": "ControlLeft",
        "tab": "Tab", "backspace": "Backspace", "alt": "AltLeft"}
_SETS = {"wasd": ("KeyW", "KeyA", "KeyS", "KeyD"), "arrows": ("ArrowLeft", "ArrowRight", "ArrowUp", "ArrowDown")}
_SETS["arrow"] = _SETS["arrowkeys"] = _SETS["arrows"]
_CODE = re.compile(r"Arrow(?:Left|Right|Up|Down)|Key[A-Z]|Digit\d|(?:Shift|Control|Alt)(?:Left|Right)|Space|Enter|Escape|Tab|Backspace")

HOOK = r"""(() => {
  const seen = window.__probe = { listeners: {}, frames: 0, worst: 0, last: 0, soundEarly: 0, scrolls: 0, used: false };
  const add = EventTarget.prototype.addEventListener;
  EventTarget.prototype.addEventListener = function (type, ...rest) { seen.listeners[type] = (seen.listeners[type] || 0) + 1; return add.call(this, type, ...rest); };
  const tick = (t) => { if (seen.last) seen.worst = Math.max(seen.worst, t - seen.last); seen.last = t; seen.frames++; requestAnimationFrame(tick); };
  requestAnimationFrame(tick);
  add.call(window, 'keydown', () => { seen.used = true; }, true);
  add.call(window, 'pointerdown', () => { seen.used = true; }, true);
  add.call(window, 'scroll', () => { seen.scrolls++; }, true);
  for (const n of ['AudioContext', 'webkitAudioContext']) {
    const A = window[n];
    if (A) window[n] = new Proxy(A, { construct(t, a) { if (!seen.used) seen.soundEarly++; return new t(...a); } });
  }
})();"""

SNAP = """() => { try { const s = window.__game && window.__game.snapshot && window.__game.snapshot();
  return s ? JSON.parse(JSON.stringify(s, (k, v) => Number.isNaN(v) ? "NaN" : v)) : null; } catch (e) { return { snapshot_error: String(e) }; } }"""
LOOK = """() => { const p = window.__probe, d = document.documentElement, q = [...document.querySelectorAll('canvas')];
  const c = q.sort((a, b) => b.width * b.height - a.width * a.height)[0], r = c && c.getBoundingClientRect();
  const on = ['keydown','keyup','keypress','touchstart','pointerdown','mousedown','click'].filter(t => p.listeners[t]
    || window['on' + t] || document['on' + t] || (document.body && document.body['on' + t]) || (c && c['on' + t]));
  return { on, frames: p.frames, worst: p.worst, soundEarly: p.soundEarly, scrolls: p.scrolls,
    canvas: c ? { x: r.x, y: r.y, w: r.width, h: r.height, pw: c.width } : null, vw: innerWidth, vh: innerHeight,
    dpr: devicePixelRatio, wide: d.scrollWidth, tall: d.scrollHeight, meta: !!document.querySelector('meta[name=viewport]'),
    text: (document.body ? document.body.innerText : '').slice(0, 300) }; }"""


class _Quiet(http.server.SimpleHTTPRequestHandler):
    """Serves one folder: no dot files, nothing outside it through a link, no caching."""

    # said here because Windows reads them from its registry, where .js can be text/plain and a module then never loads
    extensions_map = {**http.server.SimpleHTTPRequestHandler.extensions_map, ".js": "text/javascript", ".mjs": "text/javascript",
                      ".css": "text/css", ".html": "text/html", ".json": "application/json", ".wasm": "application/wasm",
                      ".svg": "image/svg+xml"}

    def send_head(self):
        path = os.path.realpath(self.translate_path(self.path))
        base = os.path.realpath(self.directory)
        try:
            rel = os.path.relpath(path, base)
        except ValueError:      # Windows: a link to another drive has no relative path
            rel = ".."
        if path != base and (rel.startswith("..") or any(p.startswith(".") for p in rel.split(os.sep))):
            self.send_error(404)
            return None
        return super().send_head()

    def end_headers(self):
        self.send_header("Cache-Control", "no-store")
        super().end_headers()

    def log_message(self, *a):
        pass


@contextlib.contextmanager
def served(folder):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(_Quiet, directory=folder))
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{srv.server_address[1]}"
    finally:
        srv.shutdown()
        srv.server_close()


def key_names(text):
    out = []
    text = " ".join(map(str, text)) if isinstance(text, (list, tuple)) else str(text or "")
    for w in re.split(r"[\s,;/+|\[\]\"']+", re.sub(r"(?i)\barrow\s+keys\b", "arrows", text)):
        if not w:
            continue
        low = w.lower()
        one = KEYS.get(low) or (f"Key{w.upper()}" if re.fullmatch(r"[A-Za-z]", w) else f"Digit{w}" if re.fullmatch(
            r"[0-9]", w) else w if _CODE.fullmatch(w) else None)
        for k in _SETS.get(low) or ((one,) if one else ()):
            if k not in out:
                out.append(k)
    return out[:10]


def _changed(a, b):
    """The fields of a snapshot that differ, as {name: (before, after)}. A number that broke is not an effect."""
    if not isinstance(a, dict) or not isinstance(b, dict):
        return {}
    return {k: (a.get(k), b.get(k)) for k in b if k != "time" and a.get(k) != b.get(k) and b.get(k) != "NaN"
            and not isinstance(b.get(k), (dict, list))}


def _paused(s):
    return isinstance(s, dict) and "pause" in str(s.get("state", "")).lower()


def _not_reset(began, ended, now):
    """True when a new run's score carries on from the last one's instead of from where the first began."""
    if not all(isinstance(x, (int, float)) for x in (ended, now)) or ended == now == 0:
        return False
    began = began if isinstance(began, (int, float)) else 0
    return began != ended and abs(now - ended) < abs(now - began)


def _kill_marked(mark):
    """Ends the browser started with `mark` on its command line, and what it started. A page in an endless loop answers
    nothing, so it cannot be closed by asking."""
    if os.name == "nt":
        ps = ("Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like '*" + mark + "*' -and $_.Name -notlike 'powershell*' }"
              " | ForEach-Object { taskkill /T /F /PID $_.ProcessId }")
        subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, timeout=20)
        return
    import signal
    rows = [ln.split(None, 2) for ln in subprocess.run(["ps", "-axww", "-o", "pid=,ppid=,args="], capture_output=True, text=True,
                                                       errors="replace", timeout=10).stdout.splitlines()]
    doomed = {r[0] for r in rows if len(r) == 3 and mark in r[2]}
    grew = bool(doomed)
    while grew:
        more = {r[0] for r in rows if len(r) > 1 and r[1] in doomed} - doomed
        doomed |= more
        grew = bool(more)
    for pid in doomed:
        with contextlib.suppress(OSError, ValueError):
            os.kill(int(pid), signal.SIGKILL)


def allowance(keys, seconds):
    """How long one playtest may take: it holds every key it was given, several times."""
    return 65 + int(seconds) + 5 * (len(key_names(keys)) or 5)


def _show(v):
    return f"{v:.0f}" if isinstance(v, float) and abs(v) >= 10 else f"{v:.2f}" if isinstance(v, float) else str(v)[:30]


def _playing(s):
    return isinstance(s, dict) and str(s.get("state", "")).lower() in ("play", "playing", "running", "game", "started")


def _over(s):
    return isinstance(s, dict) and bool(re.search(r"over|dead|lost|lose|won|win|end|finish", str(s.get("state", "")), re.I))


def playtest(url, shots, keys=None, seconds=8, browser=None):
    """Plays the page. {"bad": [...], "warn": [...], "good": [...], "shots": [paths]}"""
    if browser is None:
        from bbtools import lib_browser
        mark = f"--gnoc-play={os.getpid()}-{time.monotonic_ns()}"
        beat = {"at": time.monotonic(), "froze": False, "done": threading.Event(), "doing": "when the page opens"}

        def watch():
            end = time.monotonic() + allowance(keys, seconds) - 5
            while not beat["done"].wait(1):
                late = time.monotonic() - beat["at"] > FROZEN_S
                if late or time.monotonic() > end:
                    beat["froze"] = late
                    with contextlib.suppress(Exception):
                        _kill_marked(mark)
                    return
        threading.Thread(target=watch, daemon=True, name="gnoc-play-watch").start()
        try:
            return _playtest(url, shots, keys, seconds, functools.partial(lib_browser.browser, args=[mark]), beat)
        except Exception:
            if not beat["froze"]:
                raise
            return {"bad": [FROZEN % beat["doing"]], "warn": [], "good": [], "shots": []}
        finally:
            beat["done"].set()
    return _playtest(url, shots, keys, seconds, browser, {})


def _playtest(url, shots, keys, seconds, browser, beat):
    bad, warn, good, files = [], [], [], []
    errors, outside, missing, broke = [], [], [], {}

    def doing(what=None):
        beat["at"] = time.monotonic()
        beat["doing"] = what or beat.get("doing")
    origin = "{0.scheme}://{0.netloc}".format(urllib.parse.urlsplit(url))
    os.makedirs(shots, exist_ok=True)
    stamp = time.strftime("%H%M%S") + f"-{os.getpid() % 10000}-{threading.get_ident() % 10000}"

    def allowed(u):
        return u.startswith((origin + "/", "data:", "blob:")) or u in (origin, "about:blank")

    def route(r):
        if allowed(r.request.url):
            return r.continue_()
        outside.append(r.request.url[:160])
        return r.abort()

    with browser(headless=True) as ctx:
        ctx.add_init_script(HOOK)
        with contextlib.suppress(Exception):    # an older Playwright has no socket routing
            ctx.route_web_socket(re.compile(r".*"), lambda ws: ws.connect_to_server() if allowed(
                re.sub(r"^ws", "http", ws.url)) else (outside.append(ws.url[:160]), ws.close()))
        ctx.route("**/*", route)

        def listen(page):
            page.on("pageerror", lambda e: errors.append(_line(f"{getattr(e, 'name', '') or 'Error'}: {str(e).splitlines()[0]}\n{getattr(e, 'stack', '')}")))
            page.on("console", lambda m: errors.append(_line(m.text)) if m.type == "error" and not re.search(
                r"net::ERR_|Failed to load resource", m.text) else None)
            page.on("response", lambda r: missing.append(f"{r.status} {r.url[len(origin):][:120]}")
                    if r.status >= 400 and not r.url.endswith("/favicon.ico") else None)
            page.on("dialog", lambda d: (warn.append(f"it opened a {d.type} box, which freezes the game: draw the message "
                                                     "in the page instead"), d.dismiss()))

        def shot(page, name):
            path = os.path.join(shots, f"{stamp}-{name}.png")
            doing()
            data = page.screenshot(path=path)
            doing()
            files.append(path)
            return hashlib.sha256(data).hexdigest()

        def snap(page):
            doing()
            s = page.evaluate(SNAP)
            doing()
            for f in s if isinstance(s, dict) else ():
                if s[f] == "NaN":
                    broke.setdefault(f, f" {beat['doing']}" if "holding" in str(beat.get("doing")) else "")
            return s

        def begin(page, first):
            """Gets from a title or result screen into play, the ways a player would."""
            for act in ((lambda: page.keyboard.press("Enter")), (lambda: page.keyboard.press("Space")),
                        (lambda: _click_start(page))):
                s = snap(page)
                if _playing(s):
                    return True
                doing("when a run starts")
                act()
                page.wait_for_timeout(250)
            return _playing(snap(page)) if first is not None else True

        page = ctx.new_page()
        page.set_viewport_size({"width": 1280, "height": 720})
        listen(page)
        try:
            doing()
            page.goto(url, wait_until="load", timeout=20000)
            doing()
        except Exception as e:  # noqa: BLE001
            return {"bad": [f"the page did not open: {type(e).__name__}: {str(e).splitlines()[0][:200]}"], "warn": [],
                    "good": [], "shots": []}
        page.wait_for_timeout(700)
        shot(page, "1-title")
        first, look = snap(page), page.evaluate(LOOK)
        if isinstance(first, dict) and first.get("snapshot_error"):
            bad.append(f"window.__game.snapshot() throws: {first['snapshot_error'][:160]}")
            first = None
        if look["soundEarly"]:
            warn.append("sound is set up before any key or click: browsers block that, so start it on the first input")
        if not look["canvas"] and not look["text"].strip():
            bad.append("the page is empty: no canvas and no text")
        started = begin(page, first) or _over(snap(page))       # over already: it did start
        page.wait_for_timeout(200)
        begun = snap(page)
        if first is not None and isinstance(begun, dict) and begun.get("snapshot_error"):
            bad.append(f"window.__game.snapshot() throws once the game runs: {begun['snapshot_error'][:160]}")
            first = None
        if first is not None:
            (good if started else bad).append("Enter, Space or a click starts the game" if started else
                                              f"the game did not start with Enter, Space or a click (state: "
                                              f"{(snap(page) or {}).get('state')!r})")
        shot(page, "2-play")
        keys = key_names(keys)
        wanted = keys or ["ArrowLeft", "ArrowRight", "ArrowUp", "ArrowDown", "Space"]
        # pause and sound are the kit's own work: pressing them says nothing about the game
        taken = page.evaluate("() => { const c = window.__game && window.__game.controls && window.__game.controls(); "
                              "return c ? Object.values(c.keys || {}).flat() : null; }")
        own = [k for k in wanted if taken is not None and k in OWN_KEYS and k not in taken]
        wanted = [k for k in wanted if k not in own] or ["ArrowLeft", "ArrowRight"]
        if not {"keydown", "keyup", "keypress"} & set(look["on"]):
            (bad if keys else warn).append("nothing listens for keys")
        elif first is not None and started:
            dead, unseen, works, idle, unsure = [], [], None, [], []
            for k in list(wanted):
                tries, stops = [], False
                doing(f"while holding {k}")
                # alone, then with a direction held: a dash or a kick may need one
                for hold in (None, works, None, works):
                    if hold == k:
                        continue
                    if not _playing(snap(page)):
                        page.wait_for_timeout(700)
                        begin(page, first)
                    page.wait_for_timeout(350)      # let the last key's movement die down
                    if hold:
                        page.keyboard.down(hold)
                    a = snap(page)
                    page.wait_for_timeout(200)
                    b, after = snap(page), []
                    page.keyboard.down(k)
                    for _ in range(4):
                        page.wait_for_timeout(50)
                        after.append(snap(page))
                    page.keyboard.up(k)
                    if hold:
                        page.keyboard.up(hold)
                    if _playing(b) and _paused(after[-1]):
                        stops = True
                        page.keyboard.press(k)          # and on again
                        break
                    if not (_playing(b) and _playing(after[-1])):
                        continue        # the run ended meanwhile: this press was not judged
                    tries.append([hold, a, b, after])
                    if _verdict(tries) or (len(tries) > 2 and not any(_did(*t[1:]) for t in tries)):
                        break
                name = k.removeprefix("Arrow").removeprefix("Key").lower()
                if stops:
                    good.append(f"{name}: pauses")
                    wanted.remove(k)
                    continue
                did = _verdict(tries)
                idle += [t[1:3] for t in tries[:1]]
                if did:
                    works = works or (k if _moved(did) else None)
                    good.append(f"{name}: " + ", ".join(f"{f} {_show(v[0])} -> {_show(v[1])}" for f, v in list(did.items())[:3]))
                elif did is not None and _drifts(tries):
                    unsure.append(UNSURE % (name, _drifts(tries)))
                else:
                    (unseen if did is None else dead).append(name if did is None else _still(name, tries[-1][3][-1]))
            if unseen:
                (bad if len(unseen) > 1 else warn).append(TOO_SHORT % ", ".join(unseen))
            warn.extend(unsure)
            if _idle_score(idle):
                warn.append(_idle_score(idle))
            if dead:
                fields = [f for f in (snap(page) or {}) if f not in ("state", "score", "time")]
                (bad if keys and fields else warn).append(
                    f"no effect seen from: {', '.join(dead)}" + ("" if fields else NO_FIELDS))
        wanted = wanted or ["ArrowLeft", "ArrowRight"]
        doing("while the game is being played")
        # play on, the way someone new to it does: keys at random, until it ends or the time is up
        p0 = page.evaluate(LOOK)
        t0, last_hash, still, ended = time.monotonic(), None, 0, None
        n = 0
        while time.monotonic() - t0 < seconds:
            k = wanted[(n * 7 + n // 3) % len(wanted)]
            n += 1
            page.keyboard.down(k)
            page.wait_for_timeout(180)
            page.keyboard.up(k)
            page.wait_for_timeout(90)
            s = snap(page)
            if _over(s):
                ended = s
                break
            if n % 6 == 0:
                doing()
                now = hashlib.sha256(page.screenshot()).hexdigest()
                still = still + 1 if now == last_hash else 0
                last_hash = now
        spent = time.monotonic() - t0
        p1 = page.evaluate(LOOK)
        shot(page, "3-later")
        bad.extend(page.evaluate("() => (window.__game && window.__game.faults && window.__game.faults()) || []"))
        if still >= 2:
            ticks = _snap_time(begun)
            stuck = isinstance(ticks, (int, float)) and _snap_time(snap(page)) == ticks and not ended
            (bad if stuck else warn).append(STILL if stuck or first is None else STILL_OK)
        fps = (p1["frames"] - p0["frames"]) / max(0.1, spent)
        (good if fps >= 50 else warn).append(f"{fps:.0f} frames a second here (no graphics card in this test)")
        if p1["scrolls"] or p1["tall"] > p1["vh"] + 4:
            warn.append(SCROLLS)
        if ended:
            good.append(f"the run ends: {ended.get('state')} after {_show(float(ended.get('time') or spent))} s, score "
                        f"{ended.get('score')}")
            page.wait_for_timeout(900)
            shot(page, "4-over")
            again = begin(page, first) or (_snap_time(snap(page)) != _snap_time(ended) and _over(snap(page)))
            s = snap(page) or {}
            if not again:
                bad.append("it could not be started again after it ended")
            elif _not_reset((begun or {}).get("score"), ended.get("score"), s.get("score")):
                bad.append(f"the score was not reset for the next run ({s['score']})")
            else:
                good.append("it starts again")
        elif first is not None and started:
            warn.append(NO_END % seconds)
        page.close()

        doing("when a run starts on a phone")
        phone = ctx.new_page()
        listen(phone)
        phone.set_viewport_size({"width": 390, "height": 844})
        cdp = ctx.new_cdp_session(phone)
        cdp.send("Emulation.setTouchEmulationEnabled", {"enabled": True, "maxTouchPoints": 5})
        doing()
        phone.goto(url, wait_until="load", timeout=20000)
        doing()
        phone.wait_for_timeout(400)
        m = phone.evaluate(LOOK)
        cv = m["canvas"] or {"x": 0, "y": 0, "w": 390, "h": 844}
        at = {"x": cv["x"] + cv["w"] / 2, "y": cv["y"] + cv["h"] / 2}
        for _ in range(2):
            cdp.send("Input.dispatchTouchEvent", {"type": "touchStart", "touchPoints": [at]})
            phone.wait_for_timeout(60)
            cdp.send("Input.dispatchTouchEvent", {"type": "touchEnd", "touchPoints": []})
            phone.wait_for_timeout(350)
            if _playing(snap(phone)):
                break
        shot(phone, "5-phone")
        if m["wide"] > m["vw"] + 4 or cv["x"] < -4 or cv["x"] + cv["w"] > m["vw"] + 4:
            bad.append("on a phone (390 wide) the game is wider than the screen")
        elif not {"touchstart", "pointerdown", "mousedown", "click"} & set(m["on"]):
            warn.append("nothing answers a touch: it cannot be played on a phone")
        elif first is not None:
            ok = _playing(snap(phone))
            (good if ok else warn).append("a tap starts it on a phone" if ok else "a tap did not start it on a phone")
        # controls the game says it draws for a phone must be there, whole, and big enough for a thumb
        lost = phone.evaluate("""() => { const c = window.__game && window.__game.controls && window.__game.controls();
          return ((c && c.touch) || []).filter(n => { const b = document.querySelector(`button[aria-label="${n}"]`), r = b && b.getBoundingClientRect();
            return !r || r.width < 40 || r.left < 0 || r.top < 0 || r.right > innerWidth || r.bottom > innerHeight; }); }""")
        if lost and _playing(snap(phone)):
            bad.append(f"touch button(s) not on the phone's screen: {', '.join(map(str, lost))}")
        if not m["meta"]:
            warn.append("no viewport meta tag, so phones show it tiny")
        if m["canvas"] and m["dpr"] > 1 and cv["pw"] < cv["w"] * 1.2:
            warn.append("the canvas is blurry on sharp screens: size it by devicePixelRatio")
        phone.close()

    bad += [NAN % x for x in list(broke.items())[:4]]
    for text, n in _count(errors):
        bad.insert(0, f"error: {text}" + (f" ({n} times)" if n > 1 else ""))
    for text, _ in _count(missing):
        bad.append(f"missing file: {text}")
    if outside:
        bad.append(OUTSIDE % ", ".join(dict.fromkeys(outside[:4])))
    if first is None:
        warn.append(NO_HOOK)
    return {"bad": bad, "warn": warn, "good": good, "shots": files}


def _line(text):
    """One line for an error: what it says and the first of the game's own files it names, never the whole stack."""
    text = str(text or "").strip()
    at = re.search(r"([\w.-]+\.(?:m?js|html|tsx?|jsx?))(?:\?[^:\s)]*)?:(\d+)", text)
    return (text.splitlines() or ["(no text)"])[0][:220] + (f" ({at.group(1)}:{at.group(2)})" if at else "")


def _effect(idle, soon, later):
    """What the key did: a field that was still before it, or a number that now runs another way or much faster.
    Something slowing down by itself, or a counter that ticks anyway, is not the key's doing."""
    out = {}
    for f, v in {**soon, **later}.items():
        if f not in idle:
            if not all(isinstance(x, (int, float)) for x in v) or abs(v[1] - v[0]) > 1e-2 * max(1, abs(v[0])):
                out[f] = v
            continue
        try:
            x, y = idle[f][1] - idle[f][0], v[1] - v[0]
        except TypeError:
            continue
        if (x * y < 0 and abs(y) > abs(x) / 4) or abs(y) > 2 * abs(x) + 1:
            out[f] = v
    return out


def _snap_time(s):
    return s.get("time") if isinstance(s, dict) else None


def _moved(did):
    return any(f in ("x", "y", "row", "col", "lane") or any(isinstance(n, float) and n % 1 for n in v) for f, v in did.items())


def _did(a, b, after):
    """What one key press did: a, b are 0.2 s apart before it, `after` are samples while it was held."""
    idle, out = _changed(a, b), {}

    def pace(s):
        """The change since b at the pace of the idle stretch, by the game's own clock: a busy computer samples late."""
        try:
            k = (b["time"] - a["time"]) / (s["time"] - b["time"])
        except (KeyError, TypeError, ZeroDivisionError):
            return _changed(b, s)
        num = (int, float)
        return {f: (v[0], v[0] + (v[1] - v[0]) * k) if 0 < k < 1 and f in idle and isinstance(v[0], num)
                and isinstance(v[1], num) else v for f, v in _changed(b, s).items()}
    for s in after:
        for f in _effect(idle, pace(s), {}):
            out[f] = (b.get(f), s.get(f))
    return out


def _verdict(tries):
    """What a key does, from its presses [hold, a, b, after]: movement counts at once; anything else (a number that went
    up, an enemy that appeared) has to happen on a second press too. {} = nothing, None = never judged."""
    before = {}
    for t in tries:
        did = _did(*t[1:])
        if _moved(did):
            return did
        again = {f: v for f, v in did.items() if f in before}
        if again:
            return again
        before.update(did)
    return {} if tries else None


def _drifts(tries):
    """The position field that moves by itself in every one of these presses, or "": there a key that only changes the
    speed cannot be told from one that does nothing."""
    for f in ("x", "y", "lane", "row", "col", "angle"):
        if tries and all(f in _changed(t[1], t[2]) for t in tries):
            return f
    return ""


def _still(name, s):
    """'right (held 0.2 s: x 20, y 460 did not answer)': what a dead key left standing, for whoever fixes it."""
    at = [f"{f} {_show(v)}" for f, v in (s or {}).items() if f in ("x", "y", "vx", "vy", "lane", "row", "col", "angle")
          and isinstance(v, (int, float))]
    return name + (f" (held 0.2 s, still {', '.join(at)})" if at else "")


def _idle_score(pairs):
    """A line about a score that climbs while no key is pressed, from (before, after) snapshots 0.2 s apart, or ""."""
    up = [(a.get("score"), b.get("score")) for a, b in pairs if isinstance(a, dict) and isinstance(b, dict)]
    up = [(x, y) for x, y in up if isinstance(x, (int, float)) and isinstance(y, (int, float))]
    if len(up) < 2 or any(y <= x for x, y in up):
        return ""
    x, y = max(up, key=lambda v: v[1] - v[0])
    return (f"the score climbs by itself ({_show(x)} -> {_show(y)} in 0.2 s with no key pressed): right if it counts time or "
            "distance, otherwise something scores on every step instead of once")


def _count(items):
    seen = {}
    for x in items:
        seen[x] = seen.get(x, 0) + 1
    return list(seen.items())[:6]


def _click_start(page):
    b = page.locator("button:visible, [role=button]:visible, a:visible").filter(
        has_text=re.compile(r"start|play|begin|new game|again|retry|restart", re.I))
    if b.count():
        b.first.click(timeout=1500)
        return
    box = page.evaluate(LOOK)["canvas"] or {"x": 0, "y": 0, "w": 1280, "h": 720}
    page.mouse.click(box["x"] + box["w"] / 2, box["y"] + box["h"] / 2)


def report(r, rel=lambda p: p):
    head = ("PLAYTEST: " + (f"{len(r['bad'])} thing(s) to FIX" if r["bad"] else "it plays; nothing broken was found")
            + (f", {len(r['warn'])} to look at" if r["warn"] else ""))
    out = [head] + [f"FIX   {x}" for x in r["bad"]] + [f"LOOK  {x}" for x in r["warn"]] + [f"ok    {x}" for x in r["good"]]
    if r["shots"]:
        out.append("screenshots: " + ", ".join(rel(p) for p in r["shots"]))
        out.append("Look at 2-play and 5-phone with read_file (question=\"what is on screen, is anything cut off, hard to see "
                   "or overlapping?\"). A test finds what is broken; it cannot tell whether the game is fun.")
    if r["bad"]:
        out.append("Fix these in the source, then run the playtest again.")
    return "\n".join(out)


# ---------------------------------------------------------------- start and bundle
def start(folder, title="", refuse=lambda p: ""):
    """Writes the starter. A file of his is never replaced; the scaffold's own bare index.html is."""
    name = title or re.sub(r"[-_]+", " ", os.path.basename(folder.rstrip(os.sep))).title() or "Game"
    done, kept = [], []

    def put(f, text, ours):
        path = os.path.join(folder, f)
        if refuse(path):
            kept.append(f)
            return
        if os.path.islink(path):
            kept.append(f)
            return
        if os.path.exists(path):
            with open(path, encoding="utf-8", errors="replace") as fh:
                old = fh.read()
            if old == text:
                return
            if not ours(old):
                kept.append(f)
                return
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        done.append(f)

    put("kit.js", K.KIT_JS, lambda old: K.KIT_MARK in old[:80])
    put("game.js", K.GAME_JS, lambda old: not old.strip())
    import gnoc_ws
    bare = getattr(gnoc_ws, "_INDEX_HTML", "")
    put("index.html", K.INDEX_HTML.replace("{title}", html.escape(name)),
        lambda old: bool(bare) and old == bare.format(name=os.path.basename(folder.rstrip(os.sep))))
    return done, kept


_SCRIPT = re.compile(r"<script\b([^>]*?)\bsrc=[\"']([^\"']+)[\"']([^>]*)>\s*</script>", re.I)
_STYLE = re.compile(r"<link\b[^>]*\brel=[\"']stylesheet[\"'][^>]*>", re.I)


def bundle(page):
    """(html, [what could not be put inside])."""
    base, left = os.path.realpath(os.path.dirname(page)), []
    with open(page, encoding="utf-8", errors="replace") as fh:
        text = fh.read()
    later = []      # scripts marked defer: they run once the page is there, so they go to its end

    def read(ref):
        path = os.path.realpath(os.path.join(base, urllib.parse.unquote(ref.split("?")[0].split("#")[0])))
        if re.match(r"[a-z]+:|//", ref, re.I) or not path.startswith(base + os.sep) or not os.path.isfile(path):
            left.append(ref)
            return None
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()

    def script(m):
        attrs = (m.group(1) + m.group(3)).strip()
        code = read(m.group(2))
        if code is None:
            return m.group(0)
        if "module" in attrs and re.search(r"^\s*(?:import|export)\b", code, re.M):
            left.append(m.group(2) + " (it imports other files)")
            return m.group(0)
        code = re.sub(r"</(script)", r"<\\/\1", code, flags=re.I)
        late = bool(re.search(r"\bdefer\b", attrs)) and "module" not in attrs
        attrs = re.sub(r"\b(?:defer|async)\b(?:=[\"'][^\"']*[\"'])?", "", attrs).strip()
        tag = f"<script{' ' + attrs if attrs else ''}>\n{code}\n</script>"
        if late:
            later.append(tag)
            return ""
        return tag

    def style(m):
        ref = re.search(r"\bhref=[\"']([^\"']+)", m.group(0))
        css = read(ref.group(1)) if ref else None
        if css is None:
            return m.group(0)
        folder = posixpath.dirname(ref.group(1).split("?")[0])

        def rebase(u):
            """A url() in a style sheet is read from the sheet's own folder; inside the page, from the page's."""
            to = u.group(2)
            return u.group(0) if not folder or re.match(r"[a-z]+:|/|#", to, re.I) else \
                f"url({u.group(1)}{posixpath.normpath(posixpath.join(folder, to))}{u.group(1)})"
        css = re.sub(r"url\(\s*([\"']?)([^\"')]+?)\1\s*\)", rebase, css, flags=re.I)
        css = re.sub(r"</(style)", r"<\\/\1", css, flags=re.I)
        media = re.search(r"\bmedia=([\"'])(.*?)\1", m.group(0), re.I)
        return f"<style{' ' + media.group(0) if media else ''}>\n{css}\n</style>"
    text = _STYLE.sub(style, _SCRIPT.sub(script, text))
    if later:
        at = text.lower().rfind("</body>")
        at = at if at >= 0 else len(text)
        text = text[:at] + "\n".join(later) + "\n" + text[at:]
    # pictures and sounds named in the code stay outside, and he is told
    left += [x for x in dict.fromkeys(re.findall(r"[\"'(]([\w./-]+\.(?:png|jpe?g|gif|webp|svg|mp3|ogg|wav|m4a|mp4|webm|woff2?|ttf|otf|json))[\"')]", text))
             if os.path.isfile(os.path.join(base, x))]
    return text, left


_GAME_PAGE = re.compile(r"kit\.js|__game\b|requestAnimationFrame|<canvas", re.I)


def page_for(root, edited):
    """The page of the game the edited files belong to (a path under root), or "" when there is none to open as it is:
    not a game, or one that needs a build first."""
    root = os.path.realpath(root)
    for p in edited:
        full = os.path.realpath(os.path.join(root, os.path.expanduser(str(p))))
        if not full.startswith(root + os.sep) or not re.search(r"\.(?:html?|m?js|css)$", full, re.I):
            continue
        d = os.path.dirname(full)
        while d == root or d.startswith(root + os.sep):
            if any(os.path.isfile(os.path.join(d, f)) for f in ("package.json", "vite.config.js", "vite.config.ts")):
                return ""       # its own dev server or build decides what runs
            own = [full] if full.lower().endswith((".html", ".htm")) else _loads(d, full)
            for page in own + [os.path.join(d, f) for f in ("index.html", "game.html", "public/index.html")]:
                if os.path.isfile(page) and _is_game(page):
                    return os.path.relpath(page, root)
            d = os.path.dirname(d)
    return ""


def _loads(d, script):
    """The pages in folder d that load this script or style sheet: snake.js belongs to snake.html, not to index.html."""
    out = []
    try:
        pages = sorted(f for f in os.listdir(d) if f.lower().endswith((".html", ".htm")))[:30]
    except OSError:
        return out
    for f in pages:
        page = os.path.join(d, f)
        with contextlib.suppress(OSError), open(page, encoding="utf-8", errors="replace") as fh:
            refs = re.findall(r"\b(?:src|href)=[\"']([^\"':?#]+)", fh.read(400_000), re.I)
            if any(os.path.realpath(os.path.join(d, urllib.parse.unquote(r))) == script for r in refs):
                out.append(page)
    return out


def _is_game(page):
    """A page with a canvas or a frame loop that also takes keys or taps: a chart or an animated banner has no input."""
    try:
        with open(page, encoding="utf-8", errors="replace") as fh:
            text = fh.read(400_000)
        up = os.path.realpath(os.path.dirname(page))
        up = os.path.dirname(up) if os.path.basename(up) == "public" else up
        for ref in re.findall(r"<script\b[^>]*\bsrc=[\"']([^\"':]+)[\"']", text, re.I)[:12]:
            path = os.path.realpath(os.path.join(os.path.dirname(page), ref.split("?")[0]))
            if path.startswith(up + os.sep) and os.path.isfile(path):
                with open(path, encoding="utf-8", errors="replace") as fh:
                    text += fh.read(400_000)
    except OSError:
        return False
    return bool("__game" in text or (_GAME_PAGE.search(text) and re.search(r"keydown|keyup|pointerdown|touchstart|mousedown|onclick", text)
                                     and re.search(r"\b(?:score|lives|game\s?over|enem(?:y|ies))\b|\bplayer\s*[.=:]", text, re.I)))


def t_game(ctx, action, path=None, url=None, keys=None, seconds=8):
    """The `game` tool."""
    from gnoc_core.runtime import bind
    WS, _deadline, _mark_seen, _net_fail, _write_refusal, root = bind(
        "WS", "_deadline", "_mark_seen", "_net_fail", "_write_refusal", "root")
    from gnoc_core.state import STATE
    here = os.path.realpath(root())
    action = str(action or "").strip().lower()
    home = os.path.realpath(os.path.expanduser("~"))
    file = os.path.realpath(os.path.join(here, os.path.expanduser(str(path or "")))) if path else here
    if not (file == here or file.startswith(here + os.sep)):
        return f"refused: {path} is outside the project ({here}); change_dir to the game's folder first"

    def blocked(p):
        """The rules every other write follows: protected paths, and the user's own deny rules."""
        import gnoc_perms
        rule = gnoc_perms.denied("write_file", {"path": p}, here)
        return _write_refusal(p) or (f"The user's permission rule `deny {rule}` blocks it" if rule else "")

    if action == "start":
        folder = file if not file.endswith((".html", ".js")) else os.path.dirname(file)
        if folder in (home, os.path.realpath(WS)):
            return "not written: this is not a project folder. Call new_project first, then game action=start."
        try:
            os.makedirs(folder, exist_ok=True)
            done, kept = start(folder, refuse=blocked)
        except OSError as e:
            return f"not written: {e}"
        for f in done:
            if f != "kit.js":
                _mark_seen(ctx, os.path.join(folder, f))
        return ((f"wrote {', '.join(done)} in {os.path.relpath(folder, here)}. " if done else "")
                + (f"Left alone, they were there already: {', '.join(kept)}. " if kept else "")
                + "It runs now (open index.html). Now write the whole of game.js anew with write_file for the game he "
                "asked for: edits to this one leave a mix of two games. It is a plain script, not a module (no import or export): it "
                "calls Kit.run({...}) once, and keeps watch(). Then game action=playtest, and again after each step. What the "
                "kit offers:\n" + K.KIT_JS[:K.KIT_JS.index("*/")].split("\n", 2)[2])
    if action not in ("playtest", "bundle"):
        return "bad arguments: action is start, playtest or bundle"
    if action == "playtest" and url:
        u = urllib.parse.urlsplit(str(url))
        if u.scheme not in ("http", "https") or u.hostname not in _LOCAL:
            return "refused: the playtest opens this machine's own dev server or a file in the project, nothing else"
    else:
        if os.path.isdir(file):
            file = next((os.path.join(file, f) for f in ("index.html", "dist/index.html", "public/index.html", "game.html")
                         if os.path.isfile(os.path.join(file, f))), file)
        if not os.path.isfile(file) or not file.lower().endswith((".html", ".htm")):
            return ("no page to open: give path=<the game's .html file>. For a game that needs a build or a dev server, start "
                    "it with bg action=start and give url=http://localhost:<port>/")
    if action == "bundle":
        text, left = bundle(file)
        out = os.path.join(os.path.dirname(file), re.sub(r"\W+", "-", os.path.basename(os.path.dirname(file))).strip("-").lower()
                           or "game") + "-single.html"
        if os.path.islink(out) or blocked(out):
            return f"not written: {blocked(out) or out + ' is a link'}"
        with open(out, "w", encoding="utf-8") as fh:
            fh.write(text)
        return (f"wrote {os.path.relpath(out, here)} ({len(text) // 1024} KB): one file, opens by itself."
                + (f" NOT inside it, so they must travel with it: {', '.join(left[:8])}" if left else ""))
    try:
        seconds = max(3, min(int(seconds or 8), 30))
    except (TypeError, ValueError):
        seconds = 8
    shots = os.path.join(STATE.out_dir, "playtest")

    def go():
        if url:
            return playtest(str(url), shots, keys, seconds)
        folder, page = os.path.split(file)
        with open(file, encoding="utf-8", errors="replace") as fh:
            if re.search(r"""(?:src|href)=["']\.\./""", fh.read(400_000)) and folder != here:
                # its files are beside its folder (public/index.html loading ../src/game.js)
                folder, page = here, os.path.relpath(file, here).replace(os.sep, "/")
        try:
            with served(folder) as base:
                return playtest(f"{base}/{urllib.parse.quote(page)}", shots, keys, seconds)
        except Exception as e:  # noqa: BLE001 - no Playwright, or Playwright without its browser: an installed one will do
            if not isinstance(e, ImportError) and "Executable doesn't exist" not in str(e):
                raise
            import gnoc_game_plain
            return gnoc_game_plain.play(folder, page, shots, keys, seconds)
    try:
        r = _deadline(go, allowance(keys, seconds) + 15, "the playtest")
    except ImportError:
        return ("the playtest found no browser to play in (Chrome, Edge or Chromium" + (
            "; a dev server's page needs Playwright" if url else "") + "). Say plainly that the game has not been played, and "
                "tell him to open it.")
    except Exception as e:  # noqa: BLE001
        return _net_fail("the playtest", e)
    ctx.s["_playtested"] = time.time()
    return report(r)
