"""gnoc_game_plain.py - the playtest without Playwright: any installed Chrome, Edge or Chromium.

The packaged gnoc does not bring Playwright, so for most people "never call a game finished without playing it" would
have ended in "it was not played". Here the page is played from inside: a small local server wraps it in a frame next to
a driver page that sends the keys and posts what it saw back. The keys are made by script, so what a browser allows only
after a real one (sound, full screen) is not covered, and the report says how the game was played.
"""
import base64
import contextlib
import functools
import http.server
import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
import urllib.parse

import gnoc_game as P

HOST = "127.0.0.1"

CATCH = r"""<script>(() => { const e = window.__errors = [], put = (t) => e.length < 40 && e.push(String(t).slice(0, 600));
  addEventListener('error', (x) => { if (x.target && x.target !== window && (x.target.src || x.target.href)) window.__lost = (window.__lost || []).concat(x.target.src || x.target.href);
    else put((x.message || 'error').replace(/^Uncaught /, '') + ' ' + String(x.filename || '').split('/').pop() + ':' + (x.lineno || 0)); }, true);
  addEventListener('unhandledrejection', (x) => put((x.reason && x.reason.stack) || x.reason));
  const was = console.error; console.error = (...a) => { put(a.map((v) => (v && v.stack) || v).join(' ')); was.apply(console, a); };
  window.alert = window.confirm = window.prompt = () => { window.__box = true; return null; }; })();</script>"""

DRIVER = r"""<!doctype html><meta charset="utf-8"><body style="margin:0"><script>
const cfg = __CFG__, wait = (ms) => new Promise((r) => setTimeout(r, ms));
const out = { errors: [], lost: [], keys: {}, shots: {}, notes: {}, nan: {}, doing: "", pauses: [] };
const beat = () => fetch("/__beat", { method: "POST", body: "1" }).catch(() => 0);
beat();
setInterval(beat, 2000);
let f, w;
const snap = () => { try { const s = w.__game && w.__game.snapshot && w.__game.snapshot(); if (!s) return null; const q = JSON.parse(JSON.stringify(s, (k, v) => Number.isNaN(v) ? "NaN" : v)); for (const n in q) if (q[n] === "NaN" && !(n in out.nan)) out.nan[n] = out.doing; return q; } catch (e) { return { snapshot_error: String(e) }; } };
const playing = (s) => !!s && /^(play|playing|running|game|started)$/i.test(String(s.state));
const over = (s) => !!s && /over|dead|lost|lose|won|win|end|finish/i.test(String(s.state));
const canvas = () => [...w.document.querySelectorAll('canvas')].sort((a, b) => b.width * b.height - a.width * a.height)[0];
const CODES = { ArrowLeft: 37, ArrowUp: 38, ArrowRight: 39, ArrowDown: 40, Space: 32, Enter: 13, Escape: 27, ShiftLeft: 16, ControlLeft: 17, Tab: 9 };
const key = (type, code) => {
  const k = code === 'Space' ? ' ' : /^Key/.test(code) ? code.slice(3).toLowerCase() : /^Digit/.test(code) ? code.slice(5) : code.startsWith('Arrow') ? code : code.replace(/(Left|Right)$/, '');
  const ev = new w.KeyboardEvent(type, { code, key: k, bubbles: true, cancelable: true }), n = CODES[code] || k.toUpperCase().charCodeAt(0);
  for (const p of ['keyCode', 'which']) Object.defineProperty(ev, p, { get: () => n });
  (w.document.activeElement || w.document.body || w.document).dispatchEvent(ev);
};
const tapKey = async (c) => { key('keydown', c); await wait(60); key('keyup', c); };
const point = async (kind) => {
  const b = [...w.document.querySelectorAll('button,[role=button],a')].find((x) => x.offsetParent && /start|play|begin|new game|again|retry|restart/i.test(x.textContent));
  const t = b || canvas() || w.document.body, r = t.getBoundingClientRect(), o = { clientX: r.x + r.width / 2, clientY: r.y + r.height / 2, bubbles: true, cancelable: true, pointerType: kind, pointerId: 7, isPrimary: true };
  const touch = (type, down) => { if (!w.TouchEvent || !w.Touch) return; const q = [new w.Touch({ identifier: 7, target: t, clientX: o.clientX, clientY: o.clientY })];
    t.dispatchEvent(new w.TouchEvent(type, { touches: down ? q : [], targetTouches: down ? q : [], changedTouches: q, bubbles: true, cancelable: true })); };
  t.dispatchEvent(new w.PointerEvent('pointerdown', o));
  if (kind === 'mouse') t.dispatchEvent(new w.MouseEvent('mousedown', o)); else touch('touchstart', true);
  await wait(60);
  t.dispatchEvent(new w.PointerEvent('pointerup', o));
  if (kind === 'mouse') t.dispatchEvent(new w.MouseEvent('mouseup', o)); else touch('touchend', false);
  t.dispatchEvent(new w.MouseEvent('click', o));
};
const picture = (name) => { try { const c = canvas(); if (c) out.shots[name] = c.toDataURL('image/png'); } catch (e) { /* a canvas it may not read */ } };
const begin = async () => { for (const act of [() => tapKey('Enter'), () => tapKey('Space'), () => point('mouse')]) { if (playing(snap())) return true; await act(); await wait(250); } return playing(snap()); };
const open = async (width, height) => {
  if (f) f.remove();
  f = document.createElement('iframe');
  f.style.cssText = `border:0;width:${width}px;height:${height}px`;
  const ready = new Promise((r) => { f.onload = r; });
  f.src = cfg.page;
  document.body.append(f);
  await Promise.race([ready, wait(8000)]);
  w = f.contentWindow;
  await wait(700);
};
const keep = () => { out.errors.push(...(w.__errors || [])); out.lost.push(...(w.__lost || [])); if (w.__box) out.notes.box = true; };
const moved = (a, b, d) => ['x', 'y', 'row', 'col', 'lane'].some((n) => Number.isFinite(d[n]) && Math.abs(d[n] - b[n]) > 2 * Math.abs(b[n] - a[n]) + 1);
(async () => {
  try {
    await open(1280, 720);
    out.first = snap();
    out.empty = !canvas() && !w.document.body.innerText.trim();
    picture('1-title');
    out.started = await begin() || over(snap());
    await wait(200);
    picture('2-play');
    out.begun = snap();
    let works = null;
    const ctl = w.__game && w.__game.controls && w.__game.controls(), mapped = ctl ? Object.values(ctl.keys || {}).flat() : null;
    if (mapped) cfg.keys = cfg.keys.filter((k) => !cfg.own.includes(k) || mapped.includes(k));
    if (!cfg.keys.length) cfg.keys = ['ArrowLeft', 'ArrowRight'];
    out.judged = [...cfg.keys];
    // each key alone, then with a direction held: a dash or a kick may need one. gnoc_game._verdict judges the samples
    if (out.first && out.started) for (const k of out.judged) {
      out.doing = " while holding " + k;
      const tries = out.keys[k] = [];
      for (const hold of [null, works, null, works]) {
        if (hold === k) continue;
        if (!playing(snap())) { await wait(700); await begin(); }
        await wait(350);
        if (hold) key('keydown', hold);
        const a = snap(); await wait(200);
        const b = snap(), after = []; key('keydown', k);
        for (let i = 0; i < 4; i++) { await wait(50); after.push(snap()); }
        key('keyup', k);
        if (hold) key('keyup', hold);
        if (playing(b) && after[3] && /pause/i.test(String(after[3].state))) { out.pauses.push(k); cfg.keys = cfg.keys.filter((x) => x !== k); await tapKey(k); break; }
        if (!playing(b) || !playing(after[3])) continue;
        tries.push([hold, a, b, after]);
        if (moved(a, b, after[3])) { works = works || k; break; }
      }
    }
    out.doing = '';
    if (!cfg.keys.length) cfg.keys = ['ArrowLeft', 'ArrowRight'];
    let n = 0, frames = 0, go = true;
    const t0 = performance.now(), count = () => { frames++; if (go) w.requestAnimationFrame(count); };
    w.requestAnimationFrame(count);
    while (performance.now() - t0 < cfg.seconds * 1000) {
      const k = cfg.keys[(n * 7 + Math.floor(n / 3)) % cfg.keys.length];
      n++;
      key('keydown', k); await wait(180); key('keyup', k); await wait(90);
      if (over(snap())) { out.ended = snap(); break; }
    }
    go = false;
    out.fps = frames / ((performance.now() - t0) / 1000);
    const d = w.document.documentElement, hidden = (e) => w.getComputedStyle(e).overflowY === 'hidden';
    out.scrolls = d.scrollHeight > w.innerHeight + 4 && !hidden(d) && !hidden(w.document.body);
    picture('3-later');
    if (out.ended) { await wait(900); out.again = await begin(); out.next = snap(); out.again = out.again || (over(out.next) && out.next.time !== out.ended.time); }
    out.faults = (w.__game && w.__game.faults && w.__game.faults()) || [];
    keep();
    await open(390, 844);
    for (let i = 0; i < 2 && !playing(snap()); i++) { await point('touch'); await wait(350); }
    const c = canvas(), r = c && c.getBoundingClientRect(), pads = (w.__game && w.__game.controls && w.__game.controls().touch) || [];
    out.phone = { started: playing(snap()), wide: w.document.documentElement.scrollWidth > 394 || !!(r && (r.x < -4 || r.right > 394)),
      meta: !!w.document.querySelector('meta[name=viewport]'),
      lost: pads.filter((name) => { const b = w.document.querySelector(`button[aria-label="${name}"]`), q = b && b.getBoundingClientRect();
        return !q || q.width < 40 || q.left < 0 || q.top < 0 || q.right > 390 || q.bottom > 844; }) };
    picture('5-phone');
    keep();
  } catch (e) { out.failed = String((e && e.stack) || e); }
  await fetch('/__report', { method: 'POST', body: JSON.stringify(out) });
})();
</script>"""


def find_browser():
    """The installed Chrome, Edge or Chromium, or ""."""
    import gnoc_gui
    return gnoc_gui.find_browser() or ""


def play(folder, page, shots, keys=None, seconds=8, exe=None, again=True):
    """gnoc_game.playtest() for a file in `folder`, with an installed browser and nothing else."""
    began = time.monotonic()
    exe = exe or find_browser()
    if not exe:
        raise ImportError("no browser")
    wanted = P.key_names(keys) or ["ArrowLeft", "ArrowRight", "ArrowUp", "ArrowDown", "Space"]
    got, done, missing, beats = {}, threading.Event(), [], []
    cfg = json.dumps({"page": "/" + urllib.parse.quote(page), "keys": wanted, "seconds": seconds,
                      "own": P.OWN_KEYS}).replace("<", "\\u003c")

    class Handler(P._Quiet):
        def _send(self, text):
            body = text.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):  # noqa: N802
            path = urllib.parse.unquote(self.path.split("?")[0])
            if path == "/__play":
                return self._send(DRIVER.replace("__CFG__", cfg))
            if path == "/" + page:
                with open(os.path.join(folder, page), encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
                m = re.search(r"<head\b[^>]*>", text, re.I) or re.search(r"<html\b[^>]*>", text, re.I) \
                    or re.search(r"<!doctype[^>]*>", text, re.I)
                at = m.end() if m else 0
                return self._send(text[:at] + CATCH + text[at:])
            return super().do_GET()

        def do_POST(self):  # noqa: N802
            size = int(self.headers.get("Content-Length") or 0)
            if self.path == "/__beat":
                self.rfile.read(min(size, 100))
                beats.append(time.monotonic())
                return self._send("ok")
            if self.path != "/__report" or not 0 < size < 60_000_000:
                return self.send_error(404)
            with contextlib.suppress(ValueError):
                got.update(json.loads(self.rfile.read(size)))
            self._send("ok")
            done.set()

        def send_error(self, code, *a, **k):
            if code == 404 and self.path != "/favicon.ico":
                missing.append(f"404 {self.path[:120]}")
            super().send_error(code, *a, **k)

    srv = http.server.ThreadingHTTPServer((HOST, 0), functools.partial(Handler, directory=folder))
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    profile = tempfile.mkdtemp(prefix="gnoc-play-")
    proc, died, froze = None, False, False
    try:
        proc = subprocess.Popen(
            [exe, "--headless=new", f"--user-data-dir={profile}", "--no-first-run", "--no-default-browser-check",
             "--disable-extensions", "--disable-background-networking", "--disable-sync", "--mute-audio",
             "--window-size=1300,900",
             # the game gets this machine's own server and nothing else
             f"--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE {HOST}",
             "http://%s:%d/__play" % (HOST, srv.server_address[1])],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            start_new_session=os.name != "nt")
        end = time.monotonic() + P.allowance(keys, seconds)
        while not done.wait(0.5) and time.monotonic() < end and proc.poll() is None:
            if beats and time.monotonic() - beats[-1] > P.FROZEN_S:
                froze = True        # the game shares its thread with the page that plays it
                break
        died = proc.poll() is not None
    finally:
        if proc:
            with contextlib.suppress(Exception):
                if os.name == "nt":
                    subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc.pid)], capture_output=True, timeout=10)
                else:
                    import signal
                    os.killpg(proc.pid, signal.SIGKILL)   # its own process group: only the browser started here
            with contextlib.suppress(Exception):
                proc.wait(5)
        srv.shutdown()
        srv.server_close()
        shutil.rmtree(profile, ignore_errors=True)
    if froze and not got:
        return {"bad": [P.FROZEN % "when a run starts, and what the keys do"], "warn": [], "good": [], "shots": []}
    if not got:
        # a browser that closed at once (a memory guard, a crash) gets one more go; one that hung does not
        if again and died and time.monotonic() - began < 25:
            return play(folder, page, shots, keys, seconds, exe, again=False)
        raise RuntimeError("the browser closed or hung before the page was played")
    os.makedirs(shots, exist_ok=True)
    stamp, files = time.strftime("%H%M%S") + f"-{os.getpid() % 10000}", []
    for name, data in (got.get("shots") or {}).items():
        if re.fullmatch(r"[1-5]-[a-z]+", name) and str(data).startswith("data:image/png;base64,"):
            path = os.path.join(shots, f"{stamp}-{name}.png")
            with open(path, "wb") as fh:
                fh.write(base64.b64decode(data.split(",", 1)[1]))
            files.append(path)
    return read(got, wanted, bool(P.key_names(keys)), seconds, missing, files)


def read(got, wanted, asked, seconds, missing, files):
    """The report, from what the driver page saw."""
    bad, warn, good = [], [], []
    for text, n in P._count([P._line(e) for e in got.get("errors") or []]):
        bad.append(f"error: {text}" + (f" ({n} times)" if n > 1 else ""))
    bad += [f"missing file: {x}" for x, _ in P._count(missing)]
    lost = [u for u in dict.fromkeys(got.get("lost") or []) if urllib.parse.urlsplit(str(u)).hostname != HOST]
    if lost:
        bad.append(P.OUTSIDE % ", ".join(lost[:4]))
    if got.get("failed"):
        bad.append("the test could not go on: " + P._line(got["failed"]))
    if got.get("empty"):
        bad.append("the page is empty: no canvas and no text")
    first, ended, phone = got.get("first"), got.get("ended"), got.get("phone") or {}
    started, keys = got.get("started"), got.get("keys") or {}
    begun, pauses = got.get("begun"), got.get("pauses") or []
    bad += [P.NAN % x for x in list((got.get("nan") or {}).items())[:4]]
    if isinstance(first, dict) and first.get("snapshot_error"):
        bad.append(f"window.__game.snapshot() throws: {str(first['snapshot_error'])[:160]}")
        first = None
    elif isinstance(begun, dict) and begun.get("snapshot_error"):
        bad.append(f"window.__game.snapshot() throws once the game runs: {str(begun['snapshot_error'])[:160]}")
        first = None
    if first:
        (good if started else bad).append("Enter, Space or a click starts the game" if started else
                                          "the game did not start with Enter, Space or a click")
        dead, unseen = [], []
        for k in got.get("judged") or wanted if started else []:
            name, tries = k.removeprefix("Arrow").removeprefix("Key").lower(), keys.get(k) or []
            if k in pauses:
                good.append(f"{name}: pauses")
                continue
            did = P._verdict(tries)
            if did:
                good.append(f"{name}: " + ", ".join(f"{f} {P._show(v[0])} -> {P._show(v[1])}"
                                                    for f, v in list(did.items())[:3]))
            elif tries and P._drifts(tries):
                warn.append(P.UNSURE % (name, P._drifts(tries)))
            else:
                (dead if tries else unseen).append(P._still(name, tries[-1][3][-1]) if tries else name)
        if unseen:
            (bad if len(unseen) > 1 else warn).append(P.TOO_SHORT % ", ".join(unseen))
        bad += [str(x)[:300] for x in got.get("faults") or []]
        idle = P._idle_score([t[0][1:3] for t in keys.values() if t])
        if idle:
            warn.append(idle)
        if dead:
            fields = [f for t in keys.values() for f in (t[0][1] or {}) if f not in ("state", "score", "time")]
            (bad if asked and fields else warn).append(f"no effect seen from: {', '.join(dead)}" + ("" if fields else P.NO_FIELDS))
        if ended:
            good.append(f"the run ends: {ended.get('state')}, score {ended.get('score')}")
            after = (got.get("next") or {}).get("score")
            if not got.get("again"):
                bad.append("it could not be started again after it ended")
            elif P._not_reset((begun or {}).get("score"), ended.get("score"), after):
                bad.append(f"the score was not reset for the next run ({after})")
            else:
                good.append("it starts again")
        elif started:
            warn.append(P.NO_END % seconds)
        if phone:
            (good if phone.get("started") else warn).append("a tap starts it on a phone" if phone.get("started") else
                                                            "a tap did not start it on a phone")
    else:
        warn.append(P.NO_HOOK)
    if isinstance(got.get("fps"), (int, float)):
        # headless and without a graphics card a browser draws at 30: only slower than that is the game's doing
        (good if got["fps"] >= 25 else warn).append(f"{got['fps']:.0f} frames a second here (no graphics card in this test)")
    if got.get("scrolls"):
        warn.append(P.SCROLLS)
    if (got.get("notes") or {}).get("box"):
        warn.append("it opened an alert box, which freezes the game: draw the message in the page instead")
    if phone.get("wide"):
        bad.append("on a phone (390 wide) the game is wider than the screen")
    if phone.get("lost") and phone.get("started"):
        bad.append(f"touch button(s) not on the phone's screen: {', '.join(map(str, phone['lost']))}")
    if phone and not phone.get("meta"):
        warn.append("no viewport meta tag, so phones show it tiny")
    good.append("played by script in the installed browser; sound was not judged")
    return {"bad": bad, "warn": warn, "good": good, "shots": files}
