"""gnoc_game_kit.py - the starter a new browser game begins from: kit.js (the engine), game.js (a small working game) and
index.html. No downloads and no build step: it runs by opening index.html.

The parts of a game a model gets wrong every time are the same ones: a loop tied to the screen's refresh rate, a held key
that skips the next screen, sound blocked until a click, nothing to touch on a phone. They are written once here and
tested (test_gnoc_game_20261228.py), so the work goes into the game itself.
"""
import re

KIT_MARK = "kit.js - small 2D game kit"

KIT_JS = r"""/* kit.js - small 2D game kit, no dependencies. Your game lives in game.js; you should not need to edit this file.

   Kit.run({
     title: 'Name', help: 'Arrows move, Space jumps',   // shown on the title screen
     width: 960, height: 540, background: '#10131f',    // the size you draw in; it is scaled to fit any screen
     keys: { dash: ['Space', 'KeyX'] },                 // extra named controls (KeyboardEvent.code names)
     touch: ['left', 'right', 'dash'],                  // on-screen buttons for phones
     start() {},          // a new run begins: reset everything here
     update(dt) {},       // game logic, always 1/120 s a step
     draw(g) {},          // the world, under the camera and the shake (g is the 2D canvas context)
     hud(g) {},           // on top, never shaken (optional; the score is shown without it)
     watch() { return { x: player.x, y: player.y }; }   // numbers a playtest can follow
   });

   Input     Kit.down('left')  held now        Kit.pressed('jump')  pressed just now, remembered for 0.12 s, true once
             left right up down jump action are ready made; Kit.pointer {x, y, down, pressed} is mouse or finger
   Run       Kit.score  Kit.best  Kit.time     Kit.end({ win: true, text: 'You made it' })
   Feel      Kit.shake(6)  Kit.stop(0.06)  Kit.flash('#fff')  Kit.burst(x, y, { color, count, speed, life, size })
             Kit.say('+10', x, y, color)  Kit.sfx('coin' | 'jump' | 'hit' | 'boom' | 'power' | 'blip' | 'shoot' | 'win' | 'lose')
             Kit.music([60, 63, 67, 70], { bpm: 100 })   Kit.tween(obj, { x: 5 }, 0.3, 'out')
   Maths     Kit.clamp lerp approach rnd(a, b) pick(list) dist(a, b) hit(a, b) hitCircle(a, b)
   World     Kit.move(body, solids, dt)  moves {x, y, w, h, vx, vy} against [{x, y, w, h}], sets body.onGround / .onWall
             Kit.camera {x, y, zoom}   Kit.follow(target, worldWidth, worldHeight, dt)
   Boxes are {x, y, w, h} from the top left; circles are {x, y, r} from the centre. */
(() => {
  'use strict';
  const STEP = 1 / 120;
  const Kit = { score: 0, best: 0, time: 0, state: 'title', pointer: { x: 0, y: 0, down: false, pressed: false },
                camera: { x: 0, y: 0, zoom: 1 }, muted: false };
  window.Kit = Kit;
  let cfg = {}, canvas, g, scale = 1, acc = 0, last = 0, frozen = 0, shake = 0, flash = null, sinceEnd = 0, ended = null,
    newBest = false, touchUsed = false, failed = null, pointerAt = -1, frames = 0, drawing = false, ownCamera = false;
  let bits = [], words = [], tweens = [];
  const calm = window.matchMedia && matchMedia('(prefers-reduced-motion: reduce)').matches;

  // ---------------------------------------------------------------- maths
  Kit.clamp = (v, a, b) => Math.max(a, Math.min(b, v));
  Kit.lerp = (a, b, t) => a + (b - a) * t;
  Kit.approach = (v, to, by) => (v < to ? Math.min(v + by, to) : Math.max(v - by, to));
  let seed = (Date.now() ^ 0x9e3779b9) >>> 0;
  Kit.seed = (n) => { seed = n >>> 0; };
  const random = () => {
    seed = (seed + 0x6d2b79f5) >>> 0;
    let t = seed;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  Kit.rnd = (a = 1, b) => (b === undefined ? random() * a : a + random() * (b - a));
  Kit.pick = (list) => list[Math.floor(random() * list.length)];
  Kit.dist = (a, b) => Math.hypot(a.x - b.x, a.y - b.y);
  Kit.hit = (a, b) => a.x < b.x + b.w && a.x + a.w > b.x && a.y < b.y + b.h && a.y + a.h > b.y;
  Kit.hitCircle = (a, b) => Kit.dist(a, b) < a.r + b.r;

  // ---------------------------------------------------------------- input
  const MAP = {
    left: ['ArrowLeft', 'KeyA'], right: ['ArrowRight', 'KeyD'], up: ['ArrowUp', 'KeyW'], down: ['ArrowDown', 'KeyS'],
    jump: ['Space', 'ArrowUp', 'KeyW'], action: ['Space', 'KeyX', 'KeyJ']
  };
  const held = {}, stamp = {};        // code -> true, action -> when it was pressed
  const buttons = [];                 // on-screen buttons: {name, on, el}
  const now = () => performance.now() / 1000;
  Kit.down = (name) => (MAP[name] || [name]).some((c) => held[c]) || buttons.some((b) => b.name === name && b.on);
  Kit.pressed = (name) => {
    if (stamp[name] !== undefined && now() - stamp[name] < 0.12) { delete stamp[name]; return true; }
    return false;
  };
  const press = (name) => { stamp[name] = now(); };
  const letGo = () => {
    for (const c in held) delete held[c];
    for (const s in stamp) delete stamp[s];
    for (const b of buttons) b.on = false;
    Kit.pointer.down = false;
  };
  addEventListener('keydown', (e) => {
    const used = Object.keys(MAP).filter((a) => MAP[a].includes(e.code));
    // Ctrl+R stays the browser's, unless the game uses Ctrl itself
    const mod = (on, code) => on && !Object.values(MAP).some((l) => l.includes(code + 'Left') || l.includes(code + 'Right'));
    if (e.metaKey || mod(e.ctrlKey, 'Control') || mod(e.altKey, 'Alt')) return;
    if (used.length || e.code === 'Enter') e.preventDefault();      // the page must not scroll under the game
    if (e.repeat) return;
    held[e.code] = true;
    wake();
    if (e.code === 'KeyM' && !used.length) return void Kit.mute(!Kit.muted);
    if (e.code === 'Escape' || (e.code === 'KeyP' && !used.length)) return void pause();
    if (Kit.state !== 'play') { if (used.length || e.code === 'Enter' || e.code === 'KeyR') go(); return; }
    used.forEach(press);
  });
  addEventListener('keyup', (e) => { delete held[e.code]; });
  addEventListener('blur', () => { letGo(); if (Kit.state === 'play') pause(); });
  document.addEventListener('visibilitychange', () => { if (document.hidden && Kit.state === 'play') pause(); });

  const place = (e) => {
    const r = canvas.getBoundingClientRect();
    Kit.pointer.x = ((e.clientX - r.left) / r.width) * cfg.width;
    Kit.pointer.y = ((e.clientY - r.top) / r.height) * cfg.height;
  };
  const listenPointer = () => {
    canvas.addEventListener('pointerdown', (e) => {
      e.preventDefault();
      wake();
      place(e);
      if (e.pointerType === 'touch' && !touchUsed) { touchUsed = true; layout(); }
      if (Kit.state !== 'play') return go();
      Kit.pointer.down = true;
      pointerAt = now();
    });
    addEventListener('pointermove', (e) => { if (!(e.target.closest && e.target.closest('.kit-pad'))) place(e); });
    const up = (e) => { if (!(e.target.closest && e.target.closest('.kit-pad'))) Kit.pointer.down = false; };
    addEventListener('pointerup', up);
    addEventListener('pointercancel', up);
    canvas.addEventListener('contextmenu', (e) => e.preventDefault());
  };
  // The buttons for phones: below the picture when the phone is upright, over its corners when it lies flat.
  const ARROW = { left: '◀', right: '▶', up: '▲', down: '▼' };
  const makePads = () => {
    const names = cfg.touch || [];
    if (!names.length) return;
    const css = document.createElement('style');
    css.textContent = `.kit-pad{position:fixed;bottom:max(18px,env(safe-area-inset-bottom));display:none;gap:10px;touch-action:none}
      .kit-on .kit-pad{display:grid}.kit-pad.l{left:max(14px,env(safe-area-inset-left))}.kit-pad.r{right:max(14px,env(safe-area-inset-right));grid-auto-flow:column;direction:rtl}
      .kit-pad button{width:62px;height:62px;border:0;border-radius:50%;font:700 16px system-ui,sans-serif;color:#10131f;background:#fff;opacity:.35;touch-action:none;padding:0}
      .kit-pad button.on{opacity:.75}`;
    document.head.append(css);
    const cross = names.includes('up') || names.includes('down');
    const cell = cross ? { up: '1/2', left: '2/1', right: '2/3', down: '3/2' } : { left: '1/1', right: '1/2' };
    for (const side of ['l', 'r']) {
      const box = document.createElement('div');
      box.className = 'kit-pad ' + side;
      for (const name of names.filter((n) => (side === 'l') === (n in ARROW))) {
        const el = document.createElement('button'), b = { name, on: false, el };
        el.textContent = ARROW[name] || name;
        el.setAttribute('aria-label', name);
        el.tabIndex = -1;
        if (cell[name]) el.style.gridArea = cell[name];
        el.addEventListener('pointerdown', (e) => { e.preventDefault(); wake(); if (el.setPointerCapture) el.setPointerCapture(e.pointerId); b.on = true; press(name); });
        for (const t of ['pointerup', 'pointercancel', 'lostpointercapture']) el.addEventListener(t, () => { b.on = false; });
        el.addEventListener('contextmenu', (e) => e.preventDefault());
        buttons.push(b);
        box.append(el);
      }
      document.body.append(box);
    }
  };
  let padWas = [];
  const pad = () => {
    const p = navigator.getGamepads && [...navigator.getGamepads()].find(Boolean);
    if (!p) return;
    const on = (i) => !!(p.buttons[i] && p.buttons[i].pressed);
    const is = { left: on(14) || p.axes[0] < -0.4, right: on(15) || p.axes[0] > 0.4, up: on(12) || p.axes[1] < -0.4,
                 down: on(13) || p.axes[1] > 0.4, jump: on(0), action: on(0) || on(2) };
    (cfg.touch || []).filter((n) => !(n in is)).forEach((n, i) => { is[n] = on([0, 2, 1, 3][i % 4]); });
    for (const n in is) {
      const code = 'pad:' + n;
      MAP[n] = MAP[n] || [];
      if (!MAP[n].includes(code)) MAP[n].push(code);
      if (is[n] && !padWas[n]) { if (Kit.state === 'play') press(n); else if (n === 'jump' || n === 'action') go(); }
      if (is[n]) held[code] = true; else delete held[code];
    }
    padWas = is;
  };

  // ---------------------------------------------------------------- sound: made here, no files
  let audio = null, out = null, tune = null;
  const wake = () => {        // a browser allows sound only after a key or a tap
    try {
      if (!audio) {
        audio = new (window.AudioContext || window.webkitAudioContext)();
        out = audio.createGain();
        out.gain.value = Kit.muted ? 0 : 0.5;
        out.connect(audio.destination);
      }
      if (audio.state === 'suspended') audio.resume();
    } catch (e) { audio = null; }
  };
  Kit.mute = (yes) => { Kit.muted = yes; if (out) out.gain.value = yes ? 0 : 0.5; save('muted', yes ? 1 : 0); };
  const SOUNDS = {      // wave, from Hz, to Hz, seconds, volume
    coin: [['square', 880, 1320, 0.09, 0.22], ['square', 1320, 1760, 0.12, 0.18, 0.07]], jump: [['square', 220, 520, 0.14, 0.2]],
    hit: [['noise', 900, 200, 0.12, 0.5], ['square', 200, 80, 0.12, 0.3]], boom: [['noise', 700, 60, 0.5, 0.8]],
    power: [['triangle', 330, 990, 0.35, 0.4]], blip: [['square', 520, 520, 0.04, 0.12]],
    shoot: [['sawtooth', 900, 180, 0.1, 0.16]],
    win: [['triangle', 523, 523, 0.14, 0.4], ['triangle', 659, 659, 0.14, 0.4, 0.13], ['triangle', 784, 1046, 0.4, 0.4, 0.26]],
    lose: [['sawtooth', 330, 90, 0.6, 0.25]]
  };
  const tone = (wave, from, to, secs, vol, at) => {
    const t = at, gain = audio.createGain();
    gain.gain.setValueAtTime(vol, t);
    gain.gain.exponentialRampToValueAtTime(0.0008, t + secs);
    gain.connect(out);
    let src;
    if (wave === 'noise') {
      src = audio.createBufferSource();
      src.buffer = audio.createBuffer(1, Math.max(1, Math.ceil(audio.sampleRate * secs)), audio.sampleRate);
      const d = src.buffer.getChannelData(0);
      for (let i = 0; i < d.length; i++) d[i] = Math.random() * 2 - 1;
      const f = audio.createBiquadFilter();
      f.type = 'lowpass';
      f.frequency.setValueAtTime(from, t);
      f.frequency.exponentialRampToValueAtTime(Math.max(20, to), t + secs);
      src.connect(f).connect(gain);
    } else {
      src = audio.createOscillator();
      src.type = wave;
      src.frequency.setValueAtTime(from, t);
      src.frequency.exponentialRampToValueAtTime(Math.max(20, to), t + secs);
      src.connect(gain);
    }
    src.start(t);
    src.stop(t + secs + 0.02);
  };
  Kit.sfx = (name, pitch = 1) => {
    if (!audio || Kit.muted) return;
    const vary = pitch * (0.95 + Math.random() * 0.1);      // the same sound twice in a row grates
    for (const [w, a, b, s, v, wait = 0] of SOUNDS[name] || SOUNDS.blip) tone(w, a * vary, b * vary, s, v, audio.currentTime + wait);
  };
  Kit.music = (notes, o = {}) => { tune = notes && notes.length ? { notes, gap: 60 / (o.bpm || 110) / 2, wave: o.wave || 'triangle', vol: o.volume || 0.1, i: 0, next: 0 } : null; };
  const playTune = () => {
    if (!tune || !audio || Kit.muted || Kit.state !== 'play') return;
    if (tune.next < audio.currentTime) tune.next = audio.currentTime + 0.05;
    while (tune.next < audio.currentTime + 0.15) {
      const n = tune.notes[tune.i++ % tune.notes.length];
      if (n) { const f = 440 * 2 ** ((n - 69) / 12); tone(tune.wave, f, f, tune.gap * 1.6, tune.vol, tune.next); }
      tune.next += tune.gap;
    }
  };

  // ---------------------------------------------------------------- feel
  Kit.shake = (n = 6) => { shake = Math.max(shake, n); };
  Kit.stop = (secs = 0.05) => { frozen = Math.max(frozen, secs); };
  Kit.flash = (color = '#fff', secs = 0.12) => { flash = { color, t: secs, of: secs }; };
  Kit.burst = (x, y, o = {}) => {
    const n = o.count || 14;
    for (let i = 0; i < n && bits.length < 600; i++) {
      const a = Math.random() * Math.PI * 2, v = (o.speed || 180) * (0.3 + Math.random() * 0.7), life = (o.life || 0.5) * (0.6 + Math.random() * 0.6);
      bits.push({ x, y, vx: Math.cos(a) * v, vy: Math.sin(a) * v, t: life, of: life, size: o.size || 5, color: o.color || '#fff', gravity: o.gravity || 0 });
    }
  };
  Kit.say = (text, x, y, color = '#fff') => { words.push({ text, x, y, color, t: 0.8 }); };
  const EASE = { linear: (t) => t, out: (t) => 1 - (1 - t) ** 3, in: (t) => t ** 3, inout: (t) => (t < 0.5 ? 4 * t ** 3 : 1 - (-2 * t + 2) ** 3 / 2),
                 back: (t) => 1 + 2.7 * (t - 1) ** 3 + 1.7 * (t - 1) ** 2 };
  Kit.tween = (obj, to, secs = 0.3, ease = 'out', done) => {
    const from = {};
    for (const k in to) from[k] = obj[k];
    tweens.push({ obj, from, to, t: 0, secs, ease: EASE[ease] || EASE.out, done });
  };
  const age = (dt) => {
    shake = Kit.approach(shake, 0, dt * 40);
    if (flash && (flash.t -= dt) <= 0) flash = null;
    for (const b of bits) { b.t -= dt; b.vy += b.gravity * dt; b.vx *= 1 - 2 * dt; b.vy *= 1 - 2 * dt; b.x += b.vx * dt; b.y += b.vy * dt; }
    bits = bits.filter((b) => b.t > 0);
    for (const w of words) { w.t -= dt; w.y -= 40 * dt; }
    words = words.filter((w) => w.t > 0);
    const live = tweens;
    tweens = [];
    for (const w of live) {
      w.t = Math.min(w.secs, w.t + dt);
      const k = w.ease(w.t / w.secs);
      for (const p in w.to) w.obj[p] = Kit.lerp(w.from[p], w.to[p], k);
      if (w.t < w.secs) tweens.push(w); else if (w.done) w.done();
    }
  };

  // ---------------------------------------------------------------- world
  Kit.move = (b, solids, dt) => {
    b.onGround = b.onWall = false;
    // something that moved into the body (a lift, a closing door) pushes it out the short way first
    for (const s of solids) if (Kit.hit(b, s)) {
      const l = b.x + b.w - s.x, r = s.x + s.w - b.x, t = b.y + b.h - s.y, d = s.y + s.h - b.y;
      if (Math.min(t, d) <= Math.min(l, r)) { if (t <= d) { b.y = s.y - b.h; b.onGround = true; if (b.vy > 0) b.vy = 0; } else { b.y = s.y + s.h; if (b.vy < 0) b.vy = 0; } }
      else { b.x = l <= r ? s.x - b.w : s.x + s.w; b.onWall = true; }
    }
    // short hops, so a fast body never jumps through a thin wall
    const hops = Math.max(1, Math.ceil(Math.max(Math.abs(b.vx), Math.abs(b.vy)) * dt / Math.max(1, Math.min(b.w, b.h) / 2)));
    for (let i = 0; i < hops; i++) {
      b.x += (b.vx * dt) / hops;
      for (const s of solids) if (Kit.hit(b, s)) { b.x = b.vx > 0 ? s.x - b.w : s.x + s.w; b.vx = 0; b.onWall = true; }
      b.y += (b.vy * dt) / hops;
      for (const s of solids) if (Kit.hit(b, s)) { if (b.vy > 0) { b.y = s.y - b.h; b.onGround = true; } else b.y = s.y + s.h; b.vy = 0; }
    }
  };
  Kit.follow = (t, ww, wh, dt) => {
    const c = Kit.camera, vw = cfg.width / c.zoom, vh = cfg.height / c.zoom, k = 1 - Math.exp(-8 * dt);
    c.x = Kit.lerp(c.x, Kit.clamp(t.x + (t.w || 0) / 2 - vw / 2, 0, Math.max(0, ww - vw)), k);
    c.y = Kit.lerp(c.y, Kit.clamp(t.y + (t.h || 0) / 2 - vh / 2, 0, Math.max(0, wh - vh)), k);
  };

  // ---------------------------------------------------------------- screens
  const store = () => 'kit:' + (cfg.id || cfg.title || location.pathname) + ':';
  const save = (k, v) => { try { localStorage.setItem(store() + k, String(v)); } catch (e) { /* private window */ } };
  const load = (k) => { try { return Number(localStorage.getItem(store() + k)) || 0; } catch (e) { return 0; } };
  const go = () => {
    if (Kit.state === 'pause') { letGo(); Kit.state = 'play'; return; }
    if (Kit.state === 'over' && sinceEnd < 0.5) return;       // a key still held from play must not skip the result
    bits = []; words = []; tweens = []; shake = 0; frozen = 0; flash = null; ended = null; newBest = false;
    failed = null;
    Kit.score = 0;
    Kit.time = 0;
    Kit.camera.x = Kit.camera.y = 0;
    for (const s in stamp) delete stamp[s];
    Kit.pointer.down = false;
    Kit.state = 'play';
    guard(() => cfg.start && cfg.start());
  };
  const pause = () => { if (Kit.state === 'play') Kit.state = 'pause'; else if (Kit.state === 'pause') go(); };
  Kit.end = (o = {}) => {
    if (Kit.state !== 'play') return;
    Kit.state = 'over';
    ended = { win: !!o.win, text: o.text || '' };
    sinceEnd = 0;
    newBest = Kit.score > Kit.best;
    if (newBest) { Kit.best = Kit.score; save('best', Kit.best); }
    Kit.sfx(o.win ? 'win' : 'lose');
  };
  const guard = (fn) => {       // an error stops the game and shows itself; it is never a silent freeze
    try { fn(); } catch (e) { if (!failed) { failed = e; Kit.state = 'error'; console.error(e); } }
  };

  Kit.text = (s, x, y, size = 24, color = '#fff', align = 'left', weight = 600) => {
    g.font = `${weight} ${size}px ${cfg.font || 'system-ui, sans-serif'}`;
    g.textAlign = align;
    g.textBaseline = 'middle';
    g.fillStyle = color;
    g.fillText(s, x, y);
  };
  const wrap = (s, size, wide) => {
    g.font = `500 ${size}px ${cfg.font || 'system-ui, sans-serif'}`;
    const lines = [];
    for (const word of String(s).split(' ')) {
      const l = lines.length ? lines[lines.length - 1] + ' ' + word : word;
      if (lines.length && g.measureText(l).width <= wide) lines[lines.length - 1] = l; else lines.push(word);
    }
    return lines;
  };
  const screen = (big, small, tip) => {
    const w = cfg.width, h = cfg.height, u = Math.min(w, h * 1.4) / 100, accent = cfg.accent || '#ffd166';
    g.fillStyle = 'rgba(5, 7, 15, 0.62)';
    g.fillRect(0, 0, w, h);
    let size = 9 * u;
    g.font = `800 ${size}px ${cfg.font || 'system-ui, sans-serif'}`;
    size *= Math.min(1, (w * 0.9) / g.measureText(big).width);
    Kit.text(big, w / 2, h * 0.34, size, accent, 'center', 800);
    const lines = small.flatMap((s) => (s ? wrap(s, 3.6 * u, w * 0.8) : []));
    lines.forEach((s, i) => Kit.text(s, w / 2, h * 0.5 + i * 5 * u, 3.6 * u, '#e8ecf8', 'center', 500));
    if (calm || Math.floor(now() * 1.6) % 2 === 0) Kit.text(tip, w / 2, Math.max(h * 0.8, h * 0.5 + lines.length * 5 * u + 3 * u), 3.6 * u, '#fff', 'center', 700);
  };
  const how = (word) => (touchUsed ? 'Tap ' : 'Press Enter or click ') + word;

  const layout = () => {
    const ww = innerWidth, wh = innerHeight, k = Math.min(ww / cfg.width, wh / cfg.height), dpr = Math.min(window.devicePixelRatio || 1, 3);
    canvas.style.width = Math.floor(cfg.width * k) + 'px';
    canvas.style.height = Math.floor(cfg.height * k) + 'px';
    canvas.width = Math.max(1, Math.round(cfg.width * k * dpr));
    canvas.height = Math.max(1, Math.round(cfg.height * k * dpr));
    scale = canvas.width / cfg.width;
    // upright phone: the picture moves up, so the buttons have the space under it
    const room = wh - cfg.height * k;
    canvas.style.marginBottom = touchUsed && buttons.length && room > 200 ? Math.round(room * 0.5) + 'px' : '0';
  };

  const draw = () => {
    g.setTransform(scale, 0, 0, scale, 0, 0);
    g.globalAlpha = 1;
    g.imageSmoothingEnabled = !cfg.pixel;
    g.fillStyle = cfg.background || '#10131f';
    g.fillRect(0, 0, cfg.width, cfg.height);
    if (Kit.state !== 'title' || cfg.drawTitle) {
      g.save();
      if (shake > 0 && !calm) g.translate((Math.random() - 0.5) * shake * 2, (Math.random() - 0.5) * shake * 2);
      g.scale(Kit.camera.zoom, Kit.camera.zoom);
      g.translate(-Kit.camera.x, -Kit.camera.y);
      g.save();
      drawing = true;
      if (Kit.state === 'title') guard(() => cfg.drawTitle(g)); else guard(() => cfg.draw && cfg.draw(g));
      drawing = false;
      g.restore();
      for (const b of bits) { g.globalAlpha = Kit.clamp(b.t / b.of, 0, 1); g.fillStyle = b.color; g.fillRect(b.x - b.size / 2, b.y - b.size / 2, b.size, b.size); }
      for (const w of words) { g.globalAlpha = Kit.clamp(w.t * 2, 0, 1); Kit.text(w.text, w.x, w.y, cfg.height * 0.04, w.color, 'center', 800); }
      g.globalAlpha = 1;
      g.restore();
      if (flash) { g.globalAlpha = (calm ? 0.25 : 0.6) * (flash.t / flash.of); g.fillStyle = flash.color; g.fillRect(0, 0, cfg.width, cfg.height); g.globalAlpha = 1; }
      if (Kit.state !== 'title') {
        g.save();
        if (cfg.hud) guard(() => cfg.hud(g)); else Kit.text(String(Kit.score), cfg.width / 2, cfg.height * 0.07, cfg.height * 0.06, '#fff', 'center', 800);
        g.restore();
      }
    }
    if (Kit.state === 'title') screen(cfg.title || 'Game', [cfg.help || '', Kit.best ? 'Best: ' + Kit.best : ''], how('to play'));
    if (Kit.state === 'pause') screen('Paused', ['M: sound ' + (Kit.muted ? 'off' : 'on')], how('to go on'));
    if (Kit.state === 'over') screen(ended.win ? cfg.winText || 'You win!' : cfg.loseText || 'Game over', [ended.text, `Score ${Kit.score}   ` + (newBest ? 'New best!' : 'Best ' + Kit.best)], how('to play again'));
    if (Kit.state === 'error') { g.fillStyle = '#300'; g.fillRect(0, 0, cfg.width, cfg.height); wrap('The game stopped: ' + failed, 20, cfg.width - 60).forEach((l, i) => Kit.text(l, 30, 50 + i * 28, 20, '#fcc')); }
  };

  const frame = (ms) => {
    requestAnimationFrame(frame);
    const t = ms / 1000;
    let dt = Math.min(0.1, Math.max(0, t - last));      // after a hitch the game goes on, it does not leap
    last = t;
    frames++;
    pad();
    if (Kit.state === 'over') { sinceEnd += dt; age(dt); }
    if (Kit.state === 'play') {
      playTune();
      if (frozen > 0) { const s = Math.min(frozen, dt); frozen -= s; dt -= s; }
      acc += dt;
      while (acc >= STEP && Kit.state === 'play') {
        acc -= STEP;
        Kit.time += STEP;
        Kit.pointer.pressed = pointerAt >= 0;
        pointerAt = -1;
        guard(() => cfg.update && cfg.update(STEP));
        age(STEP);
        if (frozen > 0) { acc = 0; break; }
      }
    }
    draw();
    document.body.classList.toggle('kit-on', touchUsed && Kit.state === 'play');
    for (const b of buttons) b.el.classList.toggle('on', b.on);
  };

  Kit.run = (c) => {
    cfg = Object.assign({ width: 960, height: 540 }, c);
    for (const a in cfg.keys || {}) MAP[a] = [].concat(cfg.keys[a]);
    document.documentElement.style.cssText += 'height:100%;overflow:hidden';
    document.body.style.cssText += ';margin:0;height:100%;overflow:hidden;display:grid;place-items:center;background:' + (cfg.border || '#05070f') + ';touch-action:none;user-select:none;-webkit-user-select:none';
    canvas = document.querySelector('canvas') || document.body.appendChild(document.createElement('canvas'));
    canvas.style.touchAction = 'none';
    canvas.setAttribute('role', 'img');
    canvas.setAttribute('aria-label', (cfg.title || 'Game') + '. ' + (cfg.help || ''));
    g = canvas.getContext('2d');
    const shift = g.translate.bind(g);      // a game that scrolls its own picture is not judged by the kit's camera
    g.translate = (x, y) => { if (drawing && (x < -1 || y < -1)) ownCamera = true; shift(x, y); };
    Kit.canvas = canvas;
    Kit.width = cfg.width;
    Kit.height = cfg.height;
    Kit.best = load('best');
    Kit.muted = !!load('muted');
    makePads();
    layout();
    addEventListener('resize', layout);
    listenPointer();
    requestAnimationFrame((ms) => { last = ms / 1000; requestAnimationFrame(frame); });
  };

  // what a playtest reads (gnoc: game action=playtest)
  const seen = { all: 0, out: 0, at: '', score: '', broke: '' };
  const snapshot = () => {
    let live = {};
    const c = Kit.camera;
    if (Kit.state !== 'title' && Kit.state !== 'error' && cfg.watch) try { live = cfg.watch() || {}; } catch (e) { seen.broke = String(e); }
    if (Kit.state === 'play' && Number.isFinite(live.x) && Number.isFinite(live.y)) {
      seen.all++;
      const x = live.x - c.x, y = live.y - c.y;
      if (x < -20 || y < -20 || x > cfg.width / c.zoom + 20 || y > cfg.height / c.zoom + 20) {
        seen.out++;
        seen.at = `x ${Math.round(live.x)}, y ${Math.round(live.y)}`;
      }
    }
    if (Number.isFinite(live.score) && Math.abs(live.score - Kit.score) >= 1) seen.score = `${live.score}, but Kit.score is ${Kit.score}`;
    // the state and the clock are the kit's: a watch() with a `state` of its own hid that the game had started
    return Object.assign({ score: Kit.score }, live, { state: Kit.state, time: Math.round(Kit.time * 100) / 100 });
  };
  const faults = () => [
    seen.broke && `watch() throws: ${seen.broke}`,
    seen.out > 2 && !ownCamera && seen.out * 3 > seen.all && `the player is outside the picture (${seen.at}; it shows ${cfg.width} x ${cfg.height}): fit the level into it, or follow the player with Kit.follow`,
    seen.score && `the game keeps its own score (${seen.score}): count in Kit.score, which the end screen and the best score use`
  ].filter(Boolean);
  window.__game = { snapshot, faults, controls: () => ({ touch: cfg.touch || [], keys: cfg.keys || {} }) };
})();
"""

GAME_JS = r"""// A small working game to start from: replace it with yours. Fly, take the gems before the timer of the combo runs out,
// dash through the hunters. What it shows: weight in the movement, a risk worth taking, a slow rise in difficulty, and an
// answer (sound, sparks, shake) to everything the player does.
const W = 960, H = 540;
const TUNE = { accel: 2600, drag: 5, top: 380, dash: 900, dashTime: 0.14, dashWait: 0.8, hunter: 95, spawn: 3.2, combo: 2.2 };
let ship, gem, hunters, combo, comboLeft, nextHunter;

function newGem() {
  do gem = { x: Kit.rnd(60, W - 60), y: Kit.rnd(80, H - 60), r: 11, born: Kit.time }; while (Kit.dist(gem, ship) < 180);
}

function newHunter() {        // from an edge, never on top of the player
  const side = Kit.pick([0, 1, 2, 3]);
  hunters.push({ x: side < 2 ? side * W : Kit.rnd(W), y: side < 2 ? Kit.rnd(H) : (side - 2) * H, vx: 0, vy: 0, r: 14, wait: 0.7 });
}

Kit.run({
  title: 'Gem Dash',
  help: 'Arrows or WASD fly. Space dashes, and a dash breaks hunters. Quick gems build a combo.',
  width: W, height: H, background: '#0d1021', accent: '#7df9c5',
  keys: { dash: ['Space', 'KeyX'] },
  touch: ['left', 'right', 'up', 'down', 'dash'],

  start() {
    ship = { x: W / 2, y: H / 2, vx: 0, vy: 0, r: 13, dash: 0, wait: 0, trail: [] };
    hunters = [];
    combo = 0;
    comboLeft = 0;
    nextHunter = 1.5;
    newGem();
    Kit.music([57, 0, 60, 64, 57, 0, 62, 60, 55, 0, 59, 62, 55, 0, 60, 59], { bpm: 104 });
  },

  update(dt) {
    let ax = Kit.down('right') - Kit.down('left'), ay = Kit.down('down') - Kit.down('up');
    const len = Math.hypot(ax, ay) || 1;
    ship.wait -= dt;
    if (ship.dash > 0) ship.dash -= dt;
    else {
      ship.vx += (ax / len) * TUNE.accel * dt;
      ship.vy += (ay / len) * TUNE.accel * dt;
      ship.vx *= Math.exp(-TUNE.drag * dt);
      ship.vy *= Math.exp(-TUNE.drag * dt);
      const v = Math.hypot(ship.vx, ship.vy);
      if (v > TUNE.top) { ship.vx *= TUNE.top / v; ship.vy *= TUNE.top / v; }
      if (ship.wait <= 0 && (ax || ay) && Kit.pressed('dash')) {
        ship.dash = TUNE.dashTime;
        ship.wait = TUNE.dashWait;
        ship.vx = (ax / len) * TUNE.dash;
        ship.vy = (ay / len) * TUNE.dash;
        Kit.sfx('shoot');
      }
    }
    ship.x = Kit.clamp(ship.x + ship.vx * dt, ship.r, W - ship.r);
    ship.y = Kit.clamp(ship.y + ship.vy * dt, ship.r, H - ship.r);
    ship.trail.push({ x: ship.x, y: ship.y });
    if (ship.trail.length > 26) ship.trail.shift();

    comboLeft -= dt;
    if (comboLeft <= 0) combo = 0;
    if (Kit.hitCircle(ship, { x: gem.x, y: gem.y, r: gem.r + 8 })) {      // a little generous: near enough feels fair
      combo++;
      comboLeft = TUNE.combo;
      Kit.score += 10 * combo;
      Kit.say('+' + 10 * combo, gem.x, gem.y - 14, '#7df9c5');
      Kit.burst(gem.x, gem.y, { color: '#7df9c5' });
      Kit.sfx('coin', 1 + Math.min(combo, 10) * 0.06);
      newGem();
    }

    nextHunter -= dt;
    if (nextHunter <= 0) {
      newHunter();
      nextHunter = Math.max(0.7, TUNE.spawn - Kit.time * 0.03);
    }
    const speed = TUNE.hunter + Math.min(110, Kit.time * 1.6);
    for (const h of hunters) {
      h.wait -= dt;
      if (h.wait > 0) continue;
      const d = Kit.dist(h, ship) || 1;
      h.vx = Kit.approach(h.vx, ((ship.x - h.x) / d) * speed, 220 * dt);
      h.vy = Kit.approach(h.vy, ((ship.y - h.y) / d) * speed, 220 * dt);
      h.x += h.vx * dt;
      h.y += h.vy * dt;
      if (!Kit.hitCircle(ship, { x: h.x, y: h.y, r: h.r - 3 })) continue;
      if (ship.dash > 0) {
        h.dead = true;
        Kit.score += 25;
        Kit.say('+25', h.x, h.y, '#ff6b8b');
        Kit.burst(h.x, h.y, { color: '#ff6b8b', count: 22, speed: 260 });
        Kit.sfx('boom', 1.4);
        Kit.shake(7);
        Kit.stop(0.05);
        ship.wait = 0;                                                    // breaking one gives the dash back
      } else {
        Kit.burst(ship.x, ship.y, { color: '#fff', count: 40, speed: 340, life: 0.9 });
        Kit.shake(14);
        Kit.flash('#ff6b8b');
        Kit.end({ text: `You lasted ${Math.floor(Kit.time)} seconds` });
        return;
      }
    }
    hunters = hunters.filter((h) => !h.dead);
  },

  draw(g) {
    g.strokeStyle = 'rgba(125, 249, 197, 0.07)';
    g.lineWidth = 1;
    g.beginPath();
    for (let x = 0; x <= W; x += 48) { g.moveTo(x, 0); g.lineTo(x, H); }
    for (let y = 0; y <= H; y += 48) { g.moveTo(0, y); g.lineTo(W, y); }
    g.stroke();
    ship.trail.forEach((p, i) => {
      g.globalAlpha = (i / ship.trail.length) * (ship.dash > 0 ? 0.7 : 0.25);
      g.fillStyle = '#6ab8ff';
      g.beginPath(); g.arc(p.x, p.y, ship.r * (i / ship.trail.length), 0, 7); g.fill();
    });
    g.globalAlpha = 1;
    const pulse = 1 + Math.sin(Kit.time * 6) * 0.12;
    g.save();
    g.translate(gem.x, gem.y);
    g.rotate(Kit.time * 1.5);
    g.scale(pulse, pulse);
    g.fillStyle = '#7df9c5';
    g.fillRect(-gem.r * 0.75, -gem.r * 0.75, gem.r * 1.5, gem.r * 1.5);
    g.restore();
    for (const h of hunters) {
      g.globalAlpha = h.wait > 0 ? 0.35 : 1;                              // a hunter shows itself before it moves
      g.fillStyle = '#ff6b8b';
      const a = Math.atan2(ship.y - h.y, ship.x - h.x);
      g.beginPath();
      for (let i = 0; i < 3; i++) g.lineTo(h.x + Math.cos(a + i * 2.1) * h.r * (i ? 0.95 : 1.35), h.y + Math.sin(a + i * 2.1) * h.r * (i ? 0.95 : 1.35));
      g.fill();
    }
    g.globalAlpha = 1;
    if (Kit.state === 'over') return;
    g.fillStyle = ship.wait <= 0 ? '#fff' : '#8fa3c8';                    // white: the dash is ready
    g.beginPath(); g.arc(ship.x, ship.y, ship.r, 0, 7); g.fill();
  },

  hud(g) {
    Kit.text(String(Kit.score), 24, 34, 34, '#fff', 'left', 800);
    if (combo > 1) {
      Kit.text('x' + combo, W - 24, 34, 34, '#7df9c5', 'right', 800);
      g.fillStyle = '#7df9c5';
      g.fillRect(W - 124, 58, 100 * Kit.clamp(comboLeft / TUNE.combo, 0, 1), 5);
    }
  },

  watch() { return { x: ship.x, y: ship.y, dash: ship.dash > 0 ? 1 : 0, hunters: hunters.length }; }
});
"""

INDEX_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>{title}</title>
</head>
<body>
<canvas></canvas>
<script src="kit.js"></script>
<script src="game.js"></script>
</body>
</html>
"""


def is_starter(text):
    """Is this game.js still the starter as written, only the title aside?"""
    def bare(t):
        return re.sub(r"title: '[^'\n]*'", "", t.replace("\r\n", "\n")).strip()
    return bare(text) == bare(GAME_JS)
