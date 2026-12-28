#!/usr/bin/env python3
"""What the 2026-12-28 review of game building found: each game here was judged wrongly, or not judged at all."""
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gnoc_agent as G  # noqa: E402
import gnoc_game as P  # noqa: E402
import gnoc_game_kit as K  # noqa: E402
import gnoc_modes as M  # noqa: E402
import gnoc_newproject as N  # noqa: E402
import test_gnoc_game_20261228 as T  # noqa: E402

GAME = "let x, y; Kit.run({ title: 'T', %s start() { x = y = 200; }, update(dt) { x += (Kit.down('right') - Kit.down('left')) * %s * dt; }, " \
       "draw(g) { g.fillRect(x, y, 9, 9); }, watch() { return { x, y%s }; } });"


class Words(unittest.TestCase):
    def test_orders(self):
        for t in ("make a car racing game", "make a memory card game", "build a trivia game", "make a word game like wordle",
                  "make a snake clone", "make a 2048 clone", "make a snake game but don't make it too hard"):
            self.assertEqual((N.wants_new(t), M.detect(t)), ("game", "game"), t)
        for t in ("let's start a game", "start a game with me", "I want a game for my switch", "don't build the game yet"):
            self.assertEqual(N.wants_new(t), "", t)
        for t in ("build a script that scrapes steam game prices", "write an email about the game on Saturday",
                  "create a schedule for the kids' soccer games", "write code to parse game logs", "build a leaflet tilemap",
                  "make a model to predict NBA game scores"):
            self.assertNotEqual(M.detect(t), "game", t)
        for t in ("improve my football game", "add a message when the game ends"):
            self.assertEqual(M.detect(t), "game", t)

    def test_names_and_places(self):
        for t in ("a game where enemies called goblins chase you", "a game with a hero named Bob who jumps", "a game, name it yourself",
                  "a site, call it what you want"):
            self.assertEqual(N.given_name(t), "", t)
        self.assertEqual(N._where("make a snake game that works on desktop and mobile"), "")
        self.assertTrue(N._where("make a site on the desktop and name it foo").endswith("Desktop"))
        d = N.decide("make a game called Foo in ~/no-such-folder-here", HERE)
        self.assertEqual((d["name"], os.path.basename(os.path.dirname(d["path"]))), ("foo", "no-such-folder-here"))

    def test_keys(self):
        self.assertEqual(P.key_names("WASD Space"), ["KeyW", "KeyA", "KeyS", "KeyD", "Space"])
        for k in ("left/right", ["left", "right"], "Left+Right"):
            self.assertEqual(P.key_names(k), ["ArrowLeft", "ArrowRight"])
        self.assertEqual(P.key_names("Mouse, Banana"), [])

    def test_score_reset(self):
        self.assertFalse(P._not_reset(100, 20, 94.8))      # money that runs down
        self.assertFalse(P._not_reset(0, 50, 1))
        self.assertTrue(P._not_reset(0, 50, 50))
        self.assertFalse(P._not_reset(0, 0, 0))


class Files(unittest.TestCase):
    def setUp(self):
        self.d = os.path.realpath(tempfile.mkdtemp(prefix="gnoc-gameqa-"))
        self.addCleanup(shutil.rmtree, self.d, True)

    def put(self, **files):
        for f, t in files.items():
            p = os.path.join(self.d, *f.replace("__", ".").split("|"))
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w", encoding="utf-8") as fh:
                fh.write(t)

    def test_the_page_that_loads_the_script_and_no_business_page(self):
        self.put(**{"index.html": "<canvas id=bg></canvas><a onclick='go()'>Take your team to the next level</a>",
                    "snake.html": "<canvas></canvas><script src='snake.js'></script>",
                    "snake.js": "let score = 0; onkeydown = () => 1; document.addEventListener('keydown', f)"})
        self.assertEqual(P.page_for(self.d, ["snake.js"]), "snake.html")
        self.assertEqual(P.page_for(self.d, ["index.html"]), "")

    def test_bundle_keeps_defer_media_and_paths(self):
        self.put(**{"index.html": "<head><script defer src='g.js'></script><link rel='stylesheet' href='css/p.css' media='print'>"
                                  "</head><body><canvas></canvas></body>",
                    "g.js": "document.querySelector('canvas').getContext('2d')", "css|p.css": "canvas{background:url(../img/b.png)}",
                    "img|b.png": "x"})
        text, left = P.bundle(os.path.join(self.d, "index.html"))
        self.assertLess(text.index("<canvas>"), text.index("getContext"))
        self.assertIn('media=\'print\'', text)
        self.assertIn("url(img/b.png)", text)
        self.assertEqual(left, ["img/b.png"])


@unittest.skipUnless(T.BROWSER, "needs Playwright and its Chromium")
class Played(unittest.TestCase):
    play = T.Played.play

    def test_a_number_that_breaks(self):
        r = self.play({"game.js": GAME % ("", "undefined", "")}, "left")
        self.assertIn("x became NaN", "\n".join(r["bad"]))

    def test_the_kits_own_keys_and_a_state_in_watch(self):
        r = self.play({"game.js": GAME % ("", "200", ", state: 'idle'")}, "left m p esc", 1)
        self.assertEqual(r["bad"], [])

    def test_a_mistake_in_watch_is_named(self):
        r = self.play({"game.js": GAME % ("", "200", ", hp: playr.hp")}, "left", 1)
        self.assertIn("playr is not defined", "\n".join(r["bad"]))
        self.assertNotIn("did not start", "\n".join(r["bad"]))

    def test_a_frozen_game_is_reported_and_its_browser_ended(self):
        marks = []
        kill = getattr(P, "_kill_marked")
        with mock.patch.object(P, "FROZEN_S", 6), \
                mock.patch.object(P, "_kill_marked", lambda m: (marks.append(m), kill(m))):
            t0 = time.monotonic()
            r = self.play({"game.js": "Kit.run({ title: 'T', start() { let n = 0; while (n < 1) {} }, draw() {} });"})
        self.assertIn("the game froze", "\n".join(r["bad"]))
        self.assertLess(time.monotonic() - t0, 30)
        if marks and os.name != "nt":
            time.sleep(1)
            self.assertNotIn(marks[0], subprocess.run(["ps", "-axww", "-o", "args="], capture_output=True, text=True).stdout)


@unittest.skipUnless(T.L.find_browser(), "no Chrome, Edge or Chromium here")
class PlayedPlain(Played):
    play = T.PlayedPlain.play


class Turn(__import__("test_gnoc_newproject_20261227").Turn):
    def repo(self):
        d = os.path.join(self.home, "frogs")
        os.makedirs(d)
        for f, t in {"kit.js": K.KIT_JS, "game.js": K.GAME_JS, "index.html": K.INDEX_HTML}.items():
            with open(os.path.join(d, f), "w", encoding="utf-8") as fh:
                fh.write(t)
        subprocess.run(["git", "init", "-q", d], check=True, capture_output=True)
        return d

    def test_game_changed_by_a_patch_is_played(self):
        d, seen = self.repo(), []
        n = K.GAME_JS.split("\n").index("  title: 'Gem Dash',") + 1
        patch = f"--- a/game.js\n+++ b/game.js\n@@ -{n},1 +{n},1 @@\n-  title: 'Gem Dash',\n+  title: 'Gem Dush',\n"
        with mock.patch.object(P, "playtest", lambda url, *a, **k: seen.append(url) or {"bad": [], "warn": [], "good": [], "shots": []}):
            self.turn("rename the game title in game.js to Gem Dush", d,
                      [self.call("apply_patch", patch=patch), {"role": "assistant", "content": "Renamed it."}])
        self.assertEqual(len(seen), 1)

    def test_game_left_broken_is_said_in_the_answer(self):
        bad = {"bad": ["error: boom (game.js:3)"], "warn": [], "good": [], "shots": []}
        with mock.patch.object(P, "playtest", lambda *a, **k: bad):
            a = self.turn("make the ship faster in game.js", self.repo(), [
                self.call("read_file", path="game.js"), self.call("edit_file", path="game.js", old="top: 380", new="top: 480"),
                {"role": "assistant", "content": "The ship is faster now."},
                {"role": "assistant", "content": "The ship is faster now and the game works."}])
        self.assertIn("still wrong: error: boom", a.s["history"][-1]["content"])


for _n in [n for n in dir(Turn) if n.startswith("test_") and "game" not in n]:
    setattr(Turn, _n, None)
assert G

if __name__ == "__main__":
    unittest.main()
