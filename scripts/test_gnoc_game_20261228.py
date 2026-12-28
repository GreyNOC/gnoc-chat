#!/usr/bin/env python3
"""Building games (the user, 2026-12-28: "make the game design better and improve our overall gaming coding and game
building in gnoc chat, gnoc code"): when a message is about a game, what the starter does, and that the playtest finds
what a player would. The browser tests play for real and are skipped where Playwright is missing.

    python3 -m unittest test_gnoc_game_20261228
"""
import os
import re
import shutil
import sys
import tempfile
import types
import unittest
import urllib.error
import urllib.request
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import gnoc_agent as G  # noqa: E402
import gnoc_game_plain as L  # noqa: E402
import gnoc_game as P  # noqa: E402
import gnoc_game_kit as K  # noqa: E402
import gnoc_modes as M  # noqa: E402
import gnoc_newproject as N  # noqa: E402

try:
    from playwright.sync_api import sync_playwright
    with sync_playwright() as _p:
        BROWSER = os.path.exists(_p.chromium.executable_path)
except Exception:  # noqa: BLE001
    BROWSER = False


def read(*parts):
    with open(os.path.join(*parts), encoding="utf-8") as fh:
        return fh.read()


class Words(unittest.TestCase):
    def test_a_new_game_gets_a_repo(self):
        for t in ("make me a game", "build a space shooter", "make a snake game in python", "can you code tetris",
                  "i want a tower defense game", "make a card game for the browser", "build me a 3d racing game"):
            self.assertEqual((N.wants_new(t), M.detect(t)), ("game", "game"), t)

    def test_these_are_not_a_new_game(self):
        for t in ("make up a drinking game", "make a board game for my kids", "build a game to play in the car",
                  "how do I make a game?", "fix the jump in my game", "play a game with me", "recommend a game",
                  "create a game plan for monday", "don't make a game yet", "make a poster for the game"):
            self.assertEqual(N.wants_new(t), "", t)

    def test_work_on_an_existing_game_reads_as_game_work(self):
        for t in ("fix the jump in my game", "make the game harder", "add a boss to the game",
                  "tune the coyote time in player.gd", "the hitbox feels unfair"):
            self.assertEqual(M.detect(t), "game", t)
        for t in ("make a poster for the game", "my game account was hacked", "explain game theory", "hunt xbox",
                  "make a game website", "make a board game for my kids"):
            self.assertNotEqual(M.detect(t), "game", t)

    def test_the_lead_is_told_about_the_kit_and_a_website_is_not(self):
        with tempfile.TemporaryDirectory() as top:
            d = os.path.join(top, "projects")
            os.makedirs(d)
            g, w = N.decide("make a game about frogs", d), N.decide("make a website about frogs", d)
        self.assertEqual((g["kind"], g["name"], w["kind"], w["name"]), ("game", "frogs-game", "website", "frogs-site"))
        self.assertIn("build the game", N.hint(g))
        self.assertIn("game(action=", N.hint(g))
        self.assertNotIn("game(action=", N.hint(w))
        self.assertIn("the game has no repo yet", N.hold(g, "game", {"action": "start"}))
        self.assertEqual(N.hold(g, "game", {"action": "playtest"}), "")

    def test_a_game_turn_keeps_its_tools_on_a_small_budget(self):
        core = G._turn_core("make me a game about frogs")
        for t in ("game", "new_project", "write_file", "edit_file"):
            self.assertIn(t, core)
        self.assertIn("MODE: GAME BUILDING", M.block("game"))


class Gates(unittest.TestCase):
    def setUp(self):
        self.old = G.root()
        self.d = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        from gnoc_core.state import STATE
        self.addCleanup(STATE.active_root.__setitem__, 0, STATE.active_root[0])
        STATE.active_root[0] = self.d
        self.ctx = types.SimpleNamespace(s={}, auto=False, program=None)

    def test_writing_asks_and_playing_does_not(self):
        rule = G.TOOLS["game"][2]
        self.assertTrue(rule({"action": "start"}) and rule({"action": "bundle"}))
        self.assertTrue(rule({"action": "playtest", "url": "http://localhost:3000"}))
        self.assertFalse(rule({"action": "playtest"}))

    def test_start_never_replaces_his_files(self):
        with open(os.path.join(self.d, "game.js"), "w") as f:
            f.write("their()")
        out = P.t_game(self.ctx, "start")
        self.assertIn("game.js", out.split("Left alone")[1])
        self.assertEqual(read(self.d, "game.js"), "their()")
        self.assertTrue(os.path.isfile(os.path.join(self.d, "kit.js")))

    def test_start_replaces_the_scaffolds_empty_page(self):
        import gnoc_ws
        with open(os.path.join(self.d, "index.html"), "w") as f:
            f.write(gnoc_ws._INDEX_HTML.format(name=os.path.basename(self.d)))
        P.t_game(self.ctx, "start")
        self.assertIn("kit.js", read(self.d, "index.html"))

    def test_a_deny_rule_is_respected(self):
        import gnoc_perms
        with mock.patch.object(gnoc_perms, "denied",
                               lambda n, a, r=None: "edit(*.js)" if a["path"].endswith(".js") else None):
            P.t_game(self.ctx, "start")
        self.assertFalse(os.path.exists(os.path.join(self.d, "kit.js")))

    def test_only_this_project_and_this_machine(self):
        self.assertIn("refused", P.t_game(self.ctx, "playtest", path="/etc/hosts"))
        self.assertIn("refused", P.t_game(self.ctx, "playtest", url="https://outside.invalid/"))
        self.assertIn("refused", P.t_game(self.ctx, "playtest", url="http://localhost@outside.invalid/"))
        self.assertIn("no page to open", P.t_game(self.ctx, "playtest"))

    def test_the_server_gives_no_dot_files_and_nothing_outside(self):
        os.makedirs(os.path.join(self.d, ".git"))
        for f in (".env", ".git/config", "ok.txt"):
            open(os.path.join(self.d, f), "w").close()
        os.symlink("/etc/hostname", os.path.join(self.d, "out.txt"))
        with P.served(self.d) as base:
            with urllib.request.urlopen(base + "/ok.txt") as r:
                self.assertEqual(r.status, 200)
            for f in (".env", ".git/config", "out.txt", "%2e%2e/%2e%2e/etc/hostname"):
                with self.assertRaises(urllib.error.HTTPError, msg=f) as e:
                    urllib.request.urlopen(f"{base}/{f}")
                e.exception.close()

    def test_the_page_of_the_edited_files(self):
        P.t_game(self.ctx, "start")
        self.assertEqual(P.page_for(self.d, ["game.js"]), "index.html")
        self.assertEqual(P.page_for(self.d, ["notes.md"]), "")
        with open(os.path.join(self.d, "package.json"), "w") as f:
            f.write("{}")
        self.assertEqual(P.page_for(self.d, ["game.js"]), "")

    def test_a_chart_page_is_not_a_game(self):
        with open(os.path.join(self.d, "index.html"), "w") as f:
            f.write("<canvas></canvas><script>onclick=()=>requestAnimationFrame(draw)</script>")
        self.assertEqual(P.page_for(self.d, ["index.html"]), "")

    def test_bundle_is_one_file(self):
        P.t_game(self.ctx, "start")
        with open(os.path.join(self.d, "game.js"), "a") as f:
            f.write('\nconst s = "</script>";\n')
        P.t_game(self.ctx, "bundle")
        text = read(self.d, next(f for f in os.listdir(self.d) if f.endswith("-single.html")))
        self.assertNotRegex(text, r"<script[^>]*src=")
        self.assertEqual(len(re.findall(r"</script", text)), 2)

    def test_the_done_gate_reads_a_playtest(self):
        def rows(out):
            return [{"ev": "tool", "phase": "end", "ok": True, "name": "write_file", "arg": "src/game.js", "out": "wrote"},
                    {"ev": "tool", "phase": "end", "ok": True, "name": "game", "arg": "playtest", "out": out}]
        self.assertTrue(M.done_gate(rows("PLAYTEST: it plays; nothing broken was found"))[0])
        self.assertFalse(M.done_gate(rows("PLAYTEST: 2 thing(s) to FIX, 1 to look at"))[0])
        self.assertFalse(M.done_gate(rows("wrote kit.js, game.js in ."))[0])


class Effects(unittest.TestCase):
    def test_slowing_down_is_not_the_keys_doing(self):
        self.assertEqual(P._effect({"x": (100, 90)}, {"x": (90, 86)}, {"x": (90, 84)}), {})
        self.assertIn("x", P._effect({}, {"x": (90, 95)}, {"x": (90, 99)}))
        self.assertIn("x", P._effect({"x": (100, 90)}, {"x": (90, 95)}, {"x": (90, 110)}))

    def test_an_enemy_that_appears_is_not_the_keys_doing_and_a_late_sample_is_not_speed(self):
        def press(n1, n2, dash=0):
            s = {"x": 5, "foes": n1, "dash": 0, "time": 1.2}
            return [None, {**s, "time": 1.0}, s, [{**s, "foes": n2, "dash": dash, "time": 1.4}]]
        self.assertEqual(P._verdict([press(2, 3), press(3, 3)]), {})
        self.assertIn("dash", P._verdict([press(2, 3, 1), press(3, 3, 1)]))
        self.assertIsNone(P._verdict([]))
        drift = [None, {"x": 0, "time": 1.0}, {"x": 20, "time": 1.2}, [{"x": 80, "time": 1.8}]]
        self.assertEqual(P._verdict([drift]), {})
        self.assertIn("x", P._verdict([[*drift[:3], [{"x": 80, "time": 1.4}]]]))

    def test_a_score_that_climbs_by_itself(self):
        up, flat = ({"score": 10}, {"score": 40}), ({"score": 40}, {"score": 40})
        self.assertIn("10 -> 40", P._idle_score([up, up]))
        for pairs in ([up], [up, flat], [], [({}, None), up]):
            self.assertEqual(P._idle_score(pairs), "")
        self.assertEqual(P._still("right", {"x": 20, "state": "play"}), "right (held 0.2 s, still x 20)")

    def test_key_names(self):
        self.assertEqual(P.key_names("left, right a 1 space ArrowUp nonsense!"),
                         ["ArrowLeft", "ArrowRight", "KeyA", "Digit1", "Space", "ArrowUp"])


@unittest.skipUnless(BROWSER, "needs Playwright and its Chromium")
class Played(unittest.TestCase):
    def play(self, files, keys="left", seconds=3):
        with tempfile.TemporaryDirectory() as d:
            base = {"kit.js": K.KIT_JS, "game.js": K.GAME_JS, "index.html": K.INDEX_HTML.replace("{title}", "T")}
            for f, t in {**base, **files}.items():
                with open(os.path.join(d, f), "w", encoding="utf-8") as fh:
                    fh.write(t)
            with P.served(d) as b:
                return P.playtest(b + "/index.html", os.path.join(d, "shots"), keys, seconds)

    def test_the_starter_passes(self):
        r = self.play({}, "left right up down space")
        self.assertEqual(r["bad"], [])
        text = "\n".join(r["good"])
        for k in ("left: x", "right: x", "up: y", "down: y", "space: ", "a tap starts it"):
            self.assertIn(k, text)

    def test_an_error_names_its_line(self):
        r = self.play({"game.js": K.GAME_JS.replace("    newGem();\n    Kit.music", "    newGemm();\n    Kit.music")})
        self.assertRegex(r["bad"][0], r"^error: ReferenceError: newGemm is not defined \(game\.js:\d+\)")

    def test_a_dead_key_a_missing_file_and_the_internet(self):
        extra = '<img src="gone.png"><script src="https://cdn.invalid/p.js"></script><canvas>'
        r = self.play({"game.js": K.GAME_JS.replace("Kit.down('right') - Kit.down('left')", "0"),
                       "index.html": K.INDEX_HTML.replace("<canvas>", extra)}, "left up")
        text = "\n".join(r["bad"])
        self.assertIn("no effect seen from: left (held 0.2 s, still x ", text)
        self.assertNotIn(" up ", text)
        self.assertIn("404 /gone.png", text)
        self.assertIn("cdn.invalid", text)

    def test_a_hidden_phone_button_is_reported(self):
        r = self.play({"index.html": K.INDEX_HTML.replace(
            "</head>", "<style>.kit-pad.r{display:none!important}</style></head>")})
        self.assertTrue(any("dash" in x and "phone" in x for x in r["bad"]), r["bad"])

    def test_a_player_off_the_screen_a_second_score_and_a_run_that_is_over_at_once(self):
        """All three were in a frog game a 35B model wrote, and the first playtest passed it (2026-12-28)."""
        r = self.play({"game.js": """
let y, own; Kit.run({ title: 'T', width: 960, height: 540, start() { y = 640; own = 0; },
  update(dt) { y += (Kit.down('down') - Kit.down('up')) * 200 * dt; own += 1; }, draw(g) { g.fillRect(10, y, 9, 9); },
  watch() { return { x: 10, y, score: own }; } });"""}, "up")
        text = "\n".join(r["bad"])
        self.assertIn("outside the picture (x 10, y", text)
        self.assertIn("but Kit.score is 0", text)
        r = self.play({"game.js": """
let x; Kit.run({ title: 'T', start() { x = 0; }, update(dt) { x += dt; if (x > 0.3) Kit.end({}); }, draw(g) {},
  watch() { return { x, y: 5 }; } });"""}, "left right", 2)
        self.assertIn("could not judge: left, right", "\n".join(r["bad"]))

    def test_a_page_with_no_hook_still_gets_a_report(self):
        r = self.play({"index.html": "<body><canvas width=1400 height=700></canvas><script>onkeydown=()=>{}</script>"})
        self.assertTrue(any("wider than the screen" in x for x in r["bad"]))
        self.assertTrue(any("__game" in x for x in r["warn"]))


@unittest.skipUnless(L.find_browser(), "no Chrome, Edge or Chromium here")
class PlayedPlain(Played):
    """The same games, played without Playwright: what the packaged gnoc has."""

    def play(self, files, keys="left", seconds=3):
        with tempfile.TemporaryDirectory() as d:
            base = {"kit.js": K.KIT_JS, "game.js": K.GAME_JS, "index.html": K.INDEX_HTML.replace("{title}", "T")}
            for f, t in {**base, **files}.items():
                with open(os.path.join(d, f), "w", encoding="utf-8") as fh:
                    fh.write(t)
            r = L.play(d, "index.html", os.path.join(d, "shots"), keys, seconds)
            self.assertTrue(all(os.path.getsize(x) > 1000 for x in r["shots"]))
            return r


class Turn(__import__("test_gnoc_newproject_20261227").Turn):
    """Whole turns with a scripted model: the harness plays the game before the answer, and what broke goes back."""

    def report(self, bad):
        return {"bad": bad, "warn": [], "good": ["it starts"], "shots": []}

    def test_a_broken_game_goes_back_and_the_fixed_one_does_not(self):
        plays = iter([self.report(["error: x is not defined (game.js:3)"]), self.report([])])
        seen = []
        with mock.patch.object(P, "playtest", lambda url, *a, **k: seen.append(url) or next(plays)):
            self.turn("make me a game about frogs", self.home, [
                self.call("new_project", name="frogs-game"), self.call("game", action="start"),
                self.call("write_file", path="game.js", content=K.GAME_JS.replace("Gem Dash", "Frogs")),
                {"role": "assistant", "content": "Here is your game."},
                self.call("write_file", path="game.js", content=K.GAME_JS.replace("Gem Dash", "Frogs 2")),
                {"role": "assistant", "content": "DONE: frogs-game, open index.html."}])
        self.assertEqual(len(seen), 2, self.said)
        self.assertIn("Frogs 2", read(self.home, "frogs-game", "game.js"))
        self.assertIn("kit.js", read(self.home, "frogs-game", "index.html"))

    def test_the_starter_may_be_replaced_by_something_shorter_and_a_real_game_may_not(self):
        short = "// frogs\n" + "let x = 1;\n" * 60
        with tempfile.TemporaryDirectory(dir=self.home) as d:
            p = os.path.join(d, "game.js")
            for old, refused in ((K.GAME_JS.replace("Gem Dash", "Frogs"), False), (K.GAME_JS + "\nlet mine = 1;", True)):
                with open(p, "w", encoding="utf-8") as fh:
                    fh.write(old)
                said = str(G._write_refusal(p, whole_file=True, content=short))
                self.assertEqual("would cut" in said, refused, said)

    def test_repo_and_starter_in_one_reply(self):
        both = self.call("new_project", name="frogs-game")
        both["tool_calls"] = both["tool_calls"] + self.call("game", action="start", path="frogs-game")["tool_calls"]
        with mock.patch.object(P, "playtest", lambda *a, **k: self.report([])):
            self.turn("make me a game about frogs", self.home, [both, {"role": "assistant", "content": "DONE: it is there."}])
        self.assertIn("Kit.run", read(self.home, "frogs-game", "game.js"))
        self.assertFalse(os.path.exists(os.path.join(self.home, "frogs-game", "frogs-game")))

    def test_a_game_that_was_never_played_says_so(self):
        def none(*a, **k):
            raise ImportError("playwright")
        with mock.patch.object(P, "playtest", none), mock.patch.object(L, "find_browser", lambda: ""):
            a = self.turn("make me a game about frogs", self.home, [
                self.call("new_project", name="frogs-game"), self.call("game", action="start"),
                self.call("write_file", path="game.js", content=K.GAME_JS.replace("Gem Dash", "Frogs")),
                {"role": "assistant", "content": "Here is your game."}])
        self.assertIn("the game was not played", str(a.s["history"][-1]["content"]))


for _n in [n for n in dir(Turn) if n.startswith("test_") and "game" not in n]:
    setattr(Turn, _n, None)     # the website turns run in their own file


if __name__ == "__main__":
    unittest.main()
