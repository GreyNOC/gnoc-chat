#!/usr/bin/env python3
"""A website request gets a repo (2026-12-27): built in the repo the chat is in, or in a new one of its own,
with a made-up name when the user gave none. Temp dirs and a scripted model only: no network, no real home folder.

    python3 -m pytest -q scripts/test_gnoc_newproject_20261227.py
"""
import os
import random
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import gnoc_agent as G  # noqa: E402
import gnoc_newproject as N  # noqa: E402


class Words(unittest.TestCase):
    def test_orders_to_make_a_site(self):
        for t in ("create a website", "make me a website for my bakery", "Can you build a portfolio site called \"Jo\"?",
                  "build a modern, responsive landing page for a coffee shop", "i want a website that sells candles",
                  "make my bakery a website", "create website for my gym", "new website for a dog walker",
                  "ok now make a blog named night owl", "I need you to make me a website"):
            self.assertTrue(N.wants_new_site(t), t)

    def test_everything_else_is_left_alone(self):
        for t in ("how do I create a website?", "make the website faster", "add a page to my website",
                  "make a button for the website", "create a website logo", "write a website scraper",
                  "make a picture of a website", "fix the site", "don't build a website yet", "create a sitemap",
                  "make a small website about cats, saved as an html", "create a report about a website",
                  "write a poc for a site", "hunt the website", "", None):
            self.assertFalse(N.wants_new_site(t), t)

    def test_his_name_is_used(self):
        self.assertEqual(N.given_name("make a website called Rye & Co for my bakery"), "rye-co")
        self.assertEqual(N.given_name('build a site named "Night Owl Books"'), "night-owl-books")
        self.assertEqual(N.given_name("make a website, call it luna.com"), "luna")
        self.assertEqual(N.given_name("make a website, call it whatever you like"), "")

    def test_a_made_up_name_is_about_the_site_and_free(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(N.make_name("make me a website for my bakery", d), "bakery-site")
            os.makedirs(os.path.join(d, "bakery-site"))
            self.assertEqual(N.make_name("make me a website for my bakery", d), "bakery-site-2")
            self.assertRegex(N.make_name("create a website", d, random.Random(1)), r"^[a-z]+-[a-z]+$")


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="gnoc-newsite-"))
        self.home = os.path.join(self.tmp, "person")
        self.ws = os.path.join(self.home, "hunt")
        os.makedirs(self.ws)
        p = mock.patch.dict(os.environ, {"HOME": self.home, "USERPROFILE": self.home})
        p.start()
        self.addCleanup(p.stop)
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def folder(self, *parts, git=False, files=()):
        d = os.path.join(self.home, *parts)
        os.makedirs(d, exist_ok=True)
        if git:
            subprocess.run(["git", "-C", d, "init", "-q"], check=True, capture_output=True)
        for f in files:
            with open(os.path.join(d, f), "w") as fh:
                fh.write("x\n")
        return d


class Decide(Base):
    def where(self, root, text="make me a website for my bakery"):
        return N.decide(text, root, self.ws)

    def test_in_a_repo_it_is_built_there(self):
        d = self.folder("code", "thing", git=True)
        os.makedirs(os.path.join(d, "src"))
        for at in (d, os.path.join(d, "src")):
            self.assertEqual(self.where(at)["action"], "here")

    def test_a_new_repo_when_he_asks_for_one(self):
        d = self.where(self.folder("code", "thing", git=True), "make a website for my bakery in a new repo")
        self.assertEqual((d["action"], d["path"]), ("create", os.path.join(self.home, "code", "bakery-site")))

    def test_home_a_dotfiles_home_and_the_hunt_workspace_get_a_new_folder(self):
        want = os.path.join(self.home, "bakery-site")
        self.assertEqual(self.where(self.home)["path"], want)
        self.folder(git=True)
        self.folder("hunt", git=True)
        for at in (self.home, self.ws, self.folder("hunt", "targets", "acme")):
            d = self.where(at)
            self.assertEqual((d["action"], d["path"]), ("create", want), at)

    def test_an_empty_or_project_folder_becomes_the_repo_and_a_mixed_one_does_not(self):
        self.assertEqual(self.where(self.folder("a", "empty"))["action"], "init")
        self.assertEqual(self.where(self.folder("a", "proj", files=["package.json"]))["action"], "init")
        self.assertEqual(self.where(self.folder("a", "mixed", files=["taxes.pdf"]))["action"], "create")
        self.assertEqual(self.where(self.folder("Desktop"))["action"], "create", "a container, even empty")

    def test_the_folder_he_names_wins(self):
        self.folder("Desktop")
        at = self.folder("code", "thing", git=True)
        self.assertEqual(self.where(at, "make a website for my bakery on my desktop")["path"],
                         os.path.join(self.home, "Desktop", "bakery-site"))
        self.assertEqual(self.where(self.home, "make a website in ~/sites/rye")["path"],
                         os.path.join(self.home, "sites", "rye"))
        d = self.where(self.home, "make a website in ~/code/thing")
        self.assertEqual(d["action"], "here")
        self.assertIn("change_dir", N.hint(d))


class Turn(Base):
    """Whole turns through Agent.turn, with a scripted model."""

    def setUp(self):
        super().setUp()
        saved = (G.AGENT_DIR, G.SESSIONS_DIR, G._ACTIVE_ROOT[0], G.SKIP_PERMS[0], G.resolve, G.llm_chat, G.say)

        def back():
            (G.AGENT_DIR, G.SESSIONS_DIR, G._ACTIVE_ROOT[0], G.SKIP_PERMS[0], G.resolve, G.llm_chat, G.say) = saved
        self.addCleanup(back)
        G.AGENT_DIR = os.path.join(self.tmp, "agent")
        G.SESSIONS_DIR = os.path.join(self.tmp, "sessions")
        G.SKIP_PERMS[0] = True
        G.resolve = lambda role, quiet=False: ("smoke-model", "local")
        self.said = []
        G.say = lambda *a, **k: self.said.append(" ".join(str(x) for x in a))

    @staticmethod
    def call(name, /, **args):
        return {"role": "assistant", "content": "", "tool_calls": [{"function": {"name": name, "arguments": args}}]}

    def turn(self, words, root, script):
        G._ACTIVE_ROOT[0] = root
        steps, self.asked, self.results = list(script), "", []

        def llm(model, host, msgs, *a, **k):
            self.asked = next((str(m["content"]) for m in msgs if m.get("role") == "user"), "")
            self.results = [str(m.get("content")) for m in msgs if m.get("role") == "tool"]
            return steps.pop(0) if steps else {"role": "assistant", "content": "DONE"}
        G.llm_chat = llm
        agent = G.Agent(interactive=False)
        agent.s.update(self_review=False, learn=False, _typed=words)
        agent.turn(words)
        self.assertEqual([x for x in self.said if "turn failed" in x], [])
        return agent

    PAGE = "<!doctype html><title>Bakery</title><h1>Fresh bread</h1>\n" + "<p>Open from seven every day.</p>\n" * 30

    def test_outside_a_repo_the_first_file_waits_for_the_repo(self):
        agent = self.turn("make me a website for my bakery", self.home, [
            self.call("write_file", path="index.html", content=self.PAGE),     # held: no repo yet
            self.call("new_project", name="bakery-site"),
            self.call("write_file", path="index.html", content=self.PAGE),
            {"role": "assistant", "content": "DONE: bakery-site is in your home folder."}])
        site = os.path.join(self.home, "bakery-site")
        self.assertIn('new_project(name="bakery-site")', self.asked)
        self.assertIn("no repo yet", self.results[0])
        self.assertFalse(os.path.exists(os.path.join(self.home, "index.html")), "nothing loose in the home folder")
        self.assertTrue(os.path.isdir(os.path.join(site, ".git")))
        with open(os.path.join(site, "index.html")) as fh:
            self.assertIn("Fresh bread", fh.read(), self.results)
        self.assertEqual(G._ACTIVE_ROOT[0], site, "the chat works in the new repo")
        self.assertNotIn("_new_site", agent.ctx.s)

    def test_in_a_repo_no_second_repo_is_made(self):
        repo = self.folder("code", "thing", git=True)
        self.turn("make me a website for my bakery", repo, [
            self.call("new_project", name="bakery-site"),                       # told not to, and it is a no-op
            self.call("write_file", path="index.html", content=self.PAGE),
            {"role": "assistant", "content": "DONE: built in thing."}])
        self.assertIn("already in a git repo", self.asked)
        self.assertIn("already in a git repo", self.results[0])
        self.assertTrue(os.path.isfile(os.path.join(repo, "index.html")))
        self.assertFalse(os.path.exists(os.path.join(self.home, "code", "bakery-site")))

    def test_his_name_beats_the_models(self):
        self.turn("make a website called Rye & Co", self.home, [
            self.call("new_project", name="awesome-bakery"), {"role": "assistant", "content": "DONE"}])
        self.assertTrue(os.path.isdir(os.path.join(self.home, "rye-co", ".git")), self.results)
        self.assertFalse(os.path.exists(os.path.join(self.home, "awesome-bakery")))

    def test_a_taken_name_he_gave_is_never_written_over(self):
        kept = self.folder("rye-co", files=["notes.txt"])
        self.turn("make a website called Rye & Co", self.home, [
            self.call("new_project", name="rye-co"), {"role": "assistant", "content": "DONE"}])
        self.assertIn("already exists", self.results[0])
        self.assertEqual(os.listdir(kept), ["notes.txt"])

    def test_an_empty_folder_is_made_the_repo(self):
        d = self.folder("a", "bakery")
        self.turn("make me a website", d, [
            self.call("new_project", name="bakery"), {"role": "assistant", "content": "DONE"}])
        self.assertTrue(os.path.isdir(os.path.join(d, ".git")), self.results)

    def test_an_ordinary_turn_is_not_touched(self):
        repo = self.folder("code", "thing", git=True)
        self.turn("fix the site footer", repo, [{"role": "assistant", "content": "DONE"}])
        self.assertNotIn("new_project", self.asked)


class Wiring(unittest.TestCase):
    def test_the_tool_asks_like_any_write_and_is_pinned(self):
        self.assertEqual(G.TOOLS["new_project"][2], "unless_auto")
        self.assertIn("new_project", G.CODE_TOOLS)
        self.assertIn("new_project", G._turn_core("make me a website", in_code=True))
        self.assertNotIn("new_project", G._turn_core("fix the footer", in_code=True))

    def test_a_hunting_chat_does_not_carry_it_unless_a_site_is_asked_for(self):
        def has(**k):
            return "new_project" in {t["function"]["name"] for t in G.turn_tools(False, False, **k)}
        self.assertFalse(has(text="hunt gatewayco"))
        self.assertTrue(has(text="make me a website"))
        self.assertTrue(has(code=True, text="yes") and has(general=True, text="yes"))

    def test_a_lead_that_cannot_follow_is_not_stuck(self):
        d = {"action": "create", "name": "x", "path": "/x", "why": "w"}
        got = [bool(N.hold(d, "write_file", {"path": "a"})) for _ in range(N.HOLDS + 1)]
        self.assertEqual(got, [True] * N.HOLDS + [False])
        self.assertFalse(N.hold({"action": "create", "name": "x", "why": "w"}, "bash", {"command": "ls -la 2>/dev/null"}))


if __name__ == "__main__":
    unittest.main()
