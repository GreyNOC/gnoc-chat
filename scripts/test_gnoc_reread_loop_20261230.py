#!/usr/bin/env python3
"""A turn that keeps reading the same files (Windows drive, 2026-12-30): "analyze the process chat.../osint" became 47
read_file calls over 14 files, no answer, and never opened the page. No model and no network here."""
import os
import shutil
import sys
import tempfile
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gnoc_agent as G  # noqa: E402
import gnoc_modes  # noqa: E402
from gnoc_core import compact, fit, rails, reread  # noqa: E402
from gnoc_tools import fs  # noqa: E402

ASK = ("we are testing the bot api and mcp set up for the free teir, please analyze the process "
       "chat.example.com/osint")
# the reads of that session, one step per entry
STEPS = [s.split() for s in (
    "service config|ws runner|main core|core@251|cli telegram|runner config|ws service|cli telegram|net init|"
    "discord slack|signal email|main init|cli telegram|ws service|discord slack|signal email|main init|cli telegram|"
    "cli@18 telegram@27|ws@37 service@25|discord@27 slack@26|signal@27 email@27|main@1 init@1|cli@1 telegram@1"
).split("|")]
NAMES = sorted({w.partition("@")[0] for s in STEPS for w in s})


def source(name, funcs=75):
    out = [f'"""{name}: what this module of the gateway does."""', "import os", "import json", ""]
    for i in range(funcs):
        out += [f"def {name}_step_{i}(value, other=None):", f"    first = value + {i}  # {name} works on {i}",
                f"    return os.path.join(str(first), {name!r}, str(other))", ""]
    return "\n".join(out)


def call(word):
    name, _, off = word.partition("@")
    return {"path": f"{name}.py", **({"offset": off} if off else {})}


class Files(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="gnoc-reread-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        for n in NAMES:
            with open(os.path.join(self.tmp, n + ".py"), "w", encoding="utf-8") as f:
                f.write(source(n))
        old = G._ACTIVE_ROOT[0]
        G._ACTIVE_ROOT[0] = self.tmp
        self.addCleanup(G._ACTIVE_ROOT.__setitem__, 0, old)


class TheSessionEnds(Files):
    def drive(self, replies, ask=ASK, steps=0):
        saved = (G.resolve, G.llm_chat, G.AGENT_DIR, G.SESSIONS_DIR, G.gnoc_hf.touch, G.STEPS_OVERRIDE[0])
        G.AGENT_DIR, G.SESSIONS_DIR = self.tmp, os.path.join(self.tmp, "sessions")
        G.gnoc_hf.touch = lambda *a, **k: None
        G.resolve = lambda role, quiet=False: ("m", "local")
        G.STEPS_OVERRIDE[0] = steps
        seen = []

        def chat(model, host, msgs, *a, **k):
            seen.append(([dict(m) for m in msgs], k.get("tools")))
            if not k.get("tools"):
                return {"role": "assistant", "content": "The gateway polls Telegram; I did not open the page."}
            return replies(len(seen) - 1)
        G.llm_chat = chat
        try:
            agent = G.Agent(interactive=False)
            agent.s["history"], agent.s["learn"], agent.s["steps_override"] = [], False, steps
            G.STEPS_OVERRIDE[0] = steps
            return agent.turn(ask), seen
        finally:
            (G.resolve, G.llm_chat, G.AGENT_DIR, G.SESSIONS_DIR, G.gnoc_hf.touch, G.STEPS_OVERRIDE[0]) = saved

    def test_the_session_is_told_to_answer_and_does_even_with_no_step_limit(self):
        def replies(i):
            return {"role": "assistant", "content": "", "tool_calls": [
                {"function": {"name": "read_file", "arguments": call(w)}} for w in STEPS[i % len(STEPS)]]}
        answer, seen = self.drive(replies)
        self.assertLess(len(seen), 20, "the turn kept reading the same files")
        said = [str(m.get("content")) for m in seen[-1][0] if m.get("role") == "user"]
        self.assertTrue(any(reread.STOP in x for x in said))
        self.assertTrue(any(reread.NUDGE in x for x in said), "it is told to move on before its tools go")
        self.assertIn("Open it with web_fetch first", said[0])
        self.assertNotIn("defend(action=", said[0], "a procedure on a page is not this computer's processes")
        self.assertIn("polls Telegram", str(answer))

    def test_reading_new_files_is_never_stopped(self):
        names = [f"new{i}" for i in range(30)]
        for n in names:
            with open(os.path.join(self.tmp, n + ".py"), "w", encoding="utf-8") as f:
                f.write(source(n, 6))

        def replies(i):
            if i >= len(names):
                return {"role": "assistant", "content": "All thirty modules join a path."}
            return {"role": "assistant", "content": "", "tool_calls": [
                {"function": {"name": "read_file", "arguments": {"path": names[i] + ".py"}}}]}
        _answer, seen = self.drive(replies, ask="read every module here and tell me what they do")
        said = [str(m.get("content")) for m in seen[-1][0] if m.get("role") == "user"]
        self.assertFalse(any(reread.STOP in x or reread.NUDGE in x for x in said))


class AShortenedReadKeepsItsOutline(Files):
    def read(self, name):
        return fs.t_read_file(types.SimpleNamespace(s={}, remote_denied=None), name + ".py")

    def test_every_file_still_says_what_is_in_it(self):
        msgs = [{"role": "system", "content": "s"}, {"role": "user", "content": ASK}]
        for n in NAMES:
            msgs += [{"role": "assistant", "content": "", "tool_calls": [
                {"function": {"name": "read_file", "arguments": {"path": n + ".py"}}}]},
                {"role": "tool", "tool_name": "read_file", "content": self.read(n)}]
        compact._compact(msgs, 16384, keep_from=1, overhead=7000, hunt=False)
        for n, m in zip(NAMES, [m for m in msgs if m["role"] == "tool"]):
            self.assertIn(f"def {n}_step_3", m["content"], n)
        self.assertLess(len(msgs[3]["content"]), 1100)
        self.assertIn("tool output trimmed]", msgs[3]["content"])

    def test_an_older_copy_of_the_same_read_goes_first(self):
        text = self.read("cli")
        msgs = [{"role": "tool", "tool_name": "read_file", "content": text} for _ in range(3)]
        self.assertEqual(reread.drop_copies(msgs, "older tool output trimmed"), 2)
        self.assertEqual(msgs[2]["content"], text)

    def test_fenced_text_and_prose_are_not_outlined(self):
        self.assertEqual(reread.outline("<<UNTRUSTED>>\n    1\tdef a():\n<<END>>", 600), "")
        self.assertEqual(reread.outline("    1\tjust words\n    2\tand more words", 600), "")


class TheRepeatGuard(unittest.TestCase):
    def test_offset_1_is_the_same_read(self):
        ctx = types.SimpleNamespace(s={}, remote_denied=None)
        for a in ({}, {"offset": "1"}, {"offset": 1, "limit": 250}):
            self.assertIsNone(rails._repeat_note(ctx, "read_file", {"path": "a.py", **a}))
        note = rails._repeat_note(ctx, "read_file", {"path": "a.py", "offset": "1"})
        self.assertIn("refused: you already made this exact read_file call 3 times", note)
        self.assertNotIn("encoding", note, "advice for a probe, not for a file read")

    def test_another_page_is_another_read(self):
        self.assertNotEqual(reread.canon("read_file", {"path": "a", "offset": 251}), {"path": "a"})


class WhatCountsAsNothingNew(unittest.TestCase):
    TEXT = "\n".join(f"{i:>5}\tline {i}" for i in range(1, 80))

    def test_an_edit_makes_the_next_look_fresh(self):
        s = {}
        read = [("read_file", {"path": "a"})]
        for _ in range(3):
            reread.note_step(s, read, [self.TEXT])
        reread.note_step(s, [("edit_file", {"path": "a"})], ["edited a"])
        self.assertEqual([reread.note_step(s, read, [self.TEXT]) for _ in range(3)], ["", "", ""])

    def test_different_commands_with_the_same_output_are_work(self):
        s = {}
        self.assertEqual({reread.note_step(s, [("bash", {"command": f"mkdir d{i}"})], ["exit 0"])
                          for i in range(12)}, {""})

    def test_searches_that_find_nothing_are_still_searches(self):
        s = {}
        self.assertEqual({reread.note_step(s, [("grep", {"pattern": f"p{i}"})], ["no matches"])
                          for i in range(12)}, {""})

    def test_a_call_cut_at_the_output_limit_is_not_a_reread(self):
        s = {}
        cut = "not run: your reply reached the output limit while it was writing this call"
        self.assertEqual({reread.note_step(s, [("read_file", {"_cut_at_output_limit": "read_file"})], [cut])
                          for _ in range(9)}, {""})

    def test_a_new_turn_starts_clean(self):
        s = {}
        reread.note_step(s, [("read_file", {"path": "a"})], [self.TEXT])
        rails._reset_turn_rails(s)
        self.assertNotIn("_reread", s)


class ThePageHeNamed(unittest.TestCase):
    def test_the_page_is_seen(self):
        self.assertEqual(fit.page_to_read(ASK), "chat.example.com/osint")
        self.assertEqual(fit.page_to_read("summarize https://example.com/a?b=1."), "https://example.com/a?b=1")

    def test_what_is_not_a_page_to_read(self):
        for t in ("explain gnoc_gateway/service.py", "review README.md", "what is example.com's IP",
                  "fix the link to https://example.com/docs in the readme", "check http://127.0.0.1:6969/health",
                  "write to me@example.com/x"):
            self.assertEqual(fit.page_to_read(t), "", t)

    def test_web_fetch_survives_a_16k_window(self):
        tools = fit.turn_tools(False, False, general=True, text=ASK)
        kept, _ = fit.fit_tools(tools, 7384, ASK, core=fit._turn_core(ASK))
        self.assertIn("web_fetch", [t["function"]["name"] for t in kept])

    def test_a_procedure_is_not_an_os_process(self):
        for t in (ASK, "analyze the signup process"):
            self.assertIsNone(gnoc_modes.defend_action_for(t), t)
        for t in ("any suspicious processes?", "what process is using example.com", "is this process malware",
                  "analyze the processes on this machine"):
            self.assertEqual(gnoc_modes.defend_action_for(t), "processes", t)


if __name__ == "__main__":
    unittest.main()
