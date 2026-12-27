"""Regression tests for the 2026-12-27 paste: "yes" ran on a 160-token reply limit and nothing could be done.

"yes" is one of the small-talk words, and a small-talk reply is capped at SMALL_TALK_MAX_TOKENS so a small model cannot
repeat its greeting. The turn still had its tools, so the lead wrote its plan call into those 160 tokens: every call was
cut off part-way and refused, step after step, with 5% of the context used.
"""
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gnoc_agent as G  # noqa: E402
from gnoc_core import agent as A  # noqa: E402

OFFER = [{"role": "user", "content": "build me a todo app in python"},
         {"role": "assistant", "content": "I can build it with sqlite. Want me to start?"}]


class TheReplyCap(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="gnoc-cap-")
        self.saved = (G.AGENT_DIR, G.SESSIONS_DIR, G.resolve, G.llm_chat, G.say, dict(G._ROUTE_SEEN))
        self.touch = G.gnoc_hf.touch
        G.AGENT_DIR, G.SESSIONS_DIR = self.tmp, os.path.join(self.tmp, "sessions")
        G.resolve = lambda role, quiet=False: ("m", "local")
        G.say = lambda *a, **k: None
        G.gnoc_hf.touch = lambda *a, **k: None   # a test turn must not count uses in the real model registry

    def tearDown(self):
        G.AGENT_DIR, G.SESSIONS_DIR, G.resolve, G.llm_chat, G.say, route = self.saved
        G.gnoc_hf.touch = self.touch
        G._ROUTE_SEEN.clear()
        G._ROUTE_SEEN.update(route)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _calls(self, text, history=()):
        """(num_predict, how many tools were offered) of every lead call of one turn."""
        seen = []

        def chat(model, host, msgs, tools=None, **k):
            seen.append((k.get("num_predict"), len(tools or [])))
            return {"role": "assistant", "content": "Done."}
        G.llm_chat = chat
        agent = G.Agent(interactive=False)
        agent.s["learn"] = False   # never touch the real lesson book from a test
        agent.s["history"] = [dict(m) for m in history]
        agent.turn(text)
        self.assertTrue(seen, "the lead was asked")
        return seen

    def test_yes_to_an_offer_has_tools_and_no_cap(self):
        for text in ("yes", "yes!", "ok", "sure", "yep"):
            cap, tools = self._calls(text, OFFER)[0]
            self.assertIsNone(cap, text)
            self.assertGreater(tools, 0, text)

    def test_a_step_that_can_call_a_tool_is_never_capped(self):
        """With nothing waiting on it, "yes" is small talk that still gets the tools."""
        for text in ("yes", "no", "yep", "fine"):
            cap, tools = self._calls(text)[0]
            self.assertGreater(tools, 0, text)
            self.assertIsNone(cap, text)

    def test_a_greeting_keeps_the_cap(self):
        for text in ("hello", "thanks"):
            self.assertEqual(self._calls(text)[0], (A.SMALL_TALK_MAX_TOKENS, 0), text)


if __name__ == "__main__":
    unittest.main()
