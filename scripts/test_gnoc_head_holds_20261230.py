"""The start of the request stays the same from one message to the next (the user 2026-12-30: "after each turn the
engine or harness is loading the entire model it looks like"). The server reuses what it has read up to the first
changed token, so a lesson, a plan tick or a tool list in front of the conversation cost a full read every time."""
import json
import os
import shutil
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gnoc_agent as G  # noqa: E402
import gnoc_engine as E  # noqa: E402
import gnoc_learn  # noqa: E402
import gnoc_plan  # noqa: E402
from gnoc_core import compact, cpumode, dispatch  # noqa: E402

WORDS = "folder function tests python version docstring port summary notes network search release bugs ball fast say".split()


def lesson(i):
    return {"id": f"L{i}", "kind": "rule", "program": "*", "why": "", "ts": "2026-12-30T00:00:00Z", "source": "agent",
            "text": f"When the message mentions {WORDS[i % 16]} look at the {WORDS[(i * 7 + 3) % 16]} first, case {i}.",
            "reinforced": 0, "uses": 0}


class TheHeadHolds(unittest.TestCase):
    ASKS = ("what does README.md say in this folder?", "fix the add function in calc.py, it subtracts", "run the tests",
            "which python version is installed here?", "a 2 kg ball falls 3 m, how fast is it when it lands?",
            "is port 22 open on this machine?", "check the network of this computer", "write a summary to notes.txt")

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="gnoc-head-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.book = [lesson(i) for i in range(1, 41)]
        self.sent = []
        for p in (mock.patch.object(gnoc_learn, "LIVE", os.path.join(self.tmp, "lessons.jsonl")),
                  mock.patch.object(G, "AGENT_DIR", self.tmp),
                  mock.patch.object(G, "SESSIONS_DIR", os.path.join(self.tmp, "sessions")),
                  mock.patch.object(G, "resolve", lambda role, quiet=False: ("m", "local")),
                  mock.patch.object(G.gnoc_hf, "touch", lambda *a, **k: None),
                  mock.patch.object(G, "llm_chat", self.chat),
                  mock.patch.object(cpumode, "offload", return_value="gpu")):
            p.start()
            self.addCleanup(p.stop)
        self.save()

    def save(self):
        with open(gnoc_learn.LIVE, "w", encoding="utf-8") as f:
            f.write("".join(json.dumps(r) + "\n" for r in self.book))

    def chat(self, model, host, msgs, *a, **k):
        if k.get("tools"):
            self.sent.append((msgs[0]["content"], json.dumps(k["tools"]), [dict(m) for m in msgs[1:]]))
        return {"role": "assistant", "content": "It is done, and the result is in the file."}

    def agent(self):
        a = G.Agent(interactive=False)
        a.s["history"] = []
        return a

    def test_the_tools_and_the_system_prompt_are_the_same_bytes_on_every_message(self):
        a = self.agent()
        for i, ask in enumerate(self.ASKS):
            a.turn(ask)
            self.book.append(lesson(100 + i))      # a lesson learned after the turn, as the reflection does
            self.save()
        self.assertGreaterEqual(len(self.sent), len(self.ASKS))
        heads = {s for s, _, _ in self.sent}
        self.assertEqual(len(heads), 1, "the system prompt changed between messages")
        self.assertIn("LEARNED FROM YOUR OWN PAST TURNS", self.sent[0][0])
        first = self.sent[0][1][:-1]
        for _, tools, _ in self.sent:
            self.assertTrue(tools.startswith(first), "the tool list changed in the middle, not at its end")
        for (_, _, before), (_, _, after) in zip(self.sent, self.sent[1:]):
            self.assertEqual(after[:len(before)], before, "an earlier message was rewritten")

    def test_a_lesson_that_fits_only_now_still_reaches_the_model_once(self):
        self.book = [lesson(i) for i in range(1, 41)]
        a = self.agent()
        a.turn("what does README.md say in this folder?")
        self.book.append(dict(lesson(99), text="Zebra builds need the striped flag.", source="greynoc"))
        self.save()
        a.turn("fix the zebra build please")
        a.turn("fix the zebra build again please")
        self.assertNotIn("striped flag", self.sent[-1][0])
        said = [m["content"] for m in self.sent[-1][2] if m["role"] == "user" and "striped flag" in m["content"]]
        self.assertEqual(len(said), 1)
        self.assertIn("[L99 rule, verified]", said[0])

    def test_a_lesson_he_removes_leaves_the_prompt(self):
        a = self.agent()
        a.turn("what does README.md say in this folder?")
        gone = next(r for r in self.book if f"[{r['id']} " in self.sent[-1][0])
        self.book.remove(gone)
        self.save()
        a.turn("fix the add function in calc.py")
        self.assertNotIn(f"[{gone['id']} ", self.sent[-1][0])

    def test_a_new_chat_does_not_inherit_the_held_head(self):
        for k in ("_head_held", "_cpu_tools", "_tools_partial", "_turn_withheld"):
            self.assertIn(k, G.PER_CHAT)

    def test_a_plan_made_in_the_chat_goes_with_the_message(self):
        a = self.agent()
        a.turn("what does README.md say in this folder?")
        plans = iter(["ACTIVE PLAN (0/2 steps done): ship it", "ACTIVE PLAN (0/2 steps done): ship it",
                      "ACTIVE PLAN (1/2 steps done): ship it", ""])
        for ask, want in (("start on the parser file", "0/2"), ("carry on with the parser file", None),
                          ("and the parser tests file", "1/2"), ("now the parser docs file", "no active plan")):
            now = next(plans)
            with mock.patch.object(gnoc_plan, "block", lambda _p, now=now: now):
                a.turn(ask)
            head, _, msgs = self.sent[-1]
            last = [m["content"] for m in msgs if m["role"] == "user" and ask in m["content"]][-1]
            self.assertNotIn("ACTIVE PLAN (", head)
            if want:
                self.assertIn(want, last)
            else:
                self.assertNotIn("ACTIVE PLAN", last)


class AToolShownButWithheld(unittest.TestCase):
    REG = [{"type": "function", "function": {"name": n, "description": n}} for n in "abcde"]

    def names(self, tools):
        return "".join(t["function"]["name"] for t in tools)

    def test_the_list_keeps_a_tool_this_kind_of_turn_withholds_and_says_so(self):
        store, every = {}, {t["function"]["name"]: t for t in self.REG}
        with mock.patch.object(cpumode, "offload", return_value="partial"):
            def go(cand, fitted, **k):
                return self.names(cpumode.stable_tools(store, "local", "m", cand, fitted, 10, len, registry=every, **k))
            self.assertEqual(go(self.REG, self.REG), "abcde")
            self.assertNotIn("_turn_withheld", store)
            some = [self.REG[0], self.REG[4]]
            self.assertEqual(go(some, some), "abcde")
            self.assertEqual(store["_turn_withheld"], ["b", "c", "d"])
            # a world question has its own short list, and the chat's is still there after it
            self.assertEqual(go(some, some, keep=False), "ae")
            self.assertNotIn("_turn_withheld", store)
            self.assertEqual(go(self.REG, self.REG), "abcde")

    def test_a_list_over_the_budget_starts_over(self):
        store = {"_cpu_tools": list("abcd")}
        every = {t["function"]["name"]: t for t in self.REG}
        with mock.patch.object(cpumode, "offload", return_value="gpu"):
            got = cpumode.stable_tools(store, "local", "m", self.REG, [self.REG[4]], 4, len, registry=every)
        self.assertEqual(self.names(got), "e")

    def test_a_withheld_tool_does_not_run(self):
        ctx = types.SimpleNamespace(s={"_turn_withheld": ["list_dir"]})
        got = dispatch._plan_call("list_dir", {"path": "."}, ctx, False, None)
        self.assertIn("not available on this kind of turn", str(got))


class ALongChatIsCutOnce(unittest.TestCase):
    def test_a_cut_leaves_room_for_the_next_steps(self):
        msgs, cuts, heads = [{"role": "system", "content": "s"}], 0, []
        for i in range(60):
            msgs += [{"role": "user", "content": f"question {i} " + "q" * 300},
                     {"role": "assistant", "content": f"answer {i} " + "a" * 700}]
            before = msgs[1]["content"]
            compact._compact(msgs, 32768, overhead=18000, hunt=False)
            cuts += msgs[1]["content"] != before
            heads.append(sum(len(m["content"]) for m in msgs))
        budget = int(max(32768 - 18000 - 8192, 32768 * 0.35) * 2.6)
        self.assertLessEqual(max(heads), budget)
        self.assertLessEqual(cuts, 6, "every message rewrote the start of the conversation")
        self.assertGreater(heads[-1], budget * 0.4, "and it does not throw the conversation away")

    def test_a_conversation_that_fits_is_left_alone(self):
        msgs = [{"role": "system", "content": "s"}] + [{"role": "tool", "content": "t" * 2500} for _ in range(10)]
        was = [dict(m) for m in msgs]
        compact._compact(msgs, 32768, overhead=18000, hunt=False)     # 25,000 characters: over two thirds, under all
        self.assertEqual(msgs, was)


class LoadedAgainForTheGpuOnce(unittest.TestCase):
    def test_a_model_that_comes_back_short_is_not_loaded_before_every_message(self):
        loads = []

        class R:
            def __init__(self):
                self.name, self.digest, self.ctx, self.embed, self.hw = "m", "d", 32768, False, {}
                self.active, self.used, self.expires, self.short = 0, 0, time.time() + 999, 9000
                loads.append(self)
            alive = staticmethod(lambda: True)
            halt = stop = lambda self: None
            size_vram = staticmethod(lambda: 4000 << 20)

            def gpu_short(self):
                return self.short
        pool, free = E.Pool(), [1000]
        man = {"name": "m", "digest": "d"}
        with mock.patch.object(E, "need", return_value=man), mock.patch.object(E, "_hw", return_value={}), \
                mock.patch.object(E, "is_embedder", return_value=False), mock.patch("builtins.print"), \
                mock.patch.object(E, "free_vram_mib", lambda: free[0]), \
                mock.patch.object(E.Pool, "_load", staticmethod(lambda *a: R())):
            def message():
                r = pool.take("m")
                r.active, r.gpu_checked = 0, 0       # its answer is done, and more than 20 seconds pass
                return r
            message(), message()
            self.assertEqual(len(loads), 1, "no room for it yet")
            free[0] = 6000
            for _ in range(5):
                message()
            self.assertEqual(len(loads), 2, "loaded again once for the room that came free")
            free[0] = 8000                            # much more came free: worth one more try
            message(), message()
            self.assertEqual(len(loads), 3)
            loads[-1].short = 0                       # it is on the GPU now, so the next squeeze starts afresh
            message()
            self.assertEqual(pool.gpu_tried, {})


if __name__ == "__main__":
    unittest.main()
