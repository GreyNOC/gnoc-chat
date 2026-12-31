#!/usr/bin/env python3
"""Regressions from the 2026-12-30 research drive: work was cut off at the output limit.

The transcript: a 35B lead on a 32k window made ~20 edit_file calls in one turn (the code toolset
is ~14k tokens of that window). Its reply hit the output limit while it was writing the last
edit_file call. The harness refused that call, the next retry was cut too, and after three
"not run" refusals the refusal-streak breaker switched edit_file off for the rest of the turn; then
write_file went the same way. The turn ended on "8 calls this turn were refused or found nothing"
with the file half-edited and the last change never run. In the same turn a re-run of
`python verify_unification.py` and a re-run of `code_review` after an edit were refused as
"already made this exact call 3 times", so the fix could not be checked either.

Nothing here calls a model or sends traffic: a tiny HTTP server captures the request body the
Ollama wire would have sent, and every fixture is in memory or a temp file.
"""
import http.server
import json
import os
import shutil
import sys
import tempfile
import threading
import types
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import gnoc_agent as G  # noqa: E402
import llm_endpoints  # noqa: E402
from gnoc_core import compact as C  # noqa: E402
from gnoc_core import llm, llmwire, rails  # noqa: E402


class _Capture:
    """A one-shot /api/chat server that records the JSON body it was sent."""

    def __init__(self):
        self.bodies = []
        outer = self

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                outer.bodies.append(json.loads(self.rfile.read(n)))
                self.send_response(200)
                self.send_header("Content-Type", "application/x-ndjson")
                self.end_headers()
                for c in ({"message": {"content": "ok"}}, {"done": True, "done_reason": "stop"}):
                    self.wfile.write((json.dumps(c) + "\n").encode())

        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addr = f"127.0.0.1:{self.srv.server_address[1]}"

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


class ThinkingBudgetFitsTheRoom(unittest.TestCase):
    """The reply shares the window with its prompt: reasoning must not spend the room it needs."""

    def body(self, messages, tools=None, ctx=32768):
        cap = _Capture()
        self.addCleanup(cap.close)
        with mock.patch.dict(llm_endpoints.HOSTS, {"budgettest": cap.addr}), \
                mock.patch.object(G, "ctx_for", lambda host, model=None: ctx), \
                mock.patch.dict(os.environ, {"GNOC_THINK_ON_CPU": "1"}):   # no GPU (CI): thinking is off there
            llm._ollama_chat("qwen3:8b", "budgettest", messages, tools=tools, think=True)
        self.assertEqual(len(cap.bodies), 1)
        return cap.bodies[0]

    @staticmethod
    def _tools(chars):
        # one schema whose JSON text is about `chars` long: _tool_tokens counts json // 3
        return [{"type": "function", "function": {"name": "t", "description": "d" * chars,
                                                  "parameters": {"type": "object", "properties": {}}}}]

    def test_the_budget_is_clamped_to_what_the_prompt_leaves(self):
        msgs = [{"role": "system", "content": "s" * 72000}, {"role": "user", "content": "go"}]
        tools = self._tools(24000)
        body = self.body(msgs, tools=tools, ctx=32768)
        used = (72000 + 2) // 4 + len(json.dumps(tools)) // 3
        room = 32768 - used
        self.assertLess(body["think_budget"], llmwire._think_budget(32768) // 4,
                        "the effort budget (6000 on high) was left whole with 6.7k tokens of room")
        self.assertLessEqual(used + body["think_budget"], 32768 - 1024,
                             "reasoning plus the prompt must leave room for the reply")

    def test_a_prompt_with_no_room_turns_thinking_off(self):
        msgs = [{"role": "system", "content": "s" * 132000}, {"role": "user", "content": "go"}]
        body = self.body(msgs, ctx=32768)
        self.assertIs(body.get("think"), False,
                      "no room to think: an answer or a call is better than a cut reply")
        self.assertNotIn("think_budget", body)

    def test_a_short_prompt_keeps_the_effort_budget(self):
        msgs = [{"role": "user", "content": "hi"}]
        body = self.body(msgs, ctx=131072)
        self.assertEqual(body["think_budget"], llmwire._think_budget(131072) // 4)


class CompactionKeepsRoomForTheReply(unittest.TestCase):
    """A history filled to (ctx - overhead) left a 32k window's reply ~6k tokens with the code tools."""

    def test_a_32k_window_with_the_code_toolset_still_leaves_a_reply_its_room(self):
        msgs = [{"role": "system", "content": "s" * 4000}, {"role": "user", "content": "q"}]
        for i in range(10):
            msgs += [{"role": "assistant", "content": "", "tool_calls": [
                         {"function": {"name": "read_file", "arguments": {"path": f"f{i}.py"}}}]},
                     {"role": "tool", "tool_name": "read_file", "content": "r" * 12000}]
        C._compact(msgs, 32768, overhead=14458, hunt=False)
        size = sum(len(m.get("content") or "") + len(json.dumps(m.get("tool_calls") or "")) for m in msgs)
        reply_room = 32768 - 14458 - size // 4
        self.assertGreaterEqual(reply_room, 9000,
                                f"only {reply_room} tokens left for the reply after compaction")

    def test_a_small_window_is_unchanged(self):
        # below 8k the reply reserve is not taken: the old formula still sizes those windows
        msgs = [{"role": "system", "content": "s" * 10}, {"role": "user", "content": "u" * 400}]
        for i in range(4):
            msgs += [{"role": "assistant", "content": "", "tool_calls": [
                         {"function": {"name": "read_file", "arguments": {}}}]},
                     {"role": "tool", "tool_name": "read_file", "content": "r" * 4000}]
        C._compact(msgs, 4000, hunt=False)
        size = sum(len(m.get("content") or "") + len(json.dumps(m.get("tool_calls") or "")) for m in msgs)
        self.assertLessEqual(size, int(4000 * 2.6), "a 4k window keeps the old 2.6-char budget")


class ACutReplyDoesNotSwitchTheToolOff(unittest.TestCase):
    """A reply cut at the output limit is not a refused call; three of them switched edit_file off."""

    def setUp(self):
        self.saved = (G.TOOLS, G.SKIP_PERMS[0])
        G.SKIP_PERMS[0] = True

    def tearDown(self):
        G.TOOLS, G.SKIP_PERMS[0] = self.saved

    def test_three_cut_calls_leave_edit_file_available(self):
        ctx = G.Ctx({})
        for _ in range(3):
            out = G.run_tools([{"function": {"name": "edit_file",
                                             "arguments": {"_cut_at_output_limit": "edit_file"}}}],
                              ctx, False)
            self.assertIn("output limit", out[0]["content"])
            self.assertNotIn("switched off", out[0]["content"])
        self.assertNotIn("edit_file", ctx.s.get("_turn_off") or [],
                         "three output-limit cuts must not take the edit tool away")
        self.assertEqual(int(ctx.s.get("_turn_refused") or 0), 0,
                         "a cut is not a refusal and must not burn the turn's refusal ceiling")

    def test_real_refusals_still_switch_a_tool_off(self):
        G.TOOLS = dict(G.TOOLS, nag_t=(lambda ctx, **kw: "refused: no url", None, None))
        ctx = G.Ctx({})
        outs = [G.run_tools([{"function": {"name": "nag_t", "arguments": {"x": i}}}], ctx, False)
                for i in range(3)]
        self.assertIn("refused 3 times in a row", outs[2][0]["content"])
        self.assertIn("nag_t", ctx.s.get("_turn_off") or [])


class RecheckAfterEditIsNotARepeat(unittest.TestCase):
    """A re-run of the test or review AFTER the file changed is new work, not the 4th same call."""

    def ctx(self):
        return types.SimpleNamespace(s={})

    def edited(self, ctx, path="verify_unification.py"):
        return rails._advance_edit_epoch(ctx, "edit_file", {"path": path}, f"edited {path} (+1 -0)")

    def test_bash_rerun_after_an_edit_is_allowed(self):
        c = self.ctx()
        call = {"command": "python verify_unification.py 2>&1"}
        for _ in range(3):
            self.assertIsNone(rails._repeat_note(c, "bash", call))
        self.assertIn("already made this exact bash call", rails._repeat_note(c, "bash", call) or "")
        self.assertTrue(self.edited(c))
        self.assertIsNone(rails._repeat_note(c, "bash", call),
                          "the same test run AFTER the file changed must not be refused")

    def test_code_review_after_an_edit_is_allowed(self):
        c = self.ctx()
        args = {"scope": "files", "paths": ["verify_unification.py"]}
        for _ in range(3):
            self.assertIsNone(rails._repeat_note(c, "code_review", args))
        self.assertIn("already made this exact code_review call", rails._repeat_note(c, "code_review", args) or "")
        self.assertTrue(self.edited(c))
        self.assertIsNone(rails._repeat_note(c, "code_review", args),
                          "a review of the edited file must not be refused as a repeat")

    def test_a_bash_write_cannot_reset_its_own_repeat_count(self):
        c = self.ctx()
        cmd = {"command": "sed -i 's/a/b/' verify_unification.py"}
        for i in range(3):
            self.assertIsNone(rails._repeat_note(c, "bash", cmd))
            rails._advance_edit_epoch(c, "bash", cmd, "ok")   # it writes; _edit_epoch moves, a FILE edit did not
        self.assertIn("already made this exact bash call", rails._repeat_note(c, "bash", cmd) or "",
                      "only an edit_file/write_file/apply_patch makes a re-run fresh")

    def test_writes_still_advance_the_old_edit_epoch(self):
        c = self.ctx()
        self.assertTrue(rails._advance_edit_epoch(c, "bash", {"command": "sed -i s/a/b/ f"}, "ok"))
        self.assertGreater(c.s.get("_edit_epoch") or 0, 0)
        self.assertNotIn("_file_edit_epoch", c.s, "a bash write is not a file-tool edit")


class TheTurnFoldsItsOwnOldStepsAfterACut(unittest.TestCase):
    """After a cut the turn could never fold its own steps, so every retry was cut again."""

    def test_the_next_step_sees_the_turn_folded_and_still_sees_the_newest_result(self):
        tmp = tempfile.mkdtemp(prefix="gnoc-cut-")
        self.addCleanup(shutil.rmtree, tmp, True)
        saved_root = G._ACTIVE_ROOT[0]
        saved = (G.resolve, G.llm_chat, G.run_tools, G.AGENT_DIR, G.SESSIONS_DIR, G.gnoc_hf.touch)
        G._ACTIVE_ROOT[0] = tmp
        G.AGENT_DIR, G.SESSIONS_DIR = tmp, os.path.join(tmp, "sessions")
        G.gnoc_hf.touch = lambda *a, **k: None
        try:
            G.resolve = lambda role, quiet=False: ("m", "local")
            seen = []

            def calls(n):
                return [{"function": {"name": "read_file", "arguments": {"path": f"f{i}.py"}}}
                        for i in range(n)]

            replies = [
                {"role": "assistant", "content": "", "tool_calls": calls(3)},
                {"role": "assistant", "content": "", "tool_calls": calls(3)},
                {"role": "assistant", "content": "", "_cut_calls": True, "tool_calls": calls(3)},
                {"role": "assistant", "content": "done"},
            ]

            def chat(model, host, msgs, *a, **k):
                seen.append(list(msgs))
                return dict(replies.pop(0)) if replies else {"role": "assistant", "content": "done"}
            G.llm_chat = chat

            def run_tools(calls_, ctx, interactive, **k):
                return [{"role": "tool", "tool_name": c["function"]["name"], "content": "r" * 40000}
                        for c in calls_]
            G.run_tools = run_tools
            agent = G.Agent(interactive=False)
            agent.s["history"] = []
            agent.s["learn"] = False   # never touch the real lesson book from a test
            agent.turn("write the tests")

            after = seen[-1]
            self.assertTrue(any(str(m.get("content") or "").startswith(G.NOTES_TAG) for m in after),
                            "the older steps of this turn were never folded: the retry has no room")
            self.assertTrue(str(after[-1].get("content") or "").startswith("r" * 100),
                            "the newest tool result the model has not read stays whole")
        finally:
            G._ACTIVE_ROOT[0] = saved_root
            (G.resolve, G.llm_chat, G.run_tools, G.AGENT_DIR, G.SESSIONS_DIR, G.gnoc_hf.touch) = saved


if __name__ == "__main__":
    unittest.main()
