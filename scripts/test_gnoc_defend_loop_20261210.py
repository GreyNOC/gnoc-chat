#!/usr/bin/env python3
"""Regressions from a native Windows "check this machine" defend run (2026-12-10): every PowerShell command naming
$HOME failed with "bad escape \\U", bg was asked three times for a process that was never started, the tools-off
guard was answered as if the user had said it, and a reply cut for repetition was shown as the answer.
Stdlib unittest, temp dirs only, no model, no network.

    python3 -m pytest -q scripts/test_gnoc_defend_loop_20261210.py
"""
import os
import shutil
import sys
import tempfile
import unittest
import unittest.mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gnoc_agent as G  # noqa: E402
import gnoc_bg  # noqa: E402
import gnoc_secrets  # noqa: E402
from gnoc_core import agent as A  # noqa: E402
from gnoc_core import session as S  # noqa: E402

WIN_HOME = "C:\\Users\\someone"


class AWindowsHomeIsNotAReplacementTemplate(unittest.TestCase):
    def test_a_command_naming_home_does_not_raise_on_a_windows_home(self):
        with unittest.mock.patch.object(gnoc_secrets.os.path, "expanduser",
                                        side_effect=lambda p: p.replace("~", WIN_HOME, 1)):
            for cmd in ("Get-ChildItem $HOME -Force", "Get-Content ${HOME}\\notes.txt", "dir $HOME\\Desktop"):
                with self.subTest(cmd=cmd):
                    self.assertFalse(gnoc_secrets.shell_reads_secret(cmd))

    def test_a_credential_store_under_home_is_still_refused(self):
        with unittest.mock.patch.object(gnoc_secrets.os.path, "expanduser",
                                        side_effect=lambda p: p.replace("~", WIN_HOME, 1)):
            self.assertTrue(gnoc_secrets.shell_reads_secret("cat $HOME/.ssh/id_ed25519"))


class ANameNeverStartedSaysNothingWasStarted(unittest.TestCase):
    def setUp(self):
        self.saved = dict(gnoc_bg._PROCS)
        gnoc_bg._PROCS.clear()

    def tearDown(self):
        gnoc_bg._PROCS.clear()
        gnoc_bg._PROCS.update(self.saved)

    def test_output_send_and_stop_say_nothing_was_started(self):
        for ok, text in (gnoc_bg.output("defend-audit"), gnoc_bg.send("defend-audit", "x"),
                         gnoc_bg.stop("defend-audit")):
            self.assertFalse(ok)
            self.assertIn("no background process named 'defend-audit'", text)
            self.assertIn("nothing was started in the background in this chat", text)

    def test_a_wrong_name_lists_what_was_started(self):
        gnoc_bg._PROCS["web"] = {}
        ok, text = gnoc_bg.output("defend-audit")
        self.assertFalse(ok)
        self.assertIn("started in this chat: web", text)
        self.assertNotIn("nothing was started", text)


class GnocNoticesAreNotTheUsersWords(unittest.TestCase):
    def test_only_messages_after_the_turns_own_are_marked_once(self):
        earlier = {"role": "user", "content": "an earlier request"}
        own = {"role": "user", "content": "check this machine"}
        nudge = {"role": "user", "content": "Stop calling tools: ..."}
        receipts = {"role": "user", "content": "[RECEIPTS (harness) - ...]\nline"}
        msgs = [earlier, {"role": "assistant", "content": "ok"}, own, {"role": "tool", "content": "refused"},
                nudge, receipts]
        A._mark_notices(msgs, own)
        A._mark_notices(msgs, own)   # every step marks again: never twice
        self.assertEqual(earlier["content"], "an earlier request")
        self.assertEqual(own["content"], "check this machine")
        self.assertEqual(nudge["content"], A.NOTICE + "Stop calling tools: ...")
        self.assertTrue(receipts["content"].startswith("[RECEIPTS"))
        self.assertEqual(msgs[3]["content"], "refused")

    def test_a_marked_notice_never_titles_a_saved_chat(self):
        self.assertEqual(S._own_text(A.NOTICE + "Stop calling tools: 8 of your calls"), "")


class TheGuardAndTheLoopCut(unittest.TestCase):
    """Whole scripted turns through the real loop: a fake model, a temp workspace, nothing run on this machine."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="gnoc-loop-")
        self.saved = (G._ACTIVE_ROOT[0], G.SKIP_PERMS[0], G.resolve, G.llm_chat, G.say, list(G._SUDO_OK))
        G._ACTIVE_ROOT[0] = self.tmp
        G.SKIP_PERMS[0] = True
        G._SUDO_OK[:] = [False]
        G.resolve = lambda role, quiet=False: ("smoke-model", "local")
        self.said = []
        G.say = lambda *a, **k: self.said.append(" ".join(str(x) for x in a))

    def tearDown(self):
        G._ACTIVE_ROOT[0], G.SKIP_PERMS[0], G.resolve, G.llm_chat, G.say, sudo = self.saved
        G._SUDO_OK[:] = sudo
        shutil.rmtree(self.tmp, ignore_errors=True)

    @staticmethod
    def call(name, **args):
        return {"role": "assistant", "content": "", "tool_calls": [{"function": {"name": name, "arguments": args}}]}

    def _turn_seeing(self, words, script):
        seen, calls = [], []
        steps = list(script)

        def llm(model, host, msgs, *a, **k):
            calls.append([dict(m) for m in msgs])
            seen.append(str(next(m["content"] for m in reversed(msgs) if m.get("role") == "user")))
            return dict(steps.pop(0)) if steps else {"role": "assistant", "content": "DONE (exhausted)"}
        G.llm_chat = llm
        agent = self.last_agent = G.Agent(interactive=False)
        agent.s["self_review"] = False
        agent.s["learn"] = False
        agent.s["_typed"] = words
        return agent.turn(words) or "", seen, calls

    def test_the_tools_off_guard_is_a_gnoc_notice_in_the_third_person(self):
        misses = [self.call("read_file", path=f"nope{i}.txt") for i in range(9)]
        ans, seen, _ = self._turn_seeing("what is in the notes files here", misses + [
            {"role": "assistant", "content": "DONE: there are no notes files here."}])
        guard = [x for x in seen if "Stop calling tools" in x]
        self.assertTrue(guard, seen[-3:])
        self.assertTrue(guard[0].startswith(A.NOTICE), guard[0][:120])
        self.assertNotIn("Answer me", guard[0])
        self.assertIn("the user's request", guard[0])
        own = [m for m in self.last_agent.s["history"] if m.get("role") == "user"][0]
        self.assertEqual(own["content"], "what is in the notes files here")
        self.assertIn("no notes files", ans)

    def test_a_reply_cut_for_repetition_is_asked_again_and_never_shown(self):
        looped = {"role": "assistant", "_degenerate": True,
                  "content": "This looks fine. Hmm... Let me re-read. Hmm... Let me re-read.\n\n[cut: the model "
                             "started repeating itself and was not going to stop.]"}
        ans, seen, calls = self._turn_seeing("check this machine", [
            looped, {"role": "assistant", "content": "DONE: one listening port, 445, open to the LAN."}])
        self.assertIn("445", ans)
        self.assertEqual(len(calls), 2)
        self.assertTrue(seen[1].startswith(A.NOTICE) and "started repeating itself" in seen[1], seen[1][:160])
        said = [str(m.get("content")) for m in self.last_agent.s["history"] if m.get("role") == "assistant"]
        self.assertFalse(any("Let me re-read" in x or "[cut:" in x for x in said), said)
        self.assertTrue(any("repeating itself" in x for x in self.said), self.said)
        self.assertFalse(any("_degenerate" in m for m in self.last_agent.s["history"]))

    def test_a_second_loop_ends_the_turn_on_a_plain_line(self):
        looped = {"role": "assistant", "_degenerate": True, "content": "Hmm. Hmm. Hmm.\n\n[cut: repeating]"}
        ans, _, calls = self._turn_seeing("check this machine", [looped, looped, looped, looped])
        self.assertEqual(len(calls), 2, "asked once more, never a third time")
        self.assertIn("repeated itself twice", ans)
        self.assertNotIn("Hmm", ans)


if __name__ == "__main__":
    unittest.main()
