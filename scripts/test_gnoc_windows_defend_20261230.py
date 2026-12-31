"""Active defense on native Windows (the user, 2026-12-30: "actively defend this computer" read the same report five
times and then listed firewall rules). Runs on any system: the read of Windows is a stand-in."""
import copy
import os
import subprocess
import sys
import tempfile
import threading
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gnoc_agent as G  # noqa: E402
import gnoc_compat  # noqa: E402
import gnoc_modes  # noqa: E402
import gnoc_winsec as W  # noqa: E402
from gnoc_core import approval, dispatch, rails  # noqa: E402

GOOD = {"status": {"AntivirusEnabled": True, "RealTimeProtectionEnabled": True, "IsTamperProtected": True,
                   "AntivirusSignatureAge": 0, "QuickScanAge": 0, "AMRunningMode": "Normal"},
        "prefs": {}, "firewall": [{"Name": "Public", "Enabled": True}],
        "host": {"listen": [{"a": "0.0.0.0", "p": 135, "n": "svchost"}, {"a": "0.0.0.0", "p": 49664, "n": "lsass"}],
                 "rdp_denied": 1, "uac": 1, "guest": False, "update_days": 20, "startup": ["Steam", "Signal"]}}


def ctx(**s):
    return types.SimpleNamespace(s=s)


class Base(unittest.TestCase):
    def setUp(self):
        self.said, self.now = [], copy.deepcopy(GOOD)
        self.watch = W.Watch(say=self.said.append, interval=3600)
        for p in (mock.patch.object(W, "WATCH", self.watch), mock.patch.object(W, "read", lambda *a: copy.deepcopy(self.now)),
                  mock.patch.object(gnoc_compat, "IS_WINDOWS", True)):
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(self.watch.stop)


class TheTool(Base):
    def test_what_he_asks_for_is_what_it_does(self):
        for text, want in (("actively defend this computer", "watch"), ("keep watching this pc", "watch"),
                           ("monitor my laptop", "watch"), ("defend this machine", "windows"),
                           ("protect my computer", "windows"), ("scan this pc for malware", "quick_scan"),
                           ("stop defending this computer", "stop_watch"),
                           ("how do I actively defend my computer?", None), ("are you watching this pc?", None),
                           ("scan this folder for malware", None), ("write a haiku", None)):
            self.assertEqual(W.turn_action(text), want, text)

    def test_the_linux_names_are_mapped_and_nothing_is_silently_the_report(self):
        for args, want in (({"action": "auto", "op": "on"}, "watch"), ({"action": "auto", "op": "off"}, "stop_watch"),
                           ({"action": "watch"}, "watch"), ({"action": "watch", "op": "off"}, "stop_watch"),
                           ({"action": "sweep"}, "windows"), ({"action": "status"}, "windows"), ({}, "windows"),
                           ({"action": "quick-scan"}, "quick_scan")):
            self.assertEqual(dispatch._defend_repair("defend", args), ("defend", {"action": want}), args)

    def test_a_second_read_in_a_turn_says_answer_now(self):
        c = ctx()
        self.assertIn("antivirus: on", W.tool(c, "windows"))
        again = W.tool(c, "windows")
        self.assertIn("answer the user now", again)
        self.assertNotIn("antivirus: on", again)
        self.assertIn("ACTIVE DEFENSE IS ON", W.tool(c, "watch"))        # asking for more than the report still works
        self.assertIn("answer the user now", W.tool(c, "watch"))
        rails._reset_turn_rails(c.s)
        self.assertIn("antivirus: on", W.tool(c, "windows"))             # the next message reads it afresh
        self.assertIn("active defense: ON", W.tool(ctx(), "windows"))
        self.assertIn("off now", W.tool(c, "stop_watch"))
        self.assertIn("nothing to stop", W.tool(c, "stop_watch"))

    def test_the_repeat_refusal_does_not_talk_of_probes(self):
        c = ctx()
        for _ in range(3):
            self.assertIsNone(rails._repeat_note(c, "defend", {"action": "windows"}))
        text = rails._repeat_note(c, "defend", {"action": "windows"})
        self.assertIn("Answer the user now", text)
        self.assertNotIn("encoding", text)

    def test_reading_and_watching_need_no_yes_and_starting_a_scan_does(self):
        for act, asks in (("windows", False), ("watch", False), ("stop_watch", False), ("quick_scan", True),
                          ("update", True)):
            self.assertEqual(bool(approval._approval_required("defend", {"action": act}, G.Ctx({}))), asks, act)
        self.assertTrue(approval._defend_reads({"action": "watch"}))
        self.assertFalse(approval._defend_reads({"action": "stop_watch"}))   # a page it read cannot switch it off

    def test_the_prompt_offers_only_what_exists_here(self):
        text = gnoc_modes.block("defender")
        self.assertIn("defend(action=watch)", text)
        for gone in ("AUTO-DEFENSE IS ON", "defend(action=sweep)", "defend(action=respond)"):
            self.assertNotIn(gone, text)
        with mock.patch.object(gnoc_compat, "IS_WINDOWS", False):
            self.assertIn("defend(action=sweep)", gnoc_modes.block("defender"))

    def test_the_typed_command(self):
        from gnoc_tools.defend import defender_command
        self.assertIn("ACTIVE DEFENSE IS ON", defender_command(None, "auto on"))
        self.assertIn("active defense: ON", defender_command(None, ""))
        self.assertIn("off now", defender_command(None, "watch off"))


class TheWatch(Base):
    def look(self):
        self.said.clear()
        self.watch.look()
        return " / ".join(self.said)

    def test_it_says_what_changed_and_only_that(self):
        self.assertTrue(self.watch.start(GOOD))
        self.assertFalse(self.watch.start(GOOD))
        self.assertEqual(self.look(), "")
        self.now["host"]["listen"] += [{"a": "0.0.0.0", "p": 50001, "n": "lsass"}]     # Windows moving its own ports
        self.now["status"]["AntivirusSignatureAge"] = 1
        self.assertEqual(self.look(), "")
        self.now["host"]["listen"] += [{"a": "0.0.0.0", "p": 4444, "n": "nc"}, {"a": "127.0.0.1", "p": 9000, "n": "x"}]
        self.now["host"]["startup"] += ["updater32"]
        self.now["status"]["RealTimeProtectionEnabled"] = False
        text = self.look()
        for want in ("[HIGH] real-time protection is OFF", "nc started listening on port 4444", "updater32"):
            self.assertIn(want, text)
        self.assertNotIn("9000", text)
        self.assertEqual(self.look(), "", "told once")
        self.now["status"]["RealTimeProtectionEnabled"] = True
        self.assertEqual(self.look(), "")
        self.now["status"]["RealTimeProtectionEnabled"] = False
        self.assertIn("real-time protection is OFF", self.look(), "off again is news again")

    def test_a_count_going_up_is_not_news(self):
        self.now["host"]["update_days"] = 50
        self.watch.start(self.now)
        self.now["host"]["update_days"] = 51
        self.assertEqual(self.look(), "")

    def test_a_read_that_keeps_failing_is_said_once(self):
        self.watch.start(GOOD)
        with mock.patch.object(W, "read", side_effect=RuntimeError("no status")):
            self.assertEqual([bool(self.look()) for _ in range(5)], [False, False, True, False, False])

    def test_a_look_that_outlives_the_stop_says_nothing(self):
        self.watch.start(GOOD)
        ev = self.watch.ev
        self.watch.stop()
        self.now["status"]["RealTimeProtectionEnabled"] = False
        self.watch.look(ev)
        self.assertEqual(self.said, [])


class DefendersOwnJobs(Base):
    def test_a_quick_end_is_returned_and_a_late_one_is_said(self):
        done, gate = threading.Event(), threading.Event()
        self.watch.say = lambda t: (self.said.append(t), done.set())

        def run(cmd, **k):
            gate.wait(5)
            return subprocess.CompletedProcess(cmd, 0, "finished, 0 active threat(s)\n", "")
        with mock.patch.object(W, "_exe", return_value="powershell.exe"), mock.patch.dict(W._RUNNING, clear=True), \
                mock.patch.object(W.subprocess, "run", run):
            self.assertIn("still running", W.job("quick_scan", wait=0.05))
            self.assertIn("already running", W.job("quick_scan", wait=0.05))
            gate.set()
            self.assertTrue(done.wait(5))
            self.assertIn("quick scan: finished, 0 active", self.said[0])
            W._RUNNING["quick_scan"].join(5)
            self.assertIn("finished, 0 active", W.job("quick_scan", wait=5))
        fail = subprocess.CompletedProcess([], 1, "", "Access denied")
        with mock.patch.object(W, "_exe", return_value="powershell.exe"), \
                mock.patch.object(W.subprocess, "run", return_value=fail):
            self.assertIn("FAILED: Access denied", W.job("update", wait=5))


class TheTurn(Base):
    def test_actively_defend_goes_out_with_the_one_call_that_does_it(self):
        tmp = tempfile.mkdtemp()
        sent = []

        def chat(model, host, msgs, *a, **k):
            if k.get("tools"):
                sent.append(msgs[-1]["content"])
            return {"role": "assistant", "content": "It is on."}
        with mock.patch.object(G, "AGENT_DIR", tmp), mock.patch.object(G, "SESSIONS_DIR", os.path.join(tmp, "s")), \
                mock.patch.object(G, "resolve", lambda r, quiet=False: ("m", "local")), \
                mock.patch.object(G.gnoc_hf, "touch", lambda *a, **k: None), mock.patch.object(G, "llm_chat", chat):
            a = G.Agent(interactive=False)
            a.s.update(history=[], mode="defender")
            a.turn("actively defend this computer")
        self.assertIn("call defend(action=watch) once", sent[0])
        self.assertNotIn("action=sweep", sent[0])


class TheRulesReachTheModel(unittest.TestCase):
    """detect() skipped the defender where os.name is "nt", so a typed order there came without the Windows rules. The
    tests above fake only gnoc_compat.IS_WINDOWS and did not see it; CI's real Windows did (2026-12-31)."""

    def test_a_defense_order_is_defender_work_on_real_windows(self):
        import gnoc_modes
        with mock.patch.object(gnoc_modes.os, "name", "nt"), mock.patch.object(gnoc_compat, "IS_WINDOWS", True):
            mode = gnoc_modes.detect("defend this machine")
            self.assertEqual(mode, "defender")
            self.assertIn("on a Windows computer", gnoc_modes.block(mode))
            self.assertIsNone(gnoc_modes.detect("how were the pyramids built?"))

    def test_the_typed_slash_command_is_not_refused_on_real_windows(self):
        """An older branch in front of it answered "not available on native Windows yet"."""
        import gnoc_agent as G
        from gnoc_core import commands
        got = []
        agent = types.SimpleNamespace(ctx=ctx(), s={}, _typed_line=None)
        with mock.patch.object(os, "name", "nt"), mock.patch.object(gnoc_compat, "IS_WINDOWS", True), \
                mock.patch.object(G, "defender_cmd", lambda _a, rest: got.append(rest)):
            commands.handle_slash(agent, "/defender watch", False)
        self.assertEqual(got, ["watch"])


if __name__ == "__main__":
    unittest.main()
