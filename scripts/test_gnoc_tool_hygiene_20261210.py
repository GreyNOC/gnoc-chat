"""2026-12-10: "check the security of this machine" ran the website tools (no machine tool on native Windows), put
the same site_redteam call to the user four times, and ended on a call written in its own XML syntax as text."""
import os
import sys
import types
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import gnoc_agent as G  # noqa: E402
import gnoc_winsec as W  # noqa: E402
from gnoc_core import dispatch, fit, intent, rails  # noqa: E402


def _tools(*names):
    return [G.TOOLS[n][1] for n in names if n in G.TOOLS]


class ThisMachineIsNotTheSite(unittest.TestCase):
    def test_machine_words_route_away_from_the_site(self):
        for text in ("check the cyber of this machine", "is my PC secure?", "harden this computer",
                     "scan my laptop for problems", "check this windows box"):
            self.assertTrue(fit.about_this_machine(text), text)

    def test_the_site_named_keeps_the_site_tools(self):
        for text in ("is the site secure?", "red team my website", "check this machine and the site",
                     "how is prod", "run site_status"):
            self.assertFalse(fit.about_this_machine(text), text)

    def test_unrelated_text_is_not_about_this_machine(self):
        for text in ("", "what is a red team", "write a poem about the sea"):
            self.assertFalse(fit.about_this_machine(text), text)


class WindowsDefendIsReadOnly(unittest.TestCase):
    def test_any_defend_action_becomes_the_windows_read_on_native_windows(self):
        with mock.patch("gnoc_compat.IS_WINDOWS", True):
            for args in ({"action": "sweep"}, {"action": "respond", "apply": True, "ids": ["1"]}, {}):
                self.assertEqual(dispatch._defend_repair("defend", args), ("defend", {"action": "windows"}))

    def test_other_platforms_keep_their_actions(self):
        with mock.patch("gnoc_compat.IS_WINDOWS", False):
            self.assertEqual(dispatch._defend_repair("defend", {"action": "sweep"}), ("defend", {"action": "sweep"}))

    def test_host_findings(self):
        bad = {"listen": [{"a": "0.0.0.0", "p": 3389, "n": "svchost"}, {"a": "127.0.0.1", "p": 5985, "n": "x"},
                          {"a": "::", "p": 445, "n": "System"}],
               "rdp_denied": 0, "uac": 0, "smb1": True, "guest": True, "update_days": 120}
        text = " | ".join(w for _, w, _ in W.host_findings(bad))
        for want in ("Remote Desktop (port 3389", "Remote Desktop is turned on", "User Account Control is OFF",
                     "SMBv1", "Guest account", "120 days old"):
            self.assertIn(want, text)
        self.assertNotIn("5985", text)   # bound to loopback only: not a door in
        self.assertNotIn("445", text)    # file sharing on every interface is normal on Windows

    def test_values_not_read_are_never_findings_or_safe(self):
        unread = {"listen": [], "rdp_denied": None, "uac": None, "smb1": None, "guest": None, "update_days": None}
        self.assertEqual(W.host_findings(unread), [])
        text = W.render({"host": dict(unread, listen=[{"a": "::", "p": 135, "n": "svchost"}])}, [])
        self.assertIn("not read", text)
        self.assertIn("1 port(s) on every interface (135 svchost)", text)

    def test_single_listener_object_and_good_host(self):
        good = {"listen": {"a": "127.0.0.1", "p": 11434, "n": "engine"}, "rdp_denied": 1, "uac": 1,
                "smb1": False, "guest": False, "update_days": 3, "startup": "OneDrive"}
        self.assertEqual(W.host_findings(good), [])
        text = W.render({"host": good}, [])
        self.assertIn("remote desktop: off", text)
        self.assertIn("start-up entries (Run keys): OneDrive", text)

    def test_a_failed_read_is_said_not_hidden(self):
        if "t_defend_windows" not in vars(G):
            self.skipTest("the Windows defend is defined only on native Windows")
        with mock.patch.object(W, "check", side_effect=RuntimeError("PowerShell gave no status")):
            self.assertIn("could not read Windows Security", G.t_defend_windows(None))


class ApprovalToolsRepeatOnce(unittest.TestCase):
    def _ctx(self):
        return types.SimpleNamespace(s={})

    def test_second_identical_ask_is_refused(self):
        ctx, args = self._ctx(), {"checks": "all", "area": "site", "confirm": True}
        self.assertTrue(rails._always_asks("site_redteam"))
        self.assertIsNone(rails._repeat_note(ctx, "site_redteam", args))
        self.assertIn("you already made this exact site_redteam call", rails._repeat_note(ctx, "site_redteam", args))

    def test_different_arguments_are_a_new_call(self):
        ctx = self._ctx()
        self.assertIsNone(rails._repeat_note(ctx, "site_redteam", {"checks": "headers"}))
        self.assertIsNone(rails._repeat_note(ctx, "site_redteam", {"checks": "cookies"}))

    def test_reads_and_verification_keep_the_general_limit(self):
        for name in ("site_status", "run_tests", "generate_image", "edit_file"):
            self.assertFalse(rails._always_asks(name), name)
        ctx = self._ctx()
        for _ in range(G.REPEAT_LIMIT):
            self.assertIsNone(rails._repeat_note(ctx, "site_status", {"section": "all"}))
        self.assertIn("refused", rails._repeat_note(ctx, "site_status", {"section": "all"}))


class NativeXmlCallsAreMade(unittest.TestCase):
    CALL = ("The site's not answering on loopback. Let me run the full security checks:\n"
            "<tool_call> <function=site_status> <parameter=section> all </parameter> </function> </tool_call>")

    def test_trailing_call_in_its_own_syntax_is_made(self):
        calls, rest = intent.native_xml_calls(self.CALL, _tools("site_status", "read_file"))
        self.assertEqual([c["function"] for c in calls], [{"name": "site_status", "arguments": {"section": "all"}}])
        self.assertEqual(rest, "The site's not answering on loopback. Let me run the full security checks:")

    def test_values_are_typed(self):
        text = ("<tool_call><function=site_redteam><parameter=checks>headers</parameter>"
                "<parameter=confirm>true</parameter></function></tool_call>")
        calls, _ = intent.native_xml_calls(text, _tools("site_redteam"))
        self.assertIs(calls[0]["function"]["arguments"]["confirm"], True)

    def test_not_offered_unknown_argument_or_bad_enum_makes_nothing(self):
        self.assertEqual(intent.native_xml_calls(self.CALL, _tools("read_file"))[0], [])
        odd = self.CALL.replace("<parameter=section>", "<parameter=sektion>").replace("</parameter>", "</parameter>")
        self.assertEqual(intent.native_xml_calls(odd, _tools("site_status"))[0], [])
        if "defend" in G.TOOLS and G.TOOLS["defend"][1]["function"]["parameters"]["properties"]["action"].get("enum"):
            bad = "<tool_call><function=defend><parameter=action>wipe</parameter></function></tool_call>"
            self.assertEqual(intent.native_xml_calls(bad, _tools("defend"))[0], [])

    def test_a_call_quoted_mid_answer_is_not_made(self):
        text = self.CALL + "\n\nThat is the call I would make; tell me if you want it."
        self.assertEqual(intent.native_xml_calls(text, _tools("site_status"))[0], [])

    def test_json_in_prose_is_still_only_detected(self):
        text = '```json\n{"name": "site_status", "arguments": {"section": "all"}}\n```'
        self.assertEqual(intent.native_xml_calls(text, _tools("site_status"))[0], [])
        self.assertTrue(intent.text_tool_calls(text))


if __name__ == "__main__":
    unittest.main()
