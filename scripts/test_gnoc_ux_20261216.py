#!/usr/bin/env python3
"""2026-12-16: UX fixes from a customer chat session.

The customer was shown a hunt plan ending "say the word and I'll start at step 1 and 2" and asked
"do i have to approve each step?". The same transcript called an empty hunt index a broken blocker, and
called pay_check a prerequisite for an endpoint hunt that has no bounty program behind it. These tests pin
the wording and behaviour fixes: every prompt says what asks and what does not, the endpoint summary and a
typed hunt order print the same answer, an endpoint hunt never reports "0 bounty rows" or queries HackerOne,
an endpoint prompt says not to run pay_check and not to tell the person to edit SCOPE.txt, and a workspace
without .hunt-index/hunts.db no longer advertises hunt_search as if it had past hunts.
"""
import inspect
import os
import shutil
import sys
import tempfile
import types
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gnoc_agent as G  # noqa: E402
import gnoc_endpoint as E  # noqa: E402
import gnoc_hunt as H  # noqa: E402
import gnoc_pay as P  # noqa: E402
from gnoc_core import approval as A  # noqa: E402
from gnoc_core import cli  # noqa: E402
from gnoc_core.prompts import workspace_text  # noqa: E402
from test_gnoc_endpoint_hunt import _FakeAgent, _SAY_NAMES, _Say, _ws  # noqa: E402

HOST = "chat.ux-approval-demo.net"
URL = "https://" + HOST + "/"


class PromptRules(unittest.TestCase):
    def test_every_stance_explains_what_asks(self):
        for name in ("SHARED_RULES", "SYSTEM", "GENERAL_SYSTEM", "CODE_SYSTEM", "PLAIN_SYSTEM"):
            text = " ".join(getattr(G, name).split())   # wrapped prompt lines read as one paragraph
            self.assertIn("HOW APPROVALS WORK", text, name)
            self.assertIn("does NOT approve each step", text, name)
            self.assertIn("in-scope HTTP GET / HEAD / OPTIONS", text, name)
            self.assertIn('Do not end a routine plan with "say', text, name)

    def test_the_display_hints_do_not_drift(self):
        self.assertEqual(E.APPROVAL_HINT, A.APPROVAL_HINT)
        self.assertIn("reads and in-scope GET probes run on their own", A.APPROVAL_HINT)
        self.assertIn("writes, shell and non-GET ask", A.APPROVAL_HINT)

    def test_the_startup_line_says_what_auto_approve_off_means(self):
        src = inspect.getsource(cli.repl)
        self.assertIn("off (reads run; writes/shell/non-GET ask)", src)
        self.assertIn("ON (writes/shell/non-GET run)", src)


class EndpointApprovalHint(unittest.TestCase):
    def setUp(self):
        self.ws = _ws()
        self.saved_ws = G.WS
        G.WS = self.ws
        _Say.said = []
        self.saved_say = {n: G.__dict__.get(n) for n in _SAY_NAMES}
        for n in _SAY_NAMES:
            G.__dict__[n] = _Say()
        self.saved_shot = G.t_http_request
        G.t_http_request = lambda ctx, url, **kw: "HTTP 200 | stub capture (tests never touch the wire)"

    def tearDown(self):
        G.t_http_request = self.saved_shot
        for n, v in self.saved_say.items():
            G.__dict__[n] = v
        G.WS = self.saved_ws
        shutil.rmtree(os.path.dirname(self.ws), ignore_errors=True)

    def test_the_endpoint_summary_answers_the_question(self):
        got = E.authorize(URL, line="hunt " + URL, source="chat", ws=self.ws)
        self.assertTrue(got["ok"], got)
        text = E.summary(got["program"], self.ws)
        self.assertIn("approvals: " + E.APPROVAL_HINT, text)
        self.assertIn("reads and in-scope GET probes run on their own", text)

    def test_a_typed_hunt_order_prints_the_hint_before_it_starts(self):
        agent = _FakeAgent()
        req = cli.endpoint_hunt_request("hunt " + URL)
        self.assertTrue(cli.endpoint_then_hunt(agent, req))
        joined = "\n".join(_Say.said)
        self.assertIn("approvals: " + E.APPROVAL_HINT, joined)

    def test_an_on_auto_order_says_auto_not_the_ask_line(self):
        agent = _FakeAgent()
        req = cli.endpoint_hunt_request("hunt " + URL + " on auto")
        self.assertTrue(cli.endpoint_then_hunt(agent, req))
        joined = "\n".join(_Say.said)
        self.assertNotIn("approvals: " + E.APPROVAL_HINT, joined)
        self.assertIn("auto-approve ON", joined)


class EndpointPayability(unittest.TestCase):
    def setUp(self):
        self.ws = _ws()
        self.saved = (G.WS, E.WS, P.WS, H.WS)
        G.WS = E.WS = P.WS = H.WS = self.ws
        got = E.authorize(URL, line="hunt " + URL, source="chat", ws=self.ws)
        self.assertTrue(got["ok"], got)
        self.handle = got["program"]

    def tearDown(self):
        G.WS, E.WS, P.WS, H.WS = self.saved
        shutil.rmtree(os.path.dirname(self.ws), ignore_errors=True)

    def test_pay_summary_is_not_applicable_not_zero_rows(self):
        text = P.summary(self.handle)
        self.assertIn("not applicable", text)
        self.assertNotIn("0 bounty row", text)
        self.assertIn("do not call pay_check", text)

    def test_pay_check_short_circuits_without_a_hackerone_lookup(self):
        called = []
        with mock.patch.object(P, "h1_team", lambda *a, **k: called.append(a)):
            out = G.t_pay_check(types.SimpleNamespace(program=self.handle, s={}), program=self.handle,
                                refresh=True)
        self.assertIn("not applicable", out)
        self.assertEqual(called, [], "an endpoint hunt must not trigger a platform lookup")

    def test_hunt_brief_carries_the_endpoint_note(self):
        saved_brief = H.brief
        H.brief = lambda prog, cap=7000: "SCOPE ..."
        try:
            with mock.patch.object(G, "resolve_program", lambda p: p):
                out = G.t_hunt_brief(types.SimpleNamespace(program=self.handle, s={}), self.handle)
        finally:
            H.brief = saved_brief
        self.assertIn("not applicable", out)
        self.assertNotIn("0 bounty row", out)

    def test_endpoint_prompt_skips_payability_and_scope_editing(self):
        block = G._endpoint_block(types.SimpleNamespace(program=self.handle, s={}))
        self.assertIn("PAYABILITY: not applicable", block)
        self.assertIn("do not call pay_check", block)
        self.assertIn("never edit SCOPE.txt", block)
        self.assertNotIn("0 bounty row", block)


class WorkspaceText(unittest.TestCase):
    def test_no_hunt_search_promise_without_an_index(self):
        ws = tempfile.mkdtemp(prefix="gnoc-uxtext-")
        try:
            os.makedirs(os.path.join(ws, "targets", "endpoint-x"))
            text = workspace_text(ws, "targets/endpoint-x/")
            self.assertNotIn("past hunts via hunt_search", text)
            self.assertIn("no hunt index yet", text)
            os.makedirs(os.path.join(ws, ".hunt-index"))
            with open(os.path.join(ws, ".hunt-index", "hunts.db"), "wb"):
                pass
            text = workspace_text(ws, "targets/endpoint-x/")
            self.assertIn("past hunts via hunt_search", text)
            self.assertNotIn("no hunt index yet", text)
        finally:
            shutil.rmtree(ws, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
