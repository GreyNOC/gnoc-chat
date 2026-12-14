#!/usr/bin/env python3
"""2026-12-14 hunt transcript: the hunt must not get stuck refusing its own tool calls.

Four failures from the operator's run are pinned here:
  * "hello, please hunt chat.example.com" was not read as an endpoint order, so it became a general chat
    turn that called the local site tools;
  * probe_matrix passed A/B before any account existed, got "no saved identity", and the model repeated it;
  * provision pair reported 0 of 2 because both signups died on NoneType (the page probe returned None);
  * once a loop breaker switched every tool off, the turn still pushed the model to "carry out the plan"
    and "act or decide", so it wrote <tool_call> text over and over.

Stdlib unittest, temp dirs only, no network, no model.

    python3 -m pytest -q scripts/test_gnoc_hunt_refusal_20261214.py
"""
import contextlib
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


class NaturalLanguageEndpointOrders(unittest.TestCase):
    HOST = "chat.endpoint-nl-demo.net"

    def test_a_greeting_before_hunt_is_the_hunt_order(self):
        from gnoc_core import cli
        req = cli.endpoint_hunt_request("hello, please hunt " + self.HOST)
        self.assertIsNotNone(req)
        self.assertEqual(req["endpoints"][0]["host"], self.HOST)
        self.assertTrue(req["loop"], "a greeting does not turn 'hunt <host>' into a question turn")
        self.assertTrue(E.wants_loop("hello, please hunt " + self.HOST))

    def test_can_you_hunt_is_an_order_even_with_a_question_mark(self):
        from gnoc_core import cli
        req = cli.endpoint_hunt_request("hi, can you hunt " + self.HOST + "?")
        self.assertIsNotNone(req)
        self.assertEqual(req["endpoints"][0]["host"], self.HOST)
        self.assertTrue(req["loop"])

    def test_a_plain_probe_order_with_greeting_mints_without_looping(self):
        from gnoc_core import cli
        req = cli.endpoint_hunt_request(
            "good morning, please probe " + self.HOST + "/v1/orders for IDOR")
        self.assertIsNotNone(req)
        self.assertEqual(req["endpoints"][0]["host"], self.HOST)
        self.assertFalse(req["loop"])

    def test_questions_mentions_statements_and_negations_stay_out(self):
        from gnoc_core import cli
        for line in (
            "what does https://" + self.HOST + "/ return?",
            "hello, what does https://" + self.HOST + "/ return?",
            "the docs live at https://" + self.HOST + "/",
            "hello, is " + self.HOST + " down",
            self.HOST + " is down",
            "do not hunt " + self.HOST,
            "hello, please hunt globex",
        ):
            self.assertIsNone(cli.endpoint_hunt_request(line), line)


    def test_a_question_about_a_site_is_not_an_order(self):
        """QAQC 2026-12-14: the lead-ins made "can you check whether <host> is down?" an order, which minted an
        authorized engagement out of a question. A question is an order only with a testing verb."""
        from gnoc_core import cli
        for line in ("can you check whether " + self.HOST + " is down?",
                     "could you look at " + self.HOST + "?",
                     "hi, can you test " + self.HOST + "?",
                     "would you try " + self.HOST + "?"):
            self.assertIsNone(cli.endpoint_hunt_request(line), line)
        for line in ("can you probe " + self.HOST + "?", "could you scan " + self.HOST + "?",
                     "hi, can you hunt " + self.HOST + "?"):
            self.assertIsNotNone(cli.endpoint_hunt_request(line), line)


class NoIdentitiesMatrix(unittest.TestCase):
    def setUp(self):
        self.ctx = G.Ctx({"program": "tprog"})
        self.variant_arms = []

        def variants(url, method, ids, writes):
            self.variant_arms.append(dict(ids))
            return [("none", "GET", url, {})]

        self._patch(G, "_program_gate", lambda p, u: ({}, None))
        self._patch(G, "_ghost_strict", lambda ctx, p, u: None)
        self._patch(G, "_first_touch", lambda ctx, p, u: "")
        self._patch(G, "_lead_probe_gate", lambda ctx, p, h, n, thin: ("", None))
        self._patch(G, "_matrix_budget_left", lambda p, h: None)
        self._patch(G, "_matrix_wall", lambda p, u, h: "")
        self._patch(G, "_identity_premise_refusal", lambda *a, **k: "")
        self._patch(G, "_send", lambda *a, **k: (types.SimpleNamespace(status=200), "raw/x.json"))
        self._patch(G.gnoc_probe, "variants", variants)
        self._patch(G.gnoc_probe, "fingerprint", lambda r: "HTTP 200")
        self._patch(G.gnoc_probe, "summarize", lambda rows: ("TABLE", len(rows)))
        self._patch(G.gnoc_hunt, "log_probe", lambda *a, **k: None)

    def _patch(self, obj, name, value):
        p = mock.patch.object(obj, name, value)
        p.start()
        self.addCleanup(p.stop)

    @staticmethod
    def _missing(names):
        raise KeyError("no saved identity " + ", ".join(names) + " for tprog")

    def test_no_saved_identities_runs_unauth_arms_instead_of_refusing(self):
        self._patch(G.gnoc_ident, "load", lambda p: {})
        self._patch(G.gnoc_ident, "headers_for", lambda p, names: self._missing(names))
        out = G.t_probe_matrix(self.ctx, "https://chat.endpoint-demo.test/", program="tprog",
                               identities=["A", "B"])
        self.assertIn("no research identities are saved for tprog yet", out)
        self.assertIn("ran its unauth arms only", out)
        self.assertIn("TABLE", out)
        self.assertTrue(self.variant_arms, "the unauth matrix still fired")
        self.assertNotIn("A", self.variant_arms[0])
        self.assertNotIn("B", self.variant_arms[0])

    def test_a_missing_name_among_saved_identities_is_still_refused(self):
        self._patch(G.gnoc_ident, "load", lambda p: {"A": {"headers": {"Cookie": "sid=1"}}})
        self._patch(G.gnoc_ident, "headers_for", lambda p, names: self._missing(names))
        out = G.t_probe_matrix(self.ctx, "https://chat.endpoint-demo.test/", program="tprog",
                               identities=["C"])
        self.assertTrue(out.startswith("no saved identity C"), out)
        self.assertEqual(self.variant_arms, [])


class ProgramHandlesResolveWhenUnambiguous(unittest.TestCase):
    def setUp(self):
        self.ws = os.path.join(tempfile.mkdtemp(prefix="gnoc-handles-"), ".gnoc")
        os.makedirs(os.path.join(self.ws, "targets"))

    def tearDown(self):
        shutil.rmtree(os.path.dirname(self.ws), ignore_errors=True)

    def _target(self, handle):
        d = os.path.join(self.ws, "targets", handle)
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "SCOPE.txt"), "w") as fh:
            fh.write("=api.example-demo.test\n")
        return handle

    def test_endpoint_abbreviation_resolves_to_the_only_engagement(self):
        handle = self._target("endpoint-chat.example-demo.test")
        self.assertEqual(E.resolve_handle("endpoint", self.ws), handle)
        self.assertEqual(E.resolve_handle("endpoint-chat", self.ws), handle)

    def test_an_ambiguous_abbreviation_is_not_guessed(self):
        self._target("endpoint-a.example-demo.test")
        self._target("endpoint-b.example-demo.test")
        self.assertEqual(E.resolve_handle("endpoint", self.ws), "")
        self.assertEqual(E.resolve_handle("nope", self.ws), "")

    def test_an_endpoint_host_resolves_to_its_handle(self):
        host = "chat.alias-demo.test"
        got = E.authorize("https://" + host + "/", line="hunt " + host, source="chat", ws=self.ws)
        self.assertTrue(got["ok"], got)
        self.assertEqual(E.resolve_handle(host, self.ws), got["program"])

    def test_probe_matrix_uses_the_resolved_handle(self):
        handle = self._target("endpoint-chat.example-demo.test")
        c = G.Ctx({"program": handle})
        seen = []
        with mock.patch.object(G, "WS", self.ws), \
                mock.patch.object(G, "_program_gate", lambda p, u: ({}, None)), \
                mock.patch.object(G, "_ghost_strict", lambda ctx, p, u: None), \
                mock.patch.object(G, "_first_touch", lambda ctx, p, u: ""), \
                mock.patch.object(G, "_lead_probe_gate", lambda *a, **k: ("", None)), \
                mock.patch.object(G, "_matrix_budget_left", lambda p, h: None), \
                mock.patch.object(G, "_matrix_wall", lambda p, u, h: ""), \
                mock.patch.object(G, "_identity_premise_refusal", lambda *a, **k: ""), \
                mock.patch.object(G, "_identity_arms", lambda p, i: (seen.append(p), {})[1]), \
                mock.patch.object(G, "_send", lambda *a, **k: (types.SimpleNamespace(status=200), "raw/x.json")), \
                mock.patch.object(G.gnoc_probe, "variants", lambda u, m, ids, w: [("none", "GET", u, {})]), \
                mock.patch.object(G.gnoc_probe, "fingerprint", lambda r: "HTTP 200"), \
                mock.patch.object(G.gnoc_probe, "summarize", lambda rows: ("TABLE", len(rows))), \
                mock.patch.object(G.gnoc_hunt, "log_probe", lambda *a, **k: None):
            out = G.t_probe_matrix(c, "https://chat.example-demo.test/", program="endpoint")
        self.assertIn("TABLE", out)
        self.assertEqual(seen, [handle])


class ProvisionBrowserNone(unittest.TestCase):
    def setUp(self):
        import bbtools.lib_provision as L
        self.L = L

    def test_mailtm_null_payloads_are_empty_not_none_crashes(self):
        self.assertEqual(self.L._members(None), [])
        self.assertEqual(self.L._members({"hydra:member": None}), [])
        self.assertEqual(self.L._members(None and []), [])
        self.assertEqual(self.L.msg_body(None), "")
        self.assertEqual(self.L.links(None), [])

    def _browser_for(self, page):
        @contextlib.contextmanager
        def fake_browser(**_kw):
            yield types.SimpleNamespace(new_page=lambda: page)
        return fake_browser

    def test_a_page_whose_form_probe_returns_none_reports_no_form(self):
        class Page:
            def evaluate(self, _expr):
                return None

            def wait_for_timeout(self, _ms):
                pass
        import bbtools.lib_browser as B
        with mock.patch.object(B, "browser", self._browser_for(Page())), \
                mock.patch.object(B, "clear_wall", lambda *a, **k: ""), \
                mock.patch.object(B, "dump_state", lambda *a, **k: ""), \
                mock.patch.object(self.L, "TempInbox", side_effect=AssertionError("no inbox for no form")):
            out = self.L.browser_register("https://shop.example-demo.test/", handle=None)
        self.assertEqual(out["status"], "no-form")
        self.assertIn("no signup form could be read", out["note"])
        self.assertIsNone(out["state_path"])

    def test_a_page_with_no_signup_fields_returns_no_form_without_waiting(self):
        class Page:
            def evaluate(self, _expr):
                return {"fields": None, "captcha": None, "submit": None}

            def wait_for_timeout(self, _ms):
                pass
        import bbtools.lib_browser as B
        with mock.patch.object(B, "browser", self._browser_for(Page())), \
                mock.patch.object(B, "clear_wall", lambda *a, **k: ""), \
                mock.patch.object(B, "dump_state", lambda *a, **k: ""), \
                mock.patch.object(self.L, "TempInbox", side_effect=AssertionError("no inbox for no form")):
            out = self.L.browser_register("https://shop.example-demo.test/", handle=None)
        self.assertEqual(out["status"], "no-form")
        self.assertIn("no signup form fields found", out["note"])


class ToolsOffEndsTheTurn(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="gnoc-tools-off-")
        self.said = []
        self.patches = [
            mock.patch.object(G, "AGENT_DIR", self.tmp),
            mock.patch.object(G, "SESSIONS_DIR", os.path.join(self.tmp, "sessions")),
            mock.patch.object(G, "say", lambda *a, **k: self.said.append(" ".join(str(x) for x in a))),
            mock.patch.object(G, "resolve", lambda role, quiet=False: ("m", "local")),
            mock.patch.object(G.gnoc_hf, "touch", lambda *a, **k: None),
        ]
        for p in self.patches:
            p.start()
        self.saved_root = G._ACTIVE_ROOT[0]
        G._ACTIVE_ROOT[0] = self.tmp

    def tearDown(self):
        G._ACTIVE_ROOT[0] = self.saved_root
        for p in reversed(self.patches):
            p.stop()
        G.INTERRUPT.clear()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _turn(self, scripted, run_tools, request="fix the null-pointer crash in foo.py"):
        with mock.patch.object(G, "llm_chat", scripted), mock.patch.object(G, "run_tools", run_tools):
            a = G.Agent(interactive=False)
            a.s["learn"] = False
            return a.turn(request)

    def test_all_tools_off_accepts_the_answer_instead_of_nudging(self):
        calls = []

        def scripted(model, host, msgs, *_a, **k):
            calls.append(k.get("tools"))
            if len(calls) == 1:
                return {"role": "assistant", "content": "", "tool_calls": [
                    {"id": "c1", "function": {"name": "read_file", "arguments": {"path": "foo.py"}}}]}
            return {"role": "assistant", "content":
                    "Here is the plan:\n1. Fix foo.py\n2. Run the tests.\nI will start with the edit."}

        refusals = [{"role": "tool", "tool_name": "read_file",
                     "content": "refused: you already made this exact read_file call 3 times."}
                    for _ in range(8)]
        ans = self._turn(scripted, lambda *a, **k: list(refusals))
        self.assertEqual(len(calls), 2, "with every tool off the turn ends on the answer, no plan nudge")
        self.assertEqual(calls[1], [], "the second model call is given no tools")
        self.assertFalse(any("planned but did not act" in s for s in self.said), self.said)
        self.assertFalse(any("same answer as last turn" in s for s in self.said), self.said)
        self.assertIn("Here is the plan", ans)

    def test_three_repeat_refusals_do_not_switch_every_tool_off(self):
        calls = []

        def scripted(model, host, msgs, *_a, **k):
            calls.append(k.get("tools"))
            if len(calls) == 1:
                return {"role": "assistant", "content": "", "tool_calls": [
                    {"id": "c1", "function": {"name": "read_file", "arguments": {"path": "foo.py"}}}]}
            return {"role": "assistant", "content": "I could not read foo.py: the call was refused."}

        refusals = [{"role": "tool", "tool_name": "read_file",
                     "content": "refused: you already made this exact read_file call 3 times."}
                    for _ in range(3)]
        ans = self._turn(scripted, lambda *a, **k: list(refusals))
        self.assertEqual(len(calls), 2)
        self.assertTrue(calls[1], "other tools stay on the table after one tool looped")
        self.assertIn("could not read", ans)
        self.assertFalse(any("calls this turn were refused or found nothing" in s for s in self.said),
                         self.said)


class ReconIsTheEnginesOutput(unittest.TestCase):
    def setUp(self):
        self.ws = os.path.join(tempfile.mkdtemp(prefix="gnoc-recon-todo-"), ".gnoc")
        os.makedirs(os.path.join(self.ws, "targets"))
        self.saved = H.WS
        H.WS = self.ws

    def tearDown(self):
        H.WS = self.saved
        shutil.rmtree(os.path.dirname(self.ws), ignore_errors=True)

    def test_a_model_note_is_not_recon_output(self):
        pdir = os.path.join(self.ws, "targets", "demo")
        os.makedirs(os.path.join(pdir, "recon"))
        with open(os.path.join(pdir, "SCOPE.txt"), "w") as fh:
            fh.write("=api.demo.test\n")
        with open(os.path.join(pdir, "recon", "INVENTORY.md"), "w") as fh:
            fh.write("my notes, not a recon result\n")
        self.assertIsNotNone(H._recon_todo("demo"))
        out = os.path.join(pdir, "recon", "gnoc-1")
        os.makedirs(out)
        with open(os.path.join(out, "in-scope.txt"), "w") as fh:
            fh.write("api.demo.test\n")
        self.assertIsNone(H._recon_todo("demo"))

    def test_an_endpoint_without_recon_runs_recon_even_after_a_model_exists(self):
        host = "chat.endpoint-recon-demo.net"
        got = E.authorize("https://" + host + "/", line="hunt " + host, source="chat", ws=self.ws)
        self.assertTrue(got["ok"], got)
        handle = got["program"]
        H.save(handle, {"model": {"boundaries": ["B1: records belong to their owner"]}, "hypotheses": []})
        text = H.directive(handle, briefed=True, peek=True)
        self.assertIn("PHASE RECON", text)
        self.assertIn(f"recon(domain='{host}', program='{handle}')", text)
        out = os.path.join(self.ws, "targets", handle, "recon", "gnoc-1")
        os.makedirs(out)
        with open(os.path.join(out, "in-scope.txt"), "w") as fh:
            fh.write(host + "\n")
        # an older version's recon left the file but no recon_at marker: run once more before trusting it
        self.assertIn("PHASE RECON", H.directive(handle, briefed=True, peek=True))
        E.adopt_subdomains(handle, [], self.ws)   # what t_recon's adopt hook does, even when it adds none
        self.assertNotIn("PHASE RECON", H.directive(handle, briefed=True, peek=True))


if __name__ == "__main__":
    unittest.main()
