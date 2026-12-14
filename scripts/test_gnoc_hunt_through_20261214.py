#!/usr/bin/env python3
"""2026-12-14 (gnoc code window, Qwen3.6-35B-A3B): "please hunt chat.example" ran six identical fingerprint calls,
then answered every hunt turn with its greeting to "hello". A drive of the same model showed the rest: recon waited
for approval on the hunt's own host, the RECON step sent it to sweep with a path list, and with 52 tools on offer it
called a draft checker on the recon folder. These tests pin each fix."""
import os
import shutil
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gnoc_agent as G  # noqa: E402
import gnoc_endpoint as E  # noqa: E402
from test_gnoc_endpoint_hunt import _ws  # noqa: E402

HOST = "chat.hunt-through-demo.net"
HANDLE = "endpoint-" + HOST


class Sampling(unittest.TestCase):
    def test_the_qwen3_family_gets_its_makers_sampling_and_a_presence_penalty(self):
        from gnoc_core.llm import sampling
        for name in ("Huihui-Qwen3.6-35B-A3B-Claude-4.7-Opus-abliterated-MTP",
                     "hf.co/mradermacher/Huihui-Qwen3.5-35B-A3B-Claude-4.6-Opus-abliterated-i1-GGUF:IQ3_XXS",
                     "qwen3:8b"):
            on = sampling(name, True)
            self.assertEqual((on["temperature"], on["top_p"], on["top_k"]), (0.6, 0.95, 20), name)
            self.assertEqual(on["presence_penalty"], 1.5)
            off = sampling(name, False)
            self.assertEqual((off["temperature"], off["top_p"]), (0.7, 0.8))

    def test_other_families_and_the_overrides(self):
        from gnoc_core.llm import sampling
        self.assertEqual(sampling("gemma4-12b-oc:latest", True), {})
        self.assertEqual(sampling("gpt-oss:20b", "low"), {})
        with mock.patch.dict(os.environ, {"GNOC_STOCK_SAMPLING": "1"}):
            self.assertEqual(sampling("qwen3:8b", True), {})
        with mock.patch.dict(os.environ, {"GNOC_PRESENCE_PENALTY": "0"}):
            self.assertNotIn("presence_penalty", sampling("qwen3:8b", True))
        with mock.patch.dict(os.environ, {"GNOC_PRESENCE_PENALTY": "9"}):
            self.assertEqual(sampling("qwen3:8b", True)["presence_penalty"], 2.0, "capped at the documented 2")

    def test_the_engine_call_carries_it(self):
        """The options reach the wire: gnoc's engine passes top_p/top_k/min_p/presence_penalty to llama-server."""
        import json
        sent = []

        class Resp:
            def __init__(self):
                self.lines = [json.dumps({"message": {"content": "ok"}, "done": True}).encode() + b"\n"]

            def __iter__(self):
                return iter(self.lines)

            def close(self):
                pass

        def fake_urlopen(req, timeout=None):
            sent.append(json.loads(req.data))
            return Resp()
        with mock.patch("urllib.request.urlopen", fake_urlopen):
            try:
                G._ollama_chat("qwen3:8b", "local", [{"role": "user", "content": "hi"}], think=True)
            except Exception:  # noqa: BLE001 - only the request body matters here
                pass
        self.assertTrue(sent, "no request was made")
        opts = sent[0]["options"]
        self.assertEqual(opts.get("top_k"), 20)
        self.assertEqual(opts.get("presence_penalty"), 1.5)


class PhaseTools(unittest.TestCase):
    def _names(self, text):
        return {t["function"]["name"] for t in G.turn_tools(False, False, hunt=True, text=text)}

    def test_a_phase_turn_gets_that_phases_tools(self):
        recon = self._names("[HUNT p] PHASE RECON (then COMPREHEND ...). Do, in order: ...")
        self.assertIn("recon", recon)
        self.assertIn("http_request", recon)
        self.assertNotIn("repro_check", recon, "a draft checker in a RECON turn is a distractor")
        self.assertNotIn("sweep", recon)
        self.assertLessEqual(len(recon), 25)
        probe = self._names("[HUNT p] PHASE PROBE on H2")
        self.assertTrue({"probe_matrix", "race", "http_request"} <= probe)
        ship = self._names("[HUNT p] PHASE SHIP. Chain to ATO")
        self.assertTrue({"build_report", "ship_chain", "liveness"} <= ship)

    def test_no_phase_line_and_the_escape_hatch_keep_the_full_hunt_set(self):
        self.assertEqual(self._names("STUCK: you have not fired a request"), set(G.HUNT_TOOLS) & set(G.TOOLS))
        with mock.patch.dict(os.environ, {"GNOC_HUNT_TOOLS_ALL": "1"}):
            self.assertGreater(len(self._names("[HUNT p] PHASE RECON")), 60)

    def test_every_phase_tool_is_a_real_tool(self):
        for phase, names in G.HUNT_PHASE_TOOLS.items():
            self.assertEqual(names - set(G.TOOLS), set(), phase)


class ReconOnTheHuntsOwnHost(unittest.TestCase):
    def setUp(self):
        self.ws = _ws()
        self.saved = (G.WS, E.WS)
        G.WS = E.WS = self.ws
        got = E.authorize("https://" + HOST + "/", line="hunt " + HOST, source="chat", ws=self.ws)
        self.assertTrue(got.get("ok"), got)

    def tearDown(self):
        G.WS, E.WS = self.saved
        shutil.rmtree(os.path.dirname(self.ws), ignore_errors=True)

    def test_recon_on_the_engagement_host_does_not_ask(self):
        rule = G.TOOLS["recon"][2]
        self.assertFalse(rule({"domain": HOST}), "the hunt's first step waited for approval")
        self.assertFalse(rule({"domain": "https://" + HOST + "/"}))
        self.assertFalse(rule({"domain": HANDLE}), "the handle passed as the domain is the same engagement")

    def test_an_out_of_scope_host_is_told_where_it_can_go(self):
        """137 refused calls on an invented api.<host>: the refusal never named the host that IS in scope."""
        import gnoc_tools.net as N
        import gnoc_hunt
        saved = gnoc_hunt.WS
        gnoc_hunt.WS = N.WS = self.ws
        try:
            _, why = N._program_gate(HANDLE, "https://api." + HOST + "/v1")
        finally:
            gnoc_hunt.WS = saved
        self.assertIn("OUT_OF_SCOPE", why)
        self.assertIn("In scope: " + HOST, why)

    def test_anything_else_still_asks(self):
        rule = G.TOOLS["recon"][2]
        self.assertTrue(rule({"domain": "other-demo.net"}))
        self.assertTrue(rule({"domain": "api." + HOST}), "only the named host itself")
        self.assertTrue(rule({"domain": HOST, "crawl": "https://" + HOST + "/"}), "a crawl is active: it asks")

    def test_the_handle_given_as_the_domain_is_read_as_the_host(self):
        seen = []
        import gnoc_tools.security as S
        with mock.patch.object(G.gnoc_sec, "recon", lambda prog, gate, domain, crawl, adopt=None:
                               seen.append(domain) or "ok"):
            S.t_recon(type("C", (), {"program": HANDLE, "s": {}})(), HANDLE)
        self.assertEqual(seen, [HOST])


class TaintKeepsWritesAsking(unittest.TestCase):
    """After web_fetch (a vendor's docs) every later GET of the mission waited for approval (2026-12-14 drive).
    In-scope READS keep their own rules; every write, shell and file action still asks after a taint."""

    def _ctx(self, program="endpoint-x.example.net"):
        c = type("C", (), {})()
        c.program, c.auto = program, False
        c.s = {"_tainted": ["web_fetch"]}
        return c

    def test_in_scope_reads_keep_their_own_rules(self):
        from gnoc_core.approval import _approval_required as req
        ctx = self._ctx()
        self.assertFalse(req("http_request", {"url": "https://x.example.net/a", "method": "GET"}, ctx))
        self.assertFalse(req("js_mine", {"url": "https://x.example.net/"}, ctx))
        self.assertFalse(req("probe_matrix", {"url": "https://x.example.net/a"}, ctx))

    def test_writes_shell_and_files_still_ask(self):
        from gnoc_core.approval import _approval_required as req
        ctx = self._ctx()
        ctx.auto = True
        self.assertTrue(req("http_request", {"url": "https://x.example.net/a", "method": "POST"}, ctx))
        self.assertTrue(req("probe_matrix", {"url": "https://x.example.net/a", "allow_writes": True}, ctx))
        self.assertTrue(req("bash", {"command": "curl -X DELETE https://x.example.net/a"}, ctx))
        self.assertTrue(req("write_file", {"path": "x.txt", "content": "y"}, ctx))
        self.assertTrue(req("recon", {"domain": "x.example.net", "crawl": "https://x.example.net/"}, ctx))

    def test_without_a_program_a_tainted_get_still_asks(self):
        from gnoc_core.approval import _approval_required as req
        self.assertTrue(req("http_request", {"url": "https://x.example.net/a"}, self._ctx(program=None)))


class DirectiveAndErrors(unittest.TestCase):
    def test_sweep_says_how_to_call_it(self):
        import gnoc_probe
        with self.assertRaises(ValueError) as e:
            gnoc_probe.sweep_variants("https://h.example/")
        self.assertIn("put {{X}} where the payload goes", str(e.exception))
        self.assertIn("http_request once per path", str(e.exception))

    def test_the_recon_step_does_not_send_it_to_sweep(self):
        src = open(os.path.join(HERE, "gnoc_hunt.py"), encoding="utf-8").read()
        self.assertNotIn("sweep(one path list)", src)
        self.assertIn("http_request on up to 6 of those routes", src)


if __name__ == "__main__":
    unittest.main()
