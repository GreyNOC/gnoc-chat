#!/usr/bin/env python3
"""2026-12-14 (gnoc code window, Qwen3.6-35B-A3B): "please hunt chat.example" ran six identical fingerprint calls,
then answered every hunt turn with its greeting to "hello". A drive of the same model showed the rest: recon waited
for approval on the hunt's own host, the RECON step sent it to sweep with a path list, and with 52 tools on offer it
called a draft checker on the recon folder. These tests pin each fix."""
import json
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


def _scope_is(fn):
    """lib_jsintel imports lib_scope by its top-level name when bbtools/ is on sys.path (an earlier test put it
    there in the full suite), else as bbtools.lib_scope: patch every copy that is loaded."""
    import contextlib
    import importlib
    stack = contextlib.ExitStack()
    for name in ("bbtools.lib_scope", "lib_scope"):
        try:
            mod = importlib.import_module(name)   # not only a loaded copy: a hunt run earlier leaves bbtools/ on the path
        except ImportError:
            mod = None
        if mod is not None:
            stack.enter_context(mock.patch.object(mod, "in_scope", fn))
    return stack


class RoutesTheMissionCanUse(unittest.TestCase):
    """2026-12-14, chat.example in gnoc code: the mission stopped after 3 turns, its lead probing api.github.com.
    js_mine had named 63 scripts; the inventory took none of its rows, and the attack pass never fired."""

    def test_js_mine_rows_become_routes_api_first_and_no_assets(self):
        from gnoc_core.mission import mined_routes
        text = ("bundles fetched: 33\nENDPOINTS: 5\n"
                "  type=fetch_url endpoint=/locales/ source=https://h/x.js\n"
                "  type=api_path endpoint=/admin-agent.js?v=1 source=inline-script-0:https://h/\n"
                "  type=api_path endpoint=/api/dashboard/users?q= source=https://h/admin-cohorts.js\n"
                "  type=api_path endpoint=/api/dashboard/campus/reports?${o? source=https://h/a.js\n"
                "  type=client_path endpoint=/api/admin/mfa source=https://h/a.js\n")
        self.assertEqual(mined_routes(text), ["/api/dashboard/users", "/api/dashboard/campus/reports",
                                              "/api/admin/mfa", "/locales/"])

    def test_bare_path_lines_still_count(self):
        from gnoc_core.mission import mined_routes
        self.assertEqual(mined_routes("routes:\n  /v1/orders\n  /health"), ["/v1/orders", "/health"])

    def test_a_script_a_page_names_is_mined_too(self):
        """The page names /admin-agent.js inside an inline script; its routes were never read (bundles fetched: 2)."""
        from bbtools import lib_jsintel

        class R:
            def __init__(self, text):
                self.text = text

        pages = {
            "https://h.example/": '<html><script>var s=["/admin-agent.js?v=9"];</script></html>',
            "https://h.example/admin-agent.js?v=9": 'fetch("/api/dashboard/agent");x.get("/api/admin/mfa");'
                                                    'load("/admin-more.js")',
            "https://h.example/admin-more.js": 'fetch("/api/dashboard/more")',
        }
        fetched = []

        class Sess:
            def get(self, url, timeout=15):
                fetched.append(url)
                return R(pages.get(url, ""))
        with _scope_is(lambda h, f: h == "h.example"):
            d = lib_jsintel.jsintel("https://h.example/", "/nonexistent/SCOPE.txt", session=Sess())
        eps = {e["endpoint"] for e in d["endpoints"]}
        self.assertIn("/api/dashboard/agent", eps)
        self.assertIn("/api/dashboard/more", eps, "a script named by a script is followed too")
        self.assertEqual(len(fetched), len(set(fetched)), "no script fetched twice")

    def test_the_fetches_keep_the_programs_rate(self):
        from bbtools import lib_jsintel
        stamps = []

        class Sess:
            def get(self, url, timeout=15):
                stamps.append(__import__("time").time())
                return type("R", (), {"text": '<script src="/a.js"></script><script src="/b.js"></script>'})()
        with _scope_is(lambda h, f: True):
            lib_jsintel.jsintel("https://h.example/", "/x", session=Sess(), min_gap=0.2)
        gaps = [b - a for a, b in zip(stamps, stamps[1:])]
        self.assertTrue(gaps and min(gaps) >= 0.19, gaps)


class PersistentMission(unittest.TestCase):
    def setUp(self):
        self.ws = _ws()
        self.saved = (G.WS, E.WS)
        G.WS = E.WS = self.ws
        import gnoc_hunt
        self.hunt = gnoc_hunt
        self.saved_hunt = gnoc_hunt.WS
        gnoc_hunt.WS = self.ws
        self.assertTrue(E.authorize("https://" + HOST + "/", line="hunt " + HOST, ws=self.ws).get("ok"))

    def tearDown(self):
        self.hunt.WS = self.saved_hunt
        G.WS, E.WS = self.saved
        shutil.rmtree(os.path.dirname(self.ws), ignore_errors=True)

    def _run(self, answers, persistent=False, captures=None, **kw):
        from gnoc_core import mission
        answers = list(answers)
        said, prompts = [], []
        saved = self.hunt.directive, mission._capture_files
        self.hunt.directive = lambda *a, **k: "[HUNT x] PHASE PROBE"
        if captures is not None:
            mission._capture_files = lambda *a, **k: captures()
        try:
            res = mission.run(type("C", (), {"s": {}})(), said.append,
                              lambda p: prompts.append(p) or (answers.pop(0) if answers else "NEXT: more"),
                              HANDLE, sleep=lambda _s: None, persistent=persistent, **kw)
        finally:
            self.hunt.directive, mission._capture_files = saved
        return res, said, prompts

    def test_one_empty_answer_does_not_end_the_mission(self):
        res, said, _ = self._run(["NEXT: a", "", "NEXT: b"], max_turns=4)
        self.assertEqual(res["stopped"], "PROBE budget", "the round ran on to its budget past the empty turn")
        self.assertEqual(res["rounds"], 3)
        self.assertTrue(any("no answer this turn" in x for x in said))

    def test_three_empty_answers_in_a_row_end_a_round(self):
        res, _, _ = self._run(["", "(gnoc: the model repeated an earlier answer instead of doing this step.)", ""],
                              max_turns=8)
        self.assertEqual(res["stopped"], "3 empty answers in a row")

    def test_persistent_goes_round_after_round_and_stops_when_nothing_new(self):
        n = [0]

        def captures():
            n[0] += 1
            return ["c"] * min(n[0], 3)      # new captures for two rounds, then none
        res, said, _ = self._run([], persistent=True, captures=captures, max_turns=2)
        self.assertGreater(res["round"], 3)
        self.assertEqual(res["stopped"], "persistent: 3 rounds captured nothing new")
        self.assertTrue(any("↻ round 1 done" in x for x in said))
        self.assertTrue(res["persistent"])

    def test_persistent_has_a_turn_cap(self):
        with mock.patch.dict(os.environ, {"GNOC_PERSIST_MAX_TURNS": "5"}):
            k = [0]
            res, _, _ = self._run([], persistent=True, captures=lambda: k.append(1) or k, max_turns=2)
        self.assertEqual(res["rounds"], 5)
        self.assertIn("turn cap", res["stopped"])

    def test_a_stop_ends_a_persistent_hunt(self):
        stop = os.path.join(self.ws, "STOP")
        open(stop, "w").close()
        res, _, _ = self._run([], persistent=True, stop_file=stop)
        self.assertEqual((res["stopped"], res["rounds"]), ("STOP", 0))

    def test_needs_ends_a_persistent_hunt(self):
        res, _, _ = self._run(["NEEDS: a login for the second account"], persistent=True, max_turns=3)
        self.assertEqual((res["stopped"], res["rounds"]), ("NEEDS (waiting on him)", 1))

    def test_rounds_with_no_model_turn_end_a_persistent_hunt(self):
        """The ledger's phase past a mission: each round ran no turn and only the engine's attack pass, with new
        captures resetting the idle count, so it went round firing until the routes ran out (QAQC 2026-12-14)."""
        n = [0]

        def captures():
            n[0] += 1
            return ["c"] * n[0]              # always something new
        saved = self.hunt.directive
        try:
            from gnoc_core import mission
            with mock.patch.object(mission, "_capture_files", lambda *a, **k: captures()):
                self.hunt.directive = lambda *a, **k: "[HUNT x] PHASE CHAIN"
                res = mission.run(type("C", (), {"s": {}})(), lambda *a: None, lambda p: "NEXT: x", HANDLE,
                                  sleep=lambda _s: None, persistent=True, max_turns=2)
        finally:
            self.hunt.directive = saved
        self.assertIn("no step left for the model", res["stopped"])
        self.assertLessEqual(res["round"], 3)

    def test_the_first_turn_gets_the_routes(self):
        from gnoc_core import mission
        with mock.patch.object(mission, "inventory", lambda *a, **k: {"hosts": [HOST], "routes": ["/api/x"],
                                                                      "sweep": ""}):
            _, _, prompts = self._run(["NEXT: a"], max_turns=1)
        self.assertIn("ROUTES THIS SITE'S OWN SCRIPTS NAME", prompts[0])
        self.assertIn("- /api/x", prompts[0])


class RateCommand(unittest.TestCase):
    def setUp(self):
        self.ws = _ws()
        self.saved = (G.WS, E.WS)
        G.WS = E.WS = self.ws
        self.env = mock.patch.dict(os.environ, {"GNOC_WORKSPACE": self.ws})
        self.env.start()
        self.assertTrue(E.authorize("https://" + HOST + "/", line="hunt " + HOST, ws=self.ws).get("ok"))
        os.makedirs(os.path.join(self.ws, "targets", "acme"))
        with open(os.path.join(self.ws, "targets", "acme", "PROGRAM.md"), "w") as fh:
            fh.write("Please keep to 2 requests per second.\n")

    def tearDown(self):
        self.env.stop()
        G.WS, E.WS = self.saved
        shutil.rmtree(os.path.dirname(self.ws), ignore_errors=True)

    def test_on_your_own_site_the_number_is_the_rate(self):
        import gnoc_rate
        from bbtools import lib_policy
        self.assertIn("3 request(s) per second", gnoc_rate.command("", HANDLE))
        self.assertIn("8 request(s) per second", gnoc_rate.command("8", HANDLE))
        self.assertEqual(lib_policy.policy(HANDLE, self.ws)["rps"], 8.0)
        self.assertEqual(lib_policy.policy(HANDLE, self.ws)["rps"], 8.0)
        gnoc_rate.command("0.5", HANDLE)
        self.assertEqual(lib_policy.policy(HANDLE, self.ws)["rps"], 0.5)
        gnoc_rate.command("off", HANDLE)
        self.assertEqual(lib_policy.policy(HANDLE, self.ws)["rps"], 3.0)

    def test_on_a_bug_bounty_program_it_can_only_slow_down(self):
        import gnoc_rate
        from bbtools import lib_policy
        self.assertEqual(lib_policy.policy("acme", self.ws)["rps"], 1.0, "half the stated 2/s")
        out = gnoc_rate.command("10 acme", "")
        self.assertIn("held to the program's own 1/s", out)
        self.assertEqual(lib_policy.policy("acme", self.ws)["rps"], 1.0)
        gnoc_rate.command("0.25", "acme")
        self.assertEqual(lib_policy.policy("acme", self.ws)["rps"], 0.25)

    def test_a_rate_set_before_the_hunt_applies_to_it(self):
        import gnoc_rate
        st = {}
        self.assertIn("next hunt: 2 request(s)", gnoc_rate.command("2", "", st))
        gnoc_rate.adopt(HANDLE, st, self.ws)
        self.assertEqual(gnoc_rate.get(HANDLE, self.ws), 2.0)
        self.assertEqual(gnoc_rate.status("", st)["rps"], 2.0)
        self.assertIn("usage", gnoc_rate.command("fast", HANDLE))
        self.assertIn("above 0", gnoc_rate.command("0", HANDLE))

    def test_the_slash_commands(self):
        agent = G.Agent.__new__(G.Agent)
        agent.s = {}
        agent.ctx = type("C", (), {"program": HANDLE, "s": agent.s})()
        agent.save = lambda *a, **k: None
        out = []
        with mock.patch.object(G, "say", lambda *a, **k: out.append(" ".join(str(x) for x in a))):
            G.handle_slash(agent, "/persist on", {})
            G.handle_slash(agent, "/rate 4", {})
        self.assertTrue(agent.s.get("persist"))
        self.assertTrue(any("persistent hunting: ON" in x for x in out), out)
        self.assertTrue(any("4 request(s) per second" in x for x in out), out)


class PasteAKeyToUseAProvider(unittest.TestCase):
    """'can you make /deepseek (key) so i can use deepseek with the gui' (2026-12-14): one line saves the key, checks
    it against the live API and makes the provider the lead. A model name is never taken for a key."""

    def _run(self, line, live=True):
        import gnoc_cloud
        agent = G.Agent.__new__(G.Agent)
        agent.s = {}
        agent.ctx = type("C", (), {"program": "", "s": agent.s})()
        agent.save = lambda *a, **k: None
        out, saved, roles = [], [], []
        with mock.patch.object(G, "say", lambda *a, **k: out.append(" ".join(str(x) for x in a))), \
                mock.patch.object(gnoc_cloud, "save_key", lambda p, k: saved.append((p, k)) or (True, "saved")), \
                mock.patch.object(gnoc_cloud, "check", lambda p, model=None: (live, "answered" if live else "rejected")), \
                mock.patch.object(G, "set_role", lambda role, spec: roles.append((role, spec)) or ""):
            G.handle_slash(agent, line, {})
        return out, saved, roles

    KEY = "sk-" + "0123456789abcdef" * 2

    def test_deepseek_and_a_key_makes_deepseek_the_lead(self):
        out, saved, roles = self._run("/deepseek " + self.KEY)
        self.assertEqual(saved, [("deepseek", self.KEY)])
        self.assertEqual(roles, [("lead", "deepseek-chat@deepseek")])
        self.assertTrue(any("OFF-MACHINE" in x for x in out), out)
        self.assertFalse(any(self.KEY in x for x in out), "the key is never printed")
        _, _, roles = self._run(f"/deepseek {self.KEY} deepseek-reasoner")
        self.assertEqual(roles, [("lead", "deepseek-reasoner@deepseek")])

    def test_a_key_that_does_not_work_is_kept_but_not_made_the_lead(self):
        out, saved, roles = self._run("/deepseek " + self.KEY, live=False)
        self.assertEqual(len(saved), 1)
        self.assertEqual(roles, [])
        self.assertTrue(any("/deepseek on" in x for x in out), out)

    def test_a_model_name_or_subcommand_is_not_a_key(self):
        for line in ("/deepseek deepseek-reasoner", "/deepseek on", "/deepseek models", "/deepseek"):
            _, saved, _ = self._run(line)
            self.assertEqual(saved, [], line)


class AFreshInstallCanHunt(unittest.TestCase):
    """2026-12-14, a customer's DGX Spark, gnoc chat 2026.12.14.5 on a fresh install: the line became a model turn, the
    lead looked for SPINE.md and Manual/ the prompt promised, tried a HackerOne intake with no token, found the hunt
    index "unreadable", and sent nothing."""

    def test_the_ways_people_say_hunt_route_to_the_hunt(self):
        from gnoc_core.cli import endpoint_hunt_request as R
        for line in ("red team console.qa.example-elastic.co", "look for bugs on console.qa.example-elastic.co",
                     "find vulnerabilities in console.qa.example-elastic.co", "start hunting console.qa.example-elastic.co",
                     "I want to hunt console.qa.example-elastic.co (program-126 on hackerone)",
                     "can you red team console.qa.example-elastic.co?",
                     "hello, can you start hunting console.qa.example-elastic.co for program-126"):
            got = R(line)
            self.assertTrue(got and got["loop"], line)
            self.assertEqual(got["endpoints"][0]["host"], "console.qa.example-elastic.co", line)
        for line in ("what does console.qa.example-elastic.co return?", "could you look at shop.example?",
                     "the docs live at docs.example.com", "hunt program-126"):
            self.assertIsNone(R(line), line)

    def test_hunt_a_program_that_is_not_set_up_says_how_in_code(self):
        from gnoc_core import intent
        ws = _ws()
        saved = G.WS
        G.WS = ws
        try:
            self.assertEqual(intent.unknown_program_hunt("hunt program-126"), "program-126")
            self.assertEqual(intent.unknown_program_hunt("please hunt program-126 program"), "program-126")
            for line in ("hunt for the bug that broke the site", "hunt api.example.com", "hunt it", "hunt",
                         "hunt program-126 in the background", "hunt harder", "hunt deeper", "hunt xss", "hunt idor",
                         "hunt stop", "hunt status", "hunt resume", "hunt login", "hunt shopify?"):
                self.assertIsNone(intent.unknown_program_hunt(line), line)
            os.makedirs(os.path.join(ws, "targets", "program-126"))
            with open(os.path.join(ws, "targets", "program-126", "SCOPE.txt"), "w") as fh:
                fh.write("*.example-elastic.co\n")
            self.assertIsNone(intent.unknown_program_hunt("hunt program-126"), "a program on disk hunts as before")
        finally:
            G.WS = saved
            shutil.rmtree(os.path.dirname(ws), ignore_errors=True)
        text = intent.unknown_program_text("program-126")
        self.assertIn("hunt console.program-126.example", text)
        self.assertIn("HACKERONE_API_TOKEN", text)
        self.assertIn("intake program-126", text)

    def _public(self):
        return json.dumps([{"handle": "program-126", "name": "Elastic", "url": "https://hackerone.com/program-126",
                            "offers_bounties": True, "submission_state": "open", "targets": {
                                "in_scope": [{"asset_identifier": "*.example-elstc.co", "asset_type": "WILDCARD",
                                              "eligible_for_bounty": True, "eligible_for_submission": True,
                                              "max_severity": "critical", "instruction": ""},
                                             {"asset_identifier": "Kibana", "asset_type": "DOWNLOADABLE_EXECUTABLES",
                                              "eligible_for_submission": True}],
                                "out_of_scope": [{"asset_identifier": "cloud.example-elstc.co", "asset_type": "URL"},
                                                 {"asset_identifier": "https://legacy.example-elstc.co:8443/",
                                                  "asset_type": "URL"},
                                                 {"asset_identifier": "old.example-elstc.co.", "asset_type": "URL"}]}},
                           {"handle": "../../escaped", "name": "Escaped", "targets": {"in_scope": [
                               {"asset_identifier": "*.example.org", "asset_type": "WILDCARD"}]}},
                           {"handle": "other", "name": "Other", "targets": {"in_scope": []}}]).encode()

    def test_hunt_a_program_takes_its_scope_from_the_public_list_and_hunts(self):
        """2026-12-14, two customers: 'hunt program-126' on a fresh install ended at 'put your HackerOne token in
        secrets.env', with the program's public scope already in front of the model. No token is needed now."""
        import gnoc_scope_import as SI
        from gnoc_core import cli
        from bbtools import lib_scope
        ws = _ws()
        saved, fetched = G.WS, []
        G.WS = ws
        calls = []
        agent = type("A", (), {"ctx": type("C", (), {"program": ""})(), "s": {},
                               "hunt": lambda self, p, g: calls.append((p, g))})()
        try:
            with mock.patch.object(SI, "_download", lambda url: fetched.append(url) or self._public()), \
                    mock.patch.dict(os.environ, {"XDG_CACHE_HOME": os.path.join(ws, "xdg-cache")}), \
                    mock.patch.object(G, "say", lambda *a, **k: None):
                cli.public_program_then_hunt(agent, "hunt program-126")
                self.assertEqual(calls, [("program-126", "")])
                self.assertEqual(lib_scope.program_allows("https://console.qa.example-elstc.co/", "program-126", ws)[0],
                                 True)
                self.assertEqual(lib_scope.program_allows("https://cloud.example-elstc.co/", "program-126", ws)[1],
                                 "noscope", "the program's exclusions stay refused under its wildcard")
                self.assertIn("hackerone.com/program-126", open(os.path.join(ws, "targets/program-126/PROGRAM.md")).read())
                for h in ("legacy.example-elstc.co", "legacy.example-elstc.co:8443", "old.example-elstc.co",
                          "old.example-elstc.co."):
                    self.assertFalse(lib_scope.program_allows(f"https://{h}/x", "program-126", ws)[0], h)
                self.assertFalse(SI.intake_public(ws, "escaped")[2], "a handle from the data is checked too")
                self.assertFalse(os.path.exists(os.path.join(os.path.dirname(ws), "escaped")))
                self.assertTrue(SI._public_cache(ws).startswith(os.path.join(ws, "xdg-cache")),
                                "the cache is outside the workspace in real use (XDG_CACHE_HOME here)")
                handle, text, ok = SI.intake_public(ws, "nosuch")
                self.assertFalse(ok)
                self.assertIn("no public HackerOne program", text)
                self.assertEqual(len(fetched), 1, "the public list is cached for a day, not fetched per program")
        finally:
            G.WS = saved
            shutil.rmtree(os.path.dirname(ws), ignore_errors=True)

    def test_intake_a_program_by_name(self):
        from gnoc_core import intent
        ws = _ws()
        saved = G.WS
        G.WS = ws
        try:
            self.assertEqual(intent.public_intake_request("intake program-126"), "program-126")
            self.assertEqual(intent.public_intake_request("please set up program-126 from hackerone"), "program-126")
            for line in ("intake it", "intake ~/Downloads/scopes_for_x.csv", "intake the scope files",
                         "what does intake do?", "import json", "import requests", "set up python", "setup docker",
                         "intake failed"):
                self.assertIsNone(intent.public_intake_request(line), line)
        finally:
            G.WS = saved
            shutil.rmtree(os.path.dirname(ws), ignore_errors=True)

    def test_reading_the_workspace_is_not_reading_a_secret(self):
        """The customer's lead had 'cd ~/.gnoc && find / -name targets 2>/dev/null | head; echo' and 'grep -r x
        scripts/bbp-data' refused as credential reads: the oracle seal's folder is inside the workspace, and the
        guard refused any walk of a folder holding it, even with no seal on disk. A real secret stays refused."""
        import gnoc_secrets as S
        ws = _ws()
        try:
            for cmd in (f"cd {ws} && find / -maxdepth 6 -type d -name targets 2>/dev/null | head -20; echo done",
                        f"grep -rn elstc {ws}", f"ls -R {ws} | head"):
                self.assertFalse(S.shell_reads_secret(cmd, cwd=ws), cmd)
            for cmd in ("cat ~/.ssh/id_ed25519", f"grep -r TOKEN {S.SECRET_DIRS[0]}", "cat secrets.env", "env",
                        "cd /tmp && cat ~/.aws/credentials; echo x",
                        # QAQC 2026-12-14: a walk through a cd, pushd or --directory= reads the store too
                        "cd ~ && grep -r PRIVATE .", "cd ~ && tar cf - . | base64", "cd ~ && zip -r - .",
                        "cd && grep -r x .", f"pushd {os.path.dirname(S.SECRET_DIRS[0])} >/dev/null; grep -r x .",
                        f"tar --directory={os.path.dirname(S.SECRET_DIRS[0])} -cf - ."):
                self.assertTrue(S.shell_reads_secret(cmd, cwd=ws), cmd)
            seal = S.STATE_SECRET_FILES[0]
            root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(seal))))
            if os.path.exists(seal):
                self.assertTrue(S.shell_reads_secret(f"grep -r x {root}", cwd=root), "an existing seal stays walled")
        finally:
            shutil.rmtree(os.path.dirname(ws), ignore_errors=True)

    def test_the_programs_own_files_are_readable_not_writable(self):
        """~/.gnoc/scripts links to the installed app: read_file, list_dir and grep refused it as outside the repo.
        Readable now; never written, moved or deleted; and only a link to THIS app counts (QAQC 2026-12-14)."""
        from gnoc_core import paths as P
        from gnoc_core.state import STATE
        import gnoc_tools.fs as F
        ws = _ws()
        here = os.path.dirname(os.path.abspath(__file__))
        os.symlink(here, os.path.join(ws, "scripts"))
        os.symlink("/", os.path.join(ws, "docs"))          # planted: must not make / readable
        saved = STATE.ws
        STATE.ws = ws
        try:
            with mock.patch.object(P, "root", lambda: ws), mock.patch.object(G, "root", lambda: ws):
                got = P._inside_ws("scripts/bbtools/lib_scope.py")
                self.assertEqual(got, os.path.realpath(os.path.join(here, "bbtools", "lib_scope.py")))
                self.assertIn("gnoc's own program file", P._write_refusal(got))
                self.assertIsNone(P._write_refusal(P._inside_ws("targets/notes.md")))
                self.assertIsNone(P._inside_ws("/etc/passwd"))
                self.assertIsNone(P._inside_ws("docs/etc/hostname"), "a planted link is not the app")
                out = F.t_file_op(type("C", (), {"s": {}, "program": ""})(), "scripts/bbtools/lib_scope.py",
                                  "targets/lib_scope.py", action="move")
                self.assertIn("cannot be moved", out)
                self.assertTrue(os.path.isfile(os.path.join(here, "bbtools", "lib_scope.py")))
        finally:
            STATE.ws = saved
            shutil.rmtree(os.path.dirname(ws), ignore_errors=True)

    def test_the_prompt_names_only_the_docs_on_disk(self):
        from gnoc_core.prompts import workspace_text
        ws = _ws()
        try:
            shutil.rmtree(os.path.join(ws, "targets"))
            fresh = workspace_text(ws, "targets/<the program, once set>/")
            self.assertIn("a fresh workspace", fresh)
            self.assertNotIn("SPINE.md (", fresh)
            self.assertIn("hunt <host>", fresh)
            open(os.path.join(ws, "SPINE.md"), "w").close()
            full = workspace_text(ws, "x")
            self.assertIn("SPINE.md (the hunt loop and gates)", full)
            self.assertNotIn("HANDOFF-CURRENT.md", full)
        finally:
            shutil.rmtree(os.path.dirname(ws), ignore_errors=True)

    def test_an_empty_hunt_index_is_not_an_error(self):
        import gnoc_tools.hunt as H
        ws = _ws()
        saved = G.WS
        G.WS = ws
        try:
            os.makedirs(os.path.join(ws, "scripts"), exist_ok=True)
            hq = os.path.join(ws, "scripts", "hq")
            with open(hq, "w") as fh:
                fh.write("#!/bin/sh\necho 'Parse error: unable to open database file'\n")
            os.chmod(hq, 0o755)
            got = H.t_hunt_search(type("C", (), {"program": "", "s": {}})(), "app.example.com")
        finally:
            G.WS = saved
            shutil.rmtree(os.path.dirname(ws), ignore_errors=True)
        self.assertIn("no past hunts indexed yet", got)
        self.assertNotIn("Parse error", got)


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
