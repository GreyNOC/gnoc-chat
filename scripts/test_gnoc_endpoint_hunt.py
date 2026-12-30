#!/usr/bin/env python3
"""Endpoint hunts: an endpoint the OPERATOR names is its own scope (gnoc_endpoint + the loosened gates).

Pins both halves of the feature:
  * the mint: an order typed in the chat ("hunt https://host/path", a pasted raw request, /endpoint)
    creates targets/endpoint-<host>/ with that EXACT host, the instruction recorded verbatim, and a
    profile the gates resolve; a question, a mention, a negation, an internal IP, a third-party
    platform host, a placeholder or a credentialed URL mints nothing;
  * the loosening: with no program named, http_request's gate resolves the engagement by host and
    lib_scope/the bash scope-gate hook allow that one host (and its subdomains do NOT pass);
    an unrelated host still refuses exactly as before, a real program is never shadowed, and the
    model cannot write its own profile (ENDPOINT.json is in _GATE_OWNED).
No network: every case is a parse, a file write in a temp workspace, or the hook parsing a JSON payload.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import re
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gnoc_compat  # noqa: E402
import gnoc_agent as G  # noqa: E402
import gnoc_endpoint as E  # noqa: E402
import gnoc_tools.net as N  # noqa: E402
from bbtools import lib_scope  # noqa: E402

HOST = "api.endpoint-hunt-demo.net"
URL = "https://" + HOST + "/v1/users/42"
HANDLE = "endpoint-" + HOST


def _ws_name():
    """The folder name the bash hook derives its workspace root from (its own sed rule). Read from the hook, so the
    fixture and the hook agree in this tree and in the public copy, where the release renames the folder."""
    with open(os.path.join(HERE, "..", ".claude", "hooks", "scope-gate.sh"), encoding="utf-8") as fh:
        m = re.search(r"\.\*/([A-Za-z_.]+)\\\)", fh.read())
    return m.group(1) if m else "the workspace"


def _ws():
    """A throwaway workspace. The folder is named after the workspace, as the hook expects: the real bash hook
    derives the workspace root from the payload's cwd, so a copy of it only resolves the temp tree when the path
    ends that way."""
    root = os.path.join(tempfile.mkdtemp(prefix="gnoc-endpoint-"), _ws_name())
    os.makedirs(os.path.join(root, "targets"))
    os.makedirs(os.path.join(root, ".claude", "hooks"))
    shutil.copy(os.path.join(HERE, "..", ".claude", "hooks", "scope-gate.sh"),
                os.path.join(root, ".claude", "hooks", "scope-gate.sh"))
    return root


class Mint(unittest.TestCase):
    def setUp(self):
        self.ws = _ws()

    def tearDown(self):
        shutil.rmtree(os.path.dirname(self.ws), ignore_errors=True)

    def test_mint_writes_the_exact_host_scope_and_the_instruction(self):
        got = E.authorize(URL, line="hunt " + URL, source="chat", ws=self.ws)
        self.assertTrue(got["ok"], got)
        self.assertEqual(got["program"], HANDLE)
        self.assertFalse(got["existing"])
        scope = os.path.join(self.ws, "targets", HANDLE, "SCOPE.txt")
        with open(scope, encoding="utf-8") as fh:
            rows = [ln.strip() for ln in fh if ln.strip() and not ln.startswith("#")]
        self.assertEqual(rows, ["=" + HOST], "one exact-host row, and nothing else")
        # the exact marker means the host itself, never a subdomain
        self.assertTrue(lib_scope.host_in_scope(HOST, scope))
        self.assertFalse(lib_scope.host_in_scope("www." + HOST, scope))
        with open(os.path.join(self.ws, "targets", HANDLE, "PROGRAM.md"), encoding="utf-8") as fh:
            md = fh.read()
        self.assertIn("hunt " + URL, md, "the operator's words are recorded verbatim")
        self.assertIn(HOST, md)
        with open(os.path.join(self.ws, "targets", HANDLE, "ENDPOINT.json"), encoding="utf-8") as fh:
            data = json.load(fh)
        self.assertEqual(data["kind"], "endpoint")
        self.assertEqual(data["host"], HOST)
        self.assertEqual(data["seed"], URL)
        self.assertEqual(data["path"], "/v1/users/42")

    def test_a_second_instruction_refreshes_without_widening(self):
        first = E.authorize(URL, line="hunt " + URL, ws=self.ws)
        second = E.authorize("https://" + HOST + "/v2/other", line="test https://" + HOST + "/v2/other",
                             ws=self.ws)
        self.assertTrue(second["ok"])
        self.assertEqual(second["program"], first["program"])
        self.assertTrue(second["existing"])
        with open(os.path.join(self.ws, "targets", HANDLE, "ENDPOINT.json"), encoding="utf-8") as fh:
            data = json.load(fh)
        self.assertEqual(len(data["history"]), 2)
        with open(os.path.join(self.ws, "targets", HANDLE, "SCOPE.txt"), encoding="utf-8") as fh:
            rows = [ln.strip() for ln in fh if ln.strip() and not ln.startswith("#")]
        self.assertEqual(rows, ["=" + HOST], "re-seeding a path never adds a host")

    def test_floors_refuse_and_write_nothing(self):
        cases = {
            "http://127.0.0.1:8080/x": "IP",
            "http://10.1.2.3/x": "IP",
            "https://localhost/x": "machine",
            "https://example.com/x": "placeholder",
            "https://github.com/a": "third-party",   # a code host with no repo path is still infrastructure
            "https://user:pw@" + HOST + "/x": "credentials",
            "https://com/x": "not a hostname",
        }
        for url, why in cases.items():
            got = E.authorize(url, line="hunt " + url, ws=self.ws)
            self.assertFalse(got["ok"], f"{url} must not mint")
            self.assertIn(why.lower(), got["reason"].lower(), f"{url}: {got['reason']}")
        self.assertEqual(os.listdir(os.path.join(self.ws, "targets")), [], "a refusal writes nothing")

    def test_a_real_program_is_never_shadowed(self):
        pdir = os.path.join(self.ws, "targets", "acme")
        os.makedirs(pdir)
        with open(os.path.join(pdir, "SCOPE.txt"), "w", encoding="utf-8") as fh:
            fh.write("WILDCARD *." + HOST.split(".", 1)[1] + "\n")
        got = E.authorize(URL, line="hunt " + URL, ws=self.ws)
        self.assertTrue(got["ok"])
        self.assertEqual(got["program"], "acme", "the intaken program wins, no endpoint profile is made")
        self.assertTrue(got["existing"])
        self.assertFalse(os.path.isdir(os.path.join(self.ws, "targets", HANDLE)))

    def test_noscope_refuses(self):
        pdir = os.path.join(self.ws, "targets", HANDLE)
        os.makedirs(pdir)
        with open(os.path.join(pdir, "NOSCOPE.txt"), "w", encoding="utf-8") as fh:
            fh.write(HOST + "\n")
        got = E.authorize(URL, line="hunt " + URL, ws=self.ws)
        self.assertFalse(got["ok"])
        self.assertIn("out of scope", got["reason"].lower())

    def test_two_hosts_that_share_a_handle_do_not_re_point_an_engagement(self):
        """`a_b.x` and `a-b.x` normalise to one handle: the second must refuse, never overwrite the first."""
        first = "https://a_b.endpoint-hunt-demo.net/x"
        second = "https://a-b.endpoint-hunt-demo.net/y"
        got = E.authorize(first, line="hunt " + first, ws=self.ws)
        self.assertTrue(got["ok"], got)
        handle = got["program"]
        with open(os.path.join(self.ws, "targets", handle, "SCOPE.txt"), encoding="utf-8") as fh:
            before = fh.read()
        clash = E.authorize(second, line="hunt " + second, ws=self.ws)
        self.assertFalse(clash["ok"], "the handle is already taken by another host")
        self.assertIn("same handle", clash["reason"])
        with open(os.path.join(self.ws, "targets", handle, "SCOPE.txt"), encoding="utf-8") as fh:
            self.assertEqual(fh.read(), before, "the existing engagement was not re-pointed")

    def test_revoke_takes_the_scope_away_for_good(self):
        self.assertTrue(E.authorize(URL, line="hunt " + URL, ws=self.ws)["ok"])
        self.assertEqual(E.for_host(HOST, self.ws), HANDLE)
        self.assertTrue(E.revoke(HANDLE, self.ws, "test revoke"))
        self.assertEqual(E.for_host(HOST, self.ws), "", "a revoked engagement resolves nothing")
        self.assertFalse(lib_scope.host_in_scope(HOST, os.path.join(self.ws, "targets", HANDLE, "SCOPE.txt")))
        again = E.authorize(URL, line="hunt " + URL, ws=self.ws)
        self.assertFalse(again["ok"], "a revoked engagement is not silently re-minted")

    def test_for_host_is_exact(self):
        E.authorize(URL, line="hunt " + URL, ws=self.ws)
        self.assertEqual(E.for_host(HOST, self.ws), HANDLE)
        self.assertEqual(E.for_host(HOST.upper(), self.ws), HANDLE)
        self.assertEqual(E.for_host("www." + HOST, self.ws), "")
        self.assertEqual(E.for_host("other.test", self.ws), "")

    def test_a_missing_or_non_string_handle_is_none_not_a_crash(self):
        """profile(None) crashed in os.path.join once str(None) passed the handle regex."""
        self.assertIsNone(E.profile(None, self.ws))
        self.assertIsNone(E.profile("", self.ws))
        self.assertIsNone(E.profile(123, self.ws))
        self.assertFalse(E.is_profile(None, self.ws))
        self.assertEqual(E.for_host("", self.ws), "")

    def test_profile_is_gate_owned(self):
        E.authorize(URL, line="hunt " + URL, ws=self.ws)
        rel = f"targets/{HANDLE}/ENDPOINT.json"
        saved = G.WS
        G.WS = self.ws
        try:
            why = __import__("gnoc_tools.fs", fromlist=["_gate_owned"])._gate_owned(rel)
        finally:
            G.WS = saved
        self.assertTrue(why, "the model must not be able to write an endpoint profile")
        self.assertIn("harness", why)


class Orders(unittest.TestCase):
    def test_orders_mint(self):
        for line in (
            "hunt https://" + HOST + "/x",
            "test this endpoint https://" + HOST + "/x for IDOR",
            "please probe https://" + HOST + "/a/b",
            "probe " + HOST + "/login",
            "POST /api/v1/login HTTP/1.1\nHost: " + HOST + "\nContent-Length: 2",
        ):
            self.assertTrue(E.is_hunt_order(line), line)
            self.assertTrue(E.endpoints(line), line)

    def test_questions_mentions_and_negations_do_not(self):
        for line in (
            "what does https://" + HOST + "/x return?",
            "the docs live at https://example.org/docs",
            "don't test https://" + HOST + "/x",
            "not authorized, do not probe https://" + HOST + "/x",
            "hunt globex",
            "/endpoint https://" + HOST + "/x",
        ):
            self.assertFalse(E.is_hunt_order(line), line)

    def test_only_a_hunt_verb_runs_the_loop(self):
        self.assertTrue(E.wants_loop("hunt https://" + HOST + "/x"))
        self.assertTrue(E.wants_loop("auto hunt https://" + HOST + "/x"))
        self.assertFalse(E.wants_loop("test https://" + HOST + "/x"))

    def test_raw_request_paste_uses_its_host_and_path(self):
        raw = ("POST /api/v1/login HTTP/1.1\r\nHost: " + HOST + "\r\nContent-Type: application/json\r\n\r\n{}")
        eps = E.endpoints(raw)
        self.assertEqual(eps[0]["host"], HOST)
        self.assertEqual(eps[0]["path"], "/api/v1/login")


class HostAsProgram(unittest.TestCase):
    """A model names the TARGET where the handle belongs; that must be the same scope, and nothing wider."""

    def setUp(self):
        self.ws = _ws()
        self.saved = G.WS
        G.WS = self.ws
        self.assertTrue(E.authorize(URL, line="hunt " + URL, ws=self.ws)["ok"])
        self._pin = os.environ.pop("HUNT_TARGET", None)

    def tearDown(self):
        G.WS = self.saved
        os.environ.pop("HUNT_TARGET", None)
        if self._pin is not None:
            os.environ["HUNT_TARGET"] = self._pin
        shutil.rmtree(os.path.dirname(self.ws), ignore_errors=True)

    def test_gate_takes_the_host_as_well_as_the_handle(self):
        with mock.patch.object(N, "_resolves_internal", return_value=""), \
                mock.patch("bbtools.lib_policy.policy", return_value={"network_ok": True, "status": "OK",
                                                                      "rate": 3.0, "evidence": ""}):
            pol, why = N._program_gate(HOST, "https://" + HOST + "/v1/me", method="GET")
            self.assertIsNone(why, why)
            self.assertEqual(pol.get("status"), "OK")
            pol2, why2 = N._program_gate("www." + HOST, "https://www." + HOST + "/v1/me", method="GET")
            self.assertIsNone(pol2, f"a subdomain is not the engagement: {why2}")

    def test_the_pin_accepts_the_host_and_refuses_another_program(self):
        from gnoc_core.dispatch import _apply_hunt_pin
        tools = {"http_request": (None, {"function": {"parameters": {"properties": {"program": {}}}}})}
        os.environ["HUNT_TARGET"] = HANDLE
        args = {"program": HOST}
        self.assertEqual(_apply_hunt_pin("http_request", args, tools), "")
        self.assertEqual(args["program"], HANDLE, "the host is normalized to the pinned handle")
        other = {"program": "stripe"}
        why = _apply_hunt_pin("http_request", other, tools)
        self.assertIn("pinned", why)
        self.assertEqual(other["program"], "stripe", "a real refusal changes nothing")


class SetProgram(unittest.TestCase):
    def setUp(self):
        self.ws = _ws()
        # t_set_program switches the ACTIVE ROOT to targets/<handle>; leaving it there made every later
        # test in the process see the temp tree as the workspace (2026-12-18: the greeting-prompt test
        # fails after this file unless the root is restored).
        self.saved = (G.WS, G.STATE.ws, G._ACTIVE_ROOT[0])
        G.WS = self.ws
        G.STATE.ws = self.ws
        E.authorize(URL, line="hunt " + URL, ws=self.ws)

    def tearDown(self):
        G.WS, G.STATE.ws, G._ACTIVE_ROOT[0] = self.saved
        shutil.rmtree(os.path.dirname(self.ws), ignore_errors=True)

    def test_an_endpoint_handle_becomes_the_active_program(self):
        ctx = type("Ctx", (), {"s": {}, "program": property(lambda s: s.s.get("program"))})()
        out = str(G.t_set_program(ctx, HANDLE))
        self.assertEqual(ctx.s.get("program"), HANDLE, out)
        self.assertIn("Scope rows", out)
        self.assertNotIn("intake it first", out)


class ProgramFromEndpoint(unittest.TestCase):
    """'set up a program from https://host/x': a REAL program (pickers, pay, recon dirs), not an engagement."""

    def setUp(self):
        self.ws = _ws()
        self.saved = G.WS
        G.WS = self.ws

    def tearDown(self):
        G.WS = self.saved
        shutil.rmtree(os.path.dirname(self.ws), ignore_errors=True)

    def test_promote_makes_a_program_with_the_standard_folders(self):
        got = E.promote(URL, line="set up a program from " + URL, ws=self.ws)
        self.assertTrue(got["ok"], got)
        self.assertEqual(got["program"], HOST, "the handle defaults to the host (dots are legal)")
        self.assertTrue(got["as_program"])
        pdir = os.path.join(self.ws, "targets", HOST)
        for sub in ("recon", "poc", "evidence", "hunts"):
            self.assertTrue(os.path.isdir(os.path.join(pdir, sub)), sub)
        with open(os.path.join(pdir, "SCOPE.txt"), encoding="utf-8") as fh:
            rows = [ln.strip() for ln in fh if ln.strip() and not ln.startswith("#")]
        self.assertEqual(rows, ["=" + HOST])
        self.assertEqual(E.profile(HOST, self.ws).get("as_program"), True)
        self.assertIn("program made from an endpoint", E.summary(HOST, self.ws))
        # it is a program to the pickers now, unlike an `endpoint-` engagement
        self.assertIn(HOST, G._target_handles())
        self.assertNotIn(HANDLE, G._target_handles())

    def test_promote_takes_a_name_and_refuses_the_engagement_namespace(self):
        got = E.promote(URL, handle="acme-api", line="make acme-api a program from " + URL, ws=self.ws)
        self.assertTrue(got["ok"], got)
        self.assertEqual(got["program"], "acme-api")
        self.assertTrue(os.path.isdir(os.path.join(self.ws, "targets", "acme-api", "recon")))
        bad = E.promote("https://other.endpoint-hunt-demo.net/x", handle="endpoint-sneaky", ws=self.ws)
        self.assertFalse(bad["ok"])
        self.assertIn("namespace", bad["reason"])
        self.assertFalse(os.path.isdir(os.path.join(self.ws, "targets", "endpoint-sneaky")))

    def test_promote_never_shadows_an_intaken_program(self):
        pdir = os.path.join(self.ws, "targets", "acme")
        os.makedirs(pdir)
        with open(os.path.join(pdir, "SCOPE.txt"), "w", encoding="utf-8") as fh:
            fh.write("WILDCARD *." + HOST.split(".", 1)[1] + "\n")
        got = E.promote(URL, ws=self.ws)
        self.assertTrue(got["ok"])
        self.assertEqual(got["program"], "acme")
        self.assertFalse(os.path.isdir(os.path.join(self.ws, "targets", HOST)))

    def test_his_words_are_recognised_as_a_promote_order(self):
        self.assertTrue(E.is_promote_order("set up a program from " + URL))
        self.assertTrue(E.is_promote_order("make a program from " + URL))
        self.assertFalse(E.is_promote_order("hunt " + URL))
        self.assertFalse(E.is_promote_order("set up a program for globex"))   # no endpoint named
        self.assertTrue(E.asks_auto("hunt " + URL + " on auto"))
        self.assertTrue(E.asks_auto("hunt " + URL + " unattended"))
        self.assertFalse(E.asks_auto("hunt " + URL))

    def test_the_hunt_starts_with_the_seed_and_its_own_surface(self):
        """The RECON turn must not sweep "/" and stop: it names the endpoint, its bundles, its routes."""
        import gnoc_hunt
        self.assertTrue(E.promote(URL, ws=self.ws)["ok"])
        saved_hunt = gnoc_hunt.WS          # gnoc_hunt holds its own WS constant (not the facade)
        gnoc_hunt.WS = self.ws
        try:
            text = gnoc_hunt.directive(HOST, "", peek=True)
        finally:
            gnoc_hunt.WS = saved_hunt
        self.assertIn("PHASE RECON", text)
        self.assertIn("BASELINE + SURFACE", text)
        self.assertIn(URL, text)
        self.assertIn(HOST, text)


class Cli(unittest.TestCase):
    def setUp(self):
        self.ws = _ws()
        self.env = dict(os.environ, GNOC_WORKSPACE=self.ws)

    def tearDown(self):
        shutil.rmtree(os.path.dirname(self.ws), ignore_errors=True)

    def _run(self, *args):
        return subprocess.run([sys.executable, os.path.join(HERE, "gnoc_endpoint.py")] + list(args),
                              capture_output=True, text=True, env=self.env, cwd=HERE, timeout=60)

    def test_add_list_revoke(self):
        r = self._run("add", URL)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(HANDLE, r.stdout)
        self.assertEqual(E.for_host(HOST, self.ws), HANDLE)
        r = self._run("status")
        self.assertIn(HANDLE, r.stdout)
        r = self._run("revoke", HANDLE)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(E.for_host(HOST, self.ws), "")
        self.assertFalse(E.revoke("no-such-engagement", self.ws))


class Gate(unittest.TestCase):
    """The loosened part: no program named, the host resolves to the engagement; everything else refuses."""

    def setUp(self):
        self.ws = _ws()
        self.saved = (G.WS, N.__dict__.get("WS"))
        G.WS = self.ws
        self.assertTrue(E.authorize(URL, line="hunt " + URL, ws=self.ws)["ok"])

    def tearDown(self):
        G.WS = self.saved[0]
        shutil.rmtree(os.path.dirname(self.ws), ignore_errors=True)

    def test_http_gate_resolves_the_endpoint_with_no_program(self):
        with mock.patch.object(N, "_resolves_internal", return_value=""), \
                mock.patch("bbtools.lib_policy.policy", return_value={"network_ok": True, "status": "OK",
                                                                      "rate": 3.0, "evidence": ""}):
            pol, why = N._program_gate("", "https://" + HOST + "/v1/me", method="GET")
            self.assertIsNone(why, why)
            self.assertEqual(pol.get("status"), "OK")
            # a subdomain is NOT this engagement
            pol2, why2 = N._program_gate("", "https://www." + HOST + "/v1/me", method="GET")
            self.assertIsNone(pol2)
            self.assertIn("OUT_OF_SCOPE", why2)
            # an unrelated host keeps the old refusal
            pol3, why3 = N._program_gate("", "https://unrelated.test/x", method="GET")
            self.assertIsNone(pol3)
            self.assertIn("no program named", why3)
            self.assertIn("/endpoint", why3)

    def test_scope_gate_hook_allows_the_host_and_blocks_a_sibling(self):
        hook = os.path.join(self.ws, ".claude/hooks/scope-gate.sh")
        if not os.path.isfile(hook):
            self.skipTest("scope-gate.sh is not installed in this workspace")

        def run(cmd):
            # the hook takes the per-command pin HUNT_TARGET=<handle> exactly as gnoc_agent pins it
            payload = {"tool_name": "Bash", "tool_input": {"command": f"HUNT_TARGET={HANDLE} {cmd}"},
                       "cwd": self.ws, "session_id": "endpoint-hunt-test"}
            env = {k: v for k, v in os.environ.items() if k != "HUNT_TARGET"}
            p = subprocess.run([gnoc_compat.BASH, hook], input=json.dumps(payload), capture_output=True, text=True,
                               env=env, cwd=self.ws, timeout=30)
            return p.returncode, (p.stderr or p.stdout).strip()

        rc, msg = run("curl -s https://" + HOST + "/v1/users/42")
        self.assertEqual(rc, 0, f"the named endpoint must pass the bash gate: {msg}")
        rc, msg = run("curl -s https://www." + HOST + "/v1/users/42")
        self.assertEqual(rc, 2, f"a subdomain is not in scope: {msg}")

    def test_chat_bash_gate_uses_the_engagement(self):
        """gnoc_agent._scope_gate_bash is the chat's own path: allowed in scope, blocked off it."""
        if not os.path.isfile(os.path.join(self.ws, ".claude/hooks/scope-gate.sh")):
            self.skipTest("scope-gate.sh is not installed in this workspace")
        self.assertIsNone(G._scope_gate_bash("curl -s https://" + HOST + "/x", HANDLE))
        why = G._scope_gate_bash("curl -s https://www." + HOST + "/x", HANDLE)
        self.assertTrue(why and "www." + HOST in why, why)

    def test_target_pickers_do_not_offer_an_endpoint_engagement(self):
        handles = G._target_handles()
        self.assertNotIn(HANDLE, handles, "an endpoint hunt is not a program to rank or pivot to")


class Prompt(unittest.TestCase):
    def setUp(self):
        self.ws = _ws()
        self.saved = G.WS
        G.WS = self.ws
        E.authorize(URL, line="hunt " + URL, ws=self.ws)

    def tearDown(self):
        G.WS = self.saved
        shutil.rmtree(os.path.dirname(self.ws), ignore_errors=True)

    def _block(self, program):
        ctx = type("Ctx", (), {"program": program, "s": {}})()
        return G._endpoint_block(ctx)

    def test_block_names_the_one_host_and_the_seed(self):
        text = self._block(HANDLE)
        self.assertIn(HOST, text)
        self.assertIn(URL, text)
        self.assertIn(HANDLE, text)
        # 2026-12-14: the host, and the subdomains of it recon finds (test_gnoc_endpoint_subdomains_20261214)
        self.assertIn("the subdomains of it that recon finds", text)
        self.assertIn(f"recon(domain={HOST!r})", text)
        self.assertNotIn("ask for a bug-bounty program", text.lower())

    def test_block_states_the_point_and_shoot_posture(self):
        E.authorize(URL, line="redteam " + URL, ws=self.ws)
        ctx = type("Ctx", (), {"program": HANDLE, "s": {"redteam": True}})()
        text = G._endpoint_block(ctx)
        self.assertIn("POINT AND SHOOT", text)
        self.assertIn("Approvals are OFF", text)

    def test_block_is_silent_for_a_normal_program(self):
        self.assertEqual(self._block("globex"), "")
        self.assertEqual(self._block(""), "")


class ChatInput(unittest.TestCase):
    def setUp(self):
        self.ws = _ws()
        # a SECOND workspace that must stay untouched: the agent's WS is what an engagement is minted
        # into, never gnoc_endpoint's import-time default (that bug minted into the real tree once)
        self.other = _ws()
        self.saved = (G.WS, E.WS)
        G.WS = self.ws
        E.WS = self.other

    def tearDown(self):
        G.WS, E.WS = self.saved
        shutil.rmtree(os.path.dirname(self.ws), ignore_errors=True)
        shutil.rmtree(os.path.dirname(self.other), ignore_errors=True)

    def test_request_is_none_for_questions_and_slash_commands(self):
        from gnoc_core import cli
        self.assertIsNone(cli.endpoint_hunt_request("what does https://" + HOST + "/x return?"))
        self.assertIsNone(cli.endpoint_hunt_request("/endpoint https://" + HOST + "/x"))
        req = cli.endpoint_hunt_request("hunt https://" + HOST + "/v1/users/42")
        self.assertEqual(req["endpoints"][0]["host"], HOST)
        self.assertTrue(req["loop"])

    def test_then_hunt_mints_sets_the_program_and_turns(self):
        from gnoc_core import cli
        turns, says = [], []

        class Agent:
            def __init__(self):
                self.s = {"sid": "test"}

            @property
            def ctx(self):
                return type("C", (), {"program": self.s.get("program"), "s": self.s})()

            def turn(self, line, **kw):
                turns.append(line)

            def save(self):
                pass

        class Say:
            def __call__(self, text, *a, **kw):
                says.append(str(text))
                return str(text)      # green()/dim() colour, they never return None; hang() takes indent=
            def __getattr__(self, name):
                return self

        agent = Agent()
        # cli binds say/dim/green/red/hang from the gnoc_agent facade at call time, so patch there
        patched = {n: Say() for n in ("say", "hang", "dim", "green", "red")}
        with mock.patch.multiple(G, **patched):
            req = cli.endpoint_hunt_request("test this endpoint https://" + HOST + "/v1/users/42 for IDOR")
            self.assertTrue(cli.endpoint_then_hunt(agent, req))
        self.assertEqual(agent.s["program"], HANDLE)
        self.assertEqual(agent.s["stance"], "hunt")
        self.assertTrue(turns and "IDOR" in turns[0])
        self.assertTrue(any(HANDLE in s for s in says), says)
        self.assertTrue(os.path.isdir(os.path.join(self.ws, "targets", HANDLE)),
                        "the engagement is minted into the agent's WS")
        self.assertEqual(os.listdir(os.path.join(self.other, "targets")), [],
                         "gnoc_endpoint's import-time default WS is never written")


_SAY_NAMES = ("say", "hang", "dim", "green", "red", "white", "yellow")


class _Say:
    """Stand-in for the colour helpers: records what was said and returns the text."""
    said = []

    def __call__(self, text, *a, **kw):
        _Say.said.append(str(text))
        return str(text)

    def __getattr__(self, name):
        return self


class _FakeAgent:
    def __init__(self):
        self.s = {"sid": "orders"}
        self._slash_capturing = False
        self._typed_line = None
        self.turns, self.hunted, self.missions = [], [], []

    @property
    def ctx(self):
        return type("C", (), {"program": self.s.get("program"), "s": self.s})()

    def turn(self, line, **kw):
        self.turns.append(line)

    def hunt(self, program, goal=""):
        self.hunted.append((program, goal))

    def mission(self, program="", goal="", max_turns=None, resume=False, deep=False):
        self.missions.append((program, goal))

    def save(self):
        pass


class ChatOrders(unittest.TestCase):
    """The lines he actually types: hunt it, hunt it on auto, set it up as a program."""

    def setUp(self):
        self.ws = _ws()
        self.saved_ws = G.WS
        G.WS = self.ws
        _Say.said = []
        # the facade's colour helpers are read through bind() at call time, so install stand-ins there
        self.saved_say = {n: G.__dict__.get(n) for n in _SAY_NAMES}
        for n in _SAY_NAMES:
            G.__dict__[n] = _Say()
        # A LOOP ORDER FIRES A REAL GET (fire_baseline_shot). In a test that must never leave the
        # sandbox, so the sender is stubbed; a test that wants to see the shot installs its own.
        self.saved_shot = G.t_http_request
        G.t_http_request = lambda ctx, url, **kw: "HTTP 200 | stub capture (tests never touch the wire)"
        # gnoc_hunt keeps its own WS constant (it does not read the facade): point it at the temp tree
        # so load()/directive() cannot scribble ledger directories into the operator's targets/
        import gnoc_hunt
        self.saved_hunt_ws = gnoc_hunt.WS
        gnoc_hunt.WS = self.ws

    def tearDown(self):
        import gnoc_hunt
        gnoc_hunt.WS = self.saved_hunt_ws
        G.t_http_request = self.saved_shot
        for n, v in self.saved_say.items():
            G.__dict__[n] = v
        G.WS = self.saved_ws
        shutil.rmtree(os.path.dirname(self.ws), ignore_errors=True)
        # the fixture host is NOT a real target: a test that mints it into the live workspace would be
        # a leak the release scan refuses (measured 2026-12-13: targets/api.endpoint-hunt-demo.net survived a run)
        for stray in (HANDLE, HOST):
            self.assertFalse(os.path.exists(os.path.join(E.WS, "targets", stray)),
                             f"{stray} was minted into the REAL workspace by a test")

    def test_hunt_url_runs_the_bounded_mission_through(self):
        """2026-12-14: "hunt <host>" runs the deep mission, which stops by itself with a report; /hunt is the
        endless loop."""
        from gnoc_core import cli
        agent = _FakeAgent()
        req = cli.endpoint_hunt_request("hunt " + URL)
        self.assertTrue(req["loop"])
        self.assertTrue(cli.endpoint_then_hunt(agent, req))
        self.assertEqual([p for p, _ in agent.missions], [HANDLE])
        self.assertEqual(agent.hunted, [], "a typed order is not the endless loop")
        self.assertEqual(agent.turns, [], "the mission owns the turns, not a one-off")
        self.assertFalse(agent.s.get("auto"), "a typed order without 'on auto' leaves writes asking")
        self.assertEqual(agent.s["stance"], "hunt")

    def test_hunt_url_on_auto_turns_auto_on(self):
        from gnoc_core import cli
        agent = _FakeAgent()
        req = cli.endpoint_hunt_request("hunt " + URL + " on auto")
        self.assertTrue(req["auto"])
        self.assertTrue(cli.endpoint_then_hunt(agent, req))
        self.assertTrue(agent.s.get("auto"), "auto-approve is on for this session")
        self.assertEqual([p for p, _ in agent.missions], [HANDLE])

    def test_plain_words_set_the_endpoint_up_as_a_program(self):
        from gnoc_core import cli
        agent = _FakeAgent()
        req = cli.endpoint_hunt_request("set up a program from " + URL)
        self.assertTrue(req["promote"], "his words mean 'make a program', not 'hunt it once'")
        self.assertTrue(cli.endpoint_then_hunt(agent, req))
        self.assertEqual(agent.s["program"], HOST)
        self.assertTrue(os.path.isdir(os.path.join(self.ws, "targets", HOST, "recon")))
        self.assertFalse(os.path.isdir(os.path.join(self.ws, "targets", HANDLE)))

    def test_a_bare_url_is_point_and_shoot(self):
        from gnoc_core import cli
        agent = _FakeAgent()
        req = cli.endpoint_hunt_request(URL)
        self.assertTrue(req and req["bare"] and req["loop"], "a bare target IS the order")
        self.assertTrue(cli.endpoint_then_hunt(agent, req))
        self.assertEqual([p for p, _ in agent.missions], [HANDLE])
        self.assertFalse(agent.s.get("auto"), "a bare URL does not hand out skip-permissions by itself")

    def test_a_question_or_a_paragraph_starting_with_a_url_is_not_an_order(self):
        from gnoc_core import cli
        self.assertIsNone(cli.endpoint_hunt_request(URL + "?"))
        prose = URL + " and then a great deal of prose about how the whole system ought to be "                        "reorganised one of these days, which is not an order at all"
        self.assertIsNone(cli.endpoint_hunt_request(prose))

    def test_slash_redteam_is_point_and_shoot(self):
        agent = _FakeAgent()
        G.handle_slash(agent, "/redteam " + URL + " test the id parameter", {})
        self.assertEqual(agent.s.get("program"), HANDLE)
        self.assertTrue(agent.s.get("auto"), "redteam means approvals off")
        self.assertTrue(agent.s.get("redteam"))
        self.assertEqual([p for p, _ in agent.hunted], [HANDLE])

    def test_a_bare_host_with_a_path_is_point_and_shoot(self):
        from gnoc_core import cli
        agent = _FakeAgent()
        req = cli.endpoint_hunt_request(HOST + "/v1/orders/7")
        self.assertTrue(req and req["bare"] and req["loop"], "no scheme needed")
        self.assertEqual(req["endpoints"][0]["host"], HOST)
        self.assertTrue(cli.endpoint_then_hunt(agent, req))
        self.assertEqual([p for p, _ in agent.missions], [HANDLE])

    def test_a_statement_about_a_host_is_not_an_order(self):
        from gnoc_core import cli
        self.assertIsNone(cli.endpoint_hunt_request(HOST + " is down"))
        self.assertIsNone(cli.endpoint_hunt_request(HOST + "/v1 x is what the docs say"))

    def test_the_first_shot_goes_out_before_the_first_model_turn(self):
        from gnoc_core import cli
        agent = _FakeAgent()
        seen = []

        class Recorder:
            def __call__(self, ctx, url, program=None, method="GET", **kw):
                seen.append(("shot", url, program, method))
                return "HTTP 200 | 41 bytes | saved raw/abc.json"

        saved = G.t_http_request
        agent.mission = lambda program, goal="", **kw: seen.append(("mission", program))
        G.t_http_request = Recorder()
        try:
            req = cli.endpoint_hunt_request("hunt " + URL)
            self.assertTrue(cli.endpoint_then_hunt(agent, req))
        finally:
            G.t_http_request = saved
        self.assertEqual([s[0] for s in seen], ["shot", "mission"], "the shot comes first")
        self.assertEqual(seen[0][1:], (URL, HANDLE, "GET"))
        self.assertTrue(any("baseline shot" in x for x in _Say.said), _Say.said[-3:])

    def test_slash_redteam_fires_the_baseline_and_raises_no_prompt(self):
        agent = _FakeAgent()
        seen = []

        class Recorder:
            def __call__(self, ctx, url, program=None, method="GET", **kw):
                seen.append(url)
                return "HTTP 200 | ok"

        saved = G.t_http_request
        agent.hunt = lambda program, goal="": seen.append(("hunt", program))
        G.t_http_request = Recorder()
        try:
            G.handle_slash(agent, "/redteam " + URL, {})
        finally:
            G.t_http_request = saved
        self.assertEqual(seen[0], URL, "the shot is fired before the loop")
        self.assertEqual(seen[1], ("hunt", HANDLE))
        self.assertTrue(agent.s.get("redteam") and agent.s.get("auto"))

    def test_program_and_hunt_in_one_breath_runs_the_loop(self):
        from gnoc_core import cli
        agent = _FakeAgent()
        line = "set up a program from " + URL + " then hunt it on auto"
        req = cli.endpoint_hunt_request(line)
        self.assertTrue(req["promote"] and req["loop"] and req["auto"], req)
        self.assertTrue(cli.endpoint_then_hunt(agent, req))
        self.assertEqual(agent.s["program"], HOST)
        self.assertTrue(agent.s.get("auto"))
        self.assertEqual([p for p, _ in agent.missions], [HOST], "the setup is not the end of it: the hunt runs")

    def test_slash_endpoint_program_and_hunt_endpoint_auto(self):
        agent = _FakeAgent()
        G.handle_slash(agent, "/endpoint program " + URL, {})
        self.assertEqual(agent.s.get("program"), HOST)
        self.assertTrue(os.path.isdir(os.path.join(self.ws, "targets", HOST, "hunts")))
        agent.s.clear()
        agent.s["sid"] = "orders"
        G.handle_slash(agent, "/hunt-endpoint https://" + HOST + "/v2/x auto", {})
        self.assertTrue(agent.s.get("auto"))
        # the promoted program already covers this host, so the hunt runs on IT, not on a new engagement
        self.assertEqual([p for p, _ in agent.hunted], [HOST])


class Mission(unittest.TestCase):
    """The bounded run: recon, inventory, hypotheses, attack, STOP, report - and the report on disk."""

    def setUp(self):
        self.ws = _ws()
        self.saved = (G.WS, E.WS)
        G.WS = self.ws
        import gnoc_hunt
        self.hunt = gnoc_hunt
        self.saved_hunt = gnoc_hunt.WS
        gnoc_hunt.WS = self.ws
        self.assertTrue(E.promote(URL, ws=self.ws)["ok"])

    def tearDown(self):
        import gnoc_hunt
        gnoc_hunt.WS = self.saved_hunt
        G.WS, E.WS = self.saved
        shutil.rmtree(os.path.dirname(self.ws), ignore_errors=True)

    def _run(self, seq, answers=None):
        from gnoc_core import mission
        answers = list(answers or [])
        phases = list(seq)
        said = []
        saved = self.hunt.directive

        def fake_directive(program, goal="", briefed=False, peek=False):
            return phases.pop(0) if phases else "PHASE VERDICT"

        def turn(prompt):
            return answers.pop(0) if answers else "NEXT: keep going"

        self.hunt.directive = fake_directive
        try:
            res = mission.run(type("C", (), {"s": {}})(), said.append, turn, HOST, sleep=lambda _s: None)
        finally:
            self.hunt.directive = saved
        return res, said

    def test_the_phases_run_in_order_and_stop_on_the_budget(self):
        seq = ["PHASE RECON", "PHASE RECON", "PHASE COMPREHEND", "PHASE HYPOTHESIZE",
               "PHASE PROBE", "PHASE PROBE", "PHASE PROBE", "PHASE PROBE"]
        res, said = self._run(seq)
        self.assertEqual(res["phases"], ["RECON", "COMPREHEND", "HYPOTHESIZE", "PROBE"])
        self.assertEqual(res["rounds"], 7, "2 recon + 1 comprehend + 1 hypothesize + 3 probes")
        self.assertEqual(res["stopped"], "PROBE budget")
        self.assertTrue(os.path.isfile(res["report"]))
        with open(res["report"], encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("hunt report: " + HOST, text)
        self.assertIn("stopped because: PROBE budget", text)
        self.assertIn("RECON → COMPREHEND → HYPOTHESIZE → PROBE", text)
        self.assertIn("nothing proven yet", text)
        self.assertIn("this is a HUNT report, not a filing", text)
        self.assertTrue(any("▶ RECON" in x for x in said))

    def test_inventory_runs_in_code_and_writes_the_file(self):
        from gnoc_core import mission
        got = mission.inventory(
            HOST,
            seed=URL,
            say=None,
            sweep=lambda hosts: "200 https://" + HOST + "/  title: Acme\n302 https://www." + HOST + "/",
            mine=lambda url: "routes:\n  /v1/orders\n  /v1/users/{id}\n  /health")
        self.assertEqual(got["hosts"], [HOST])
        self.assertIn("/v1/orders", got["routes"])
        self.assertIn("/v1/users/{id}", got["routes"])
        text = open(got["inventory"], encoding="utf-8").read()
        self.assertIn("# inventory: " + HOST, text)
        self.assertIn("## liveness", text)
        self.assertIn("/v1/orders", text)
        self.assertIn("no model involved", text)

    def test_doctrine_moves_are_seeded_into_the_hypothesize_turn(self):
        prompts = []
        saved = self.hunt.directive
        phases = ["PHASE HYPOTHESIZE"]
        self.hunt.directive = lambda *a, **k: phases.pop(0) if phases else "PHASE VERDICT"
        try:
            from gnoc_core import mission
            # The doctrine is the operator's own patterns/REASONING-DOCTRINE.md, which the public repo does not carry.
            # This test checks the seeding, not the doctrine's text, so it supplies its own moves; without this the
            # test passes only on a machine that holds the private file.
            with mock.patch.object(mission, "doctrine_moves", return_value=["test move: a rule the engine seeds"]):
                mission.run(type("C", (), {"s": {}})(), lambda _x: None,
                            lambda p: prompts.append(p) or "NEXT: x", HOST, sleep=lambda _s: None)
        finally:
            self.hunt.directive = saved
        self.assertTrue(prompts)
        self.assertIn("ENGINE-SEEDED DOCTRINE", prompts[0])

    def test_resume_continues_instead_of_restarting(self):
        from gnoc_core import mission
        seq = ["PHASE RECON", "PHASE RECON", "PHASE COMPREHEND", "PHASE COMPREHEND",
               "PHASE HYPOTHESIZE", "PHASE HYPOTHESIZE", "PHASE PROBE", "PHASE PROBE",
               "PHASE PROBE", "PHASE PROBE"]
        saved = self.hunt.directive
        self.hunt.directive = lambda *a, **k: seq.pop(0) if seq else "PHASE VERDICT"
        try:
            first = mission.run(type("C", (), {"s": {}})(), lambda _x: None, lambda _p: "NEXT: x",
                                HOST, max_turns=3, sleep=lambda _s: None)
        finally:
            self.hunt.directive = saved
        self.assertEqual(first["rounds"], 3)
        state = mission.load_state(HOST)
        self.assertEqual(state["rounds"], 3)
        self.assertEqual(sum(state["turns"].values()), 3)
        # the second run picks the spent budgets up and does not restart the phase sequence
        seq2 = ["PHASE RECON"]
        saved = self.hunt.directive
        self.hunt.directive = lambda *a, **k: seq2.pop(0) if seq2 else "PHASE VERDICT"
        try:
            second = mission.run(type("C", (), {"s": {}})(), lambda _x: None, lambda _p: "NEXT: x",
                                 HOST, max_turns=4, resume=True, sleep=lambda _s: None)
        finally:
            self.hunt.directive = saved
        self.assertGreaterEqual(second["rounds"], 3)
        self.assertEqual(second["turns"]["RECON"], 2, "the recon budget carried over")

    def test_the_digest_reads_the_wire_not_a_model(self):
        """The analysis block is built from the captures: methods, statuses, params, response keys."""
        import json as _json
        from gnoc_core import mission
        raw = os.path.join(self.ws, "targets", HOST, "hunts", "gnoc-agent-test", "raw")
        os.makedirs(raw)
        for name, method, path, body in (
                ("a.json", "GET", "/v1/orders?id=7&user=bob", '{"email": "a@b", "role": "user"}'),
                ("b.json", "POST", "/v1/orders", '{"items": [], "coupon": "X"}')):
            row = {"request": {"method": method, "url": "https://" + HOST + path,
                               "headers": {}, "body": None},
                   "response": {"status": 200, "headers": {"content-type": "application/json"},
                                "body": body}}
            with open(os.path.join(raw, name), "w", encoding="utf-8") as fh:
                _json.dump(row, fh)
        digest = mission.evidence_digest(HOST)
        self.assertIn("captures: 2", digest)
        self.assertIn("id", digest)
        self.assertIn("user", digest)
        self.assertIn("email", digest)
        self.assertIn("/v1/orders", digest)
        self.assertTrue(digest.startswith("\nEVIDENCE SO FAR"), digest[:60])

    def test_deep_budgets_are_bigger_and_are_passed_to_the_run(self):
        from gnoc_core import mission
        self.assertEqual(mission.budgets(True)["PROBE"], 8)
        self.assertEqual(mission.budgets(False)["PROBE"], 3)
        self.assertGreater(mission.cap(True), mission.cap(False))
        saved = self.hunt.directive
        self.hunt.directive = lambda *a, **k: "PHASE PROBE"
        try:
            res = mission.run(type("C", (), {"s": {}})(), lambda _x: None, lambda _p: "NEXT: x",
                              HOST, deep=True, sleep=lambda _s: None)
        finally:
            self.hunt.directive = saved
        self.assertEqual(res["stopped"], "PROBE budget")
        self.assertEqual(res["turns"]["PROBE"], 8, "deep spends the bigger probe budget")
        self.assertTrue(res["deep"])

    def test_a_proven_hypothesis_gets_a_draft_and_nothing_else_does(self):
        from gnoc_core import mission
        calls = []
        self.assertEqual(mission.auto_draft(HOST, build=lambda slug: calls.append(slug) or "built"), "")
        self.assertEqual(calls, [], "no proven hypothesis, no draft")
        self.hunt.modify(HOST, lambda d: d.setdefault("hypotheses", []).append(
            {"id": "H1", "title": "the id parameter accepts another user's order", "status": "proven",
             "probes": 3, "crown": "idor", "evidence": ["raw/a.json"]}))
        out = mission.auto_draft(HOST, build=lambda slug: calls.append(slug) or "draft written: reports/drafts/x")
        self.assertIn("draft written", out)
        self.assertEqual(calls, ["H1"], "the proven hypothesis is the one drafted")

    def test_untested_routes_skip_what_the_captures_already_show(self):
        import json as _json
        from gnoc_core import mission
        # the inventory names three routes; one of them is already answering in a capture
        inv = os.path.join(self.ws, "targets", HOST, "recon")
        os.makedirs(inv, exist_ok=True)
        with open(os.path.join(inv, "INVENTORY.md"), "w", encoding="utf-8") as fh:
            fh.write("# inventory\n\n## routes\n- /v1/orders\n- /v1/users/{id}\n- /health\n")
        raw = os.path.join(self.ws, "targets", HOST, "hunts", "gnoc-agent-test", "raw")
        os.makedirs(raw)
        for name, path in (("a.json", "/v1/orders"), ("b.json", "/v1/orders/7")):
            with open(os.path.join(raw, name), "w", encoding="utf-8") as fh:
                _json.dump({"request": {"method": "GET", "url": "https://" + HOST + path},
                            "response": {"status": 200, "headers": {}, "body": "{}"}}, fh)
        todo = mission.untested_routes(HOST, limit=10)
        self.assertEqual(todo, ["/v1/users/{id}", "/health"], "both answering routes are skipped")
        self.assertEqual(len(mission.untested_routes(HOST, limit=1)), 1)

    def test_the_attack_pass_fires_each_route_once_and_stops_on_a_refusal(self):
        from gnoc_core import mission
        inv = os.path.join(self.ws, "targets", HOST, "recon")
        os.makedirs(inv, exist_ok=True)
        with open(os.path.join(inv, "INVENTORY.md"), "w", encoding="utf-8") as fh:
            fh.write("- /v1/orders\n- /v1/users\n- /health\n")
        fired = []

        def http(url):
            fired.append(url)
            return "HTTP 200 | 812 bytes" if "health" not in url else "refused: policy says no"

        got = mission.attack_pass(HOST, seed="https://" + HOST + "/x", http=http, limit=5)
        self.assertEqual([r for r, _ in got][:2], ["/v1/orders", "/v1/users"])
        self.assertTrue(all(u.startswith("https://" + HOST + "/") for u in fired))
        self.assertEqual(len(fired), 3, "the refusal stops the pass, it does not retry")
        self.assertIn("gate refused", got[-1][1])

    def test_run_probes_the_untested_routes_before_the_first_turn(self):
        from gnoc_core import mission
        order = []
        saved = self.hunt.directive
        phases = ["PHASE PROBE", "PHASE PROBE"]
        self.hunt.directive = lambda *a, **k: phases.pop(0) if phases else "PHASE VERDICT"
        prompts = []

        def http(url):
            order.append(("http", url))
            return "HTTP 200 | 10 bytes"

        try:
            res = mission.run(type("C", (), {"s": {}})(), lambda _x: None,
                              lambda p: prompts.append(p) or order.append(("turn", p[:20])) or "NEXT: x",
                              HOST, seed=URL, mine=lambda _u: "\n/v1/orders\n/v1/users",
                              http=http, max_turns=1, sleep=lambda _s: None)
        finally:
            self.hunt.directive = saved
        self.assertEqual([k for k, _ in order][:2], ["http", "http"],
                         "both untested routes are fired before the model's first turn")
        self.assertIn("ENGINE SWEEP", prompts[0])
        self.assertIn("/v1/orders", prompts[0])
        self.assertEqual(len(res["attack"]), 2)
        with open(res["report"], encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("## attack pass (2 route(s) the engine probed itself)", text)

    def _inventory(self, routes):
        inv = os.path.join(self.ws, "targets", HOST, "recon")
        os.makedirs(inv, exist_ok=True)
        with open(os.path.join(inv, "INVENTORY.md"), "w", encoding="utf-8") as fh:
            fh.write("# inventory\n\n## routes\n" + "".join(f"- {r}\n" for r in routes))

    def test_route_coverage_counts_mined_probed_and_verdicts(self):
        from gnoc_core import mission
        self._inventory(["/v1/orders", "/v1/users/{id}", "/health"])
        raw = os.path.join(self.ws, "targets", HOST, "hunts", "gnoc-agent-test", "raw")
        os.makedirs(raw)
        import json as _json
        with open(os.path.join(raw, "a.json"), "w", encoding="utf-8") as fh:
            _json.dump({"request": {"method": "GET", "url": "https://" + HOST + "/v1/orders"},
                        "response": {"status": 200, "headers": {}, "body": "{}"}}, fh)
        self.hunt.modify(HOST, lambda d: d.setdefault("hypotheses", []).append(
            {"id": "H1", "title": "t", "status": "proven", "crown": "cross-user-read",
             "violation": "GET /v1/orders/{id} with another id"}))
        cov = mission.route_coverage(HOST)
        self.assertEqual(cov["mined"], ["/v1/orders", "/v1/users/{id}", "/health"])
        self.assertEqual(cov["hit"], ["/v1/orders"], "a capture at /v1/orders covers the mined route")
        self.assertAlmostEqual(cov["pct"], 33.3, places=0)
        self.assertEqual(cov["verdicts"].get("/v1/orders/{id}"), "proven")
        self.assertIn("mined 3 · probed 1 (33%) · verdicts 1", mission.coverage_text(HOST))

    def test_the_options_pass_asks_before_any_write_is_planned(self):
        from gnoc_core import mission
        self._inventory(["/v1/orders", "/v1/users/{id}"])
        calls = []

        def http(url, method="GET"):
            calls.append((method, url))
            return "HTTP 204\nallow: GET, POST, DELETE, OPTIONS"

        got = mission.options_pass(HOST, seed=URL, http=http, limit=3)
        self.assertEqual([m for m, _ in calls], ["OPTIONS", "OPTIONS"], "OPTIONS only: no state change")
        self.assertIn("GET, POST, DELETE", got[0][1])
        self.assertEqual(mission.mutation_plan(HOST)[0][:20].startswith("- /v1/orders"), True)
        self.assertIn("X-HTTP-Method-Override: DELETE", mission.mutation_plan(HOST)[0])

    def test_synthesis_proposes_rule_hypotheses_into_the_ledger(self):
        from gnoc_core import mission
        self._inventory(["/v1/orders"])
        added = []

        def add(kw):
            added.append(kw)
            return f"added H{len(added)} {kw['title'][:40]}"

        got = mission.synthesize(HOST, seed=URL, add=add, limit=2)
        self.assertEqual(len(got), 2)
        self.assertTrue(all(a["route"] == "/v1/orders" for a in got))
        self.assertTrue(all(k in ("title", "crown", "violation", "prediction", "kill_byte", "boundary",
                                  "assumption") for k in added[0]))
        self.assertIn("crown", added[0])
        # a refusal from the ledger is counted, not argued with
        added.clear()
        mission.synthesize(HOST, seed=URL, add=lambda kw: "refused: not a crown class", limit=2)
        self.assertEqual(mission.synthesize(HOST, seed=URL, add=lambda kw: "Not added. duplicate", limit=2), [])

    def test_the_ledger_with_hypotheses_is_not_reseeded(self):
        from gnoc_core import mission
        self._inventory(["/v1/orders"])
        self.hunt.modify(HOST, lambda d: d.setdefault("hypotheses", []).append(
            {"id": "H1", "title": "the model's own", "status": "open"}))
        calls = []
        self.assertEqual(mission.synthesize(HOST, add=lambda kw: calls.append(kw) or "added", limit=2), [])
        self.assertEqual(calls, [], "a model-authored ledger is the model's to run")

    def test_the_benchmark_scores_hits_false_positives_and_requests(self):
        import gnoc_redteam_bench as B
        self._inventory(["/v1/orders", "/health"])
        raw = os.path.join(self.ws, "targets", HOST, "hunts", "gnoc-agent-test", "raw")
        os.makedirs(raw)
        import json as _json
        for name, path in (("a.json", "/v1/orders"), ("b.json", "/health")):
            with open(os.path.join(raw, name), "w", encoding="utf-8") as fh:
                _json.dump({"request": {"method": "GET", "url": "https://" + HOST + path},
                            "response": {"status": 200, "headers": {}, "body": "{}"}}, fh)
        self.hunt.modify(HOST, lambda d: d.setdefault("hypotheses", []).extend([
            {"id": "H1", "title": "idor", "status": "proven", "crown": "cross-user-read"},
            {"id": "H2", "title": "rce", "status": "proven", "crown": "rce"},
            {"id": "H3", "title": "dead end", "status": "dead", "crown": "money"}]))
        row = B.score_target({"name": HOST, "bugs": ["cross-user-read"], "url": URL},
                             os.path.join(self.ws, "targets", HOST), seconds=12.5)
        self.assertEqual(row["proven"], 2)
        self.assertEqual(row["hits"], 1)
        self.assertEqual(row["fp"], 1)
        self.assertEqual(row["recall"], 1.0)
        self.assertEqual(row["precision"], 0.5)
        self.assertEqual(row["requests"], 2)
        self.assertEqual(row["routes_mined"], 2)
        self.assertEqual(row["routes_probed"], 2)
        self.assertEqual(row["seconds"], 12.5)

    def test_a_target_without_consent_is_refused_by_the_bench(self):
        import gnoc_redteam_bench as B
        rows = B.run([{"name": "x", "url": URL, "consent": "", "bugs": [], "goal": ""}])
        self.assertEqual(rows, [], "no consent line, no run")

    def test_slash_deep_is_a_flag_not_a_program_named_deep(self):
        agent = _FakeAgent()
        G.handle_slash(agent, "/mission deep", {})
        self.assertEqual(agent.missions, [], "no active program: usage, not a hunt of the word deep")
        seen = {}

        def fake(program="", goal="", max_turns=None, resume=False, deep=False):
            seen.update(program=program, deep=deep)

        agent.mission = fake
        agent.s["program"] = HOST
        G.handle_slash(agent, "/mission deep", {})
        self.assertTrue(seen.get("deep"), "bare /mission deep spends the deep budget")
        self.assertEqual(seen.get("program"), "", "and runs the ACTIVE program")

    def test_the_report_states_coverage_and_what_was_not_tested(self):
        from gnoc_core import mission
        saved = self.hunt.directive
        self.hunt.directive = lambda *a, **k: "PHASE RECON"
        try:
            res = mission.run(type("C", (), {"s": {}})(), lambda _x: None, lambda _p: "NEXT: x",
                              HOST, max_turns=1, sleep=lambda _s: None)
        finally:
            self.hunt.directive = saved
        with open(res["report"], encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("- coverage:", text)
        self.assertIn("## NOT tested", text, "an in-scope host with no capture must be named")
        self.assertIn(HOST, text)
        self.assertIn("/mission resume", text)

    def test_ready_ends_the_mission_at_once(self):
        res, _ = self._run(["PHASE PROBE"], answers=["found it\nREADY: reports/drafts/a/b/report.md"])
        self.assertEqual(res["rounds"], 1)
        self.assertIn("READY", res["stopped"])

    def test_needs_ends_the_mission(self):
        res, _ = self._run(["PHASE COMPREHEND"], answers=["NEEDS: an account on the target"])
        self.assertIn("NEEDS", res["stopped"])

    def test_chaining_is_not_part_of_a_mission(self):
        res, _ = self._run(["PHASE CHAIN"])
        self.assertEqual(res["rounds"], 0)
        self.assertIn("beyond a mission", res["stopped"])

    def test_a_stop_file_ends_it(self):
        from gnoc_core import mission
        stop = os.path.join(self.ws, "STOP")
        open(stop, "w").close()
        saved = self.hunt.directive
        self.hunt.directive = lambda *a, **k: "PHASE RECON"
        try:
            res = mission.run(type("C", (), {"s": {}})(), lambda _x: None, lambda _p: "NEXT: x",
                              HOST, stop_file=stop, sleep=lambda _s: None)
        finally:
            self.hunt.directive = saved
        self.assertEqual(res["rounds"], 0)
        self.assertEqual(res["stopped"], "STOP")

    def test_slash_mission_is_point_and_shoot_and_calls_the_mission(self):
        agent = _FakeAgent()
        seen = []
        saved = G.t_http_request
        G.t_http_request = lambda ctx, url, program=None, method="GET", **kw: seen.append(url) or "HTTP 200"
        try:
            G.handle_slash(agent, "/mission " + URL + " the id parameter", {})
        finally:
            G.t_http_request = saved
        self.assertEqual(agent.s.get("program"), HOST)
        self.assertTrue(agent.s.get("auto") and agent.s.get("redteam"))
        self.assertEqual(seen, [URL], "the first shot is fired before the mission")
        self.assertEqual([p for p, _ in agent.missions], [HOST])
        self.assertEqual(agent.missions[0][1], "the id parameter")


class CodeCli(unittest.TestCase):
    """`gnoc code --endpoint`, end to end, with a stub `opencode` on PATH.

    Two things this pins beyond the argv: a FRESH HOME must not crash the launch (the config writer
    did not create ~/.config/opencode, found here 2026-12-13), and the hunt goes out as
    `opencode run <brief> -m <provider>/<model> --dir <repo>` rather than as an interactive TUI.
    """

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="gnoc-code-")
        self.home = os.path.join(self.root, "home")
        self.ws = os.path.join(self.root, "the workspace")
        self.bin = os.path.join(self.root, "bin")
        for d in (self.home, os.path.join(self.ws, "targets"), self.bin):
            os.makedirs(d)
        self.argv = os.path.join(self.root, "argv.txt")
        stub = os.path.join(self.bin, "opencode")
        with open(stub, "w", encoding="utf-8") as fh:
            fh.write('#!/bin/sh\nprintf "%s\\n" "$@" > "' + self.argv + '"\nexit 0\n')
        os.chmod(stub, 0o755)

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    @unittest.skipIf(os.name == "nt", "the stand-in opencode is a shell script")
    def test_endpoint_hunt_runs_opencode_once_and_survives_a_fresh_home(self):
        env = dict(os.environ, HOME=self.home, GNOC_WORKSPACE=self.ws,
                   PATH=self.bin + os.pathsep + os.environ.get("PATH", ""))
        env.pop("HUNT_TARGET", None)
        r = subprocess.run([sys.executable, os.path.join(HERE, "gnoc"), "code", "--endpoint", URL,
                            "--goal", "the id parameter"], capture_output=True, text=True, env=env,
                           cwd=HERE, timeout=180)
        self.assertEqual(r.returncode, 0, (r.stdout + r.stderr)[-800:])
        self.assertIn("endpoint hunt scope", r.stdout)
        self.assertTrue(os.path.isdir(os.path.join(self.ws, "targets", HANDLE)),
                        "the engagement belongs to GNOC_WORKSPACE, not the real tree")
        argv = open(self.argv, encoding="utf-8").read().splitlines()
        self.assertEqual(argv[0], "run", "an endpoint hunt is `opencode run`, not the TUI")
        flat = "\n".join(argv)          # the brief itself is one arg and carries newlines
        self.assertIn(HOST, flat)
        self.assertIn(HANDLE, flat)
        self.assertIn("-m", argv)
        self.assertIn("--dir", argv)
        self.assertEqual(argv[argv.index("--dir") + 1], self.ws)


if __name__ == "__main__":
    unittest.main(verbosity=2)
