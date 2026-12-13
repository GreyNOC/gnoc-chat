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
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gnoc_agent as G  # noqa: E402
import gnoc_endpoint as E  # noqa: E402
import gnoc_tools.net as N  # noqa: E402
from bbtools import lib_scope  # noqa: E402

HOST = "api.acme-labs.net"
URL = "https://" + HOST + "/v1/users/42"
HANDLE = "endpoint-" + HOST


def _ws():
    """A throwaway workspace. The folder is named the workspace on purpose: the real bash hook derives
    the workspace root from the payload's cwd, so a copy of it only resolves the temp tree when the
    path ends that way."""
    root = os.path.join(tempfile.mkdtemp(prefix="gnoc-endpoint-"), "the workspace")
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
            "https://github.com/a/b": "third-party",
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
            p = subprocess.run(["bash", hook], input=json.dumps(payload), capture_output=True, text=True,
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
        self.assertIn("EXACT host", text)
        self.assertNotIn("ask for a bug-bounty program", text.lower())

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


if __name__ == "__main__":
    unittest.main(verbosity=2)
