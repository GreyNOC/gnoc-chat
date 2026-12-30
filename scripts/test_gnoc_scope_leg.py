#!/usr/bin/env python3
"""The leg gate: one operator-authored exact host, for one named leg, one method, until one expiry.

A federation leg needs to open a customer IdP that is deliberately outside the programme's SCOPE.txt.
That is an exception, not a second scope: the normal program_allows() gate must stay closed, the file is
operator-owned, the host is exact, the method is named, the row expires, and every other off-scope request
is still refused. These tests are the negative half of that promise (stdlib unittest, no target network).
"""
import http.server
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
import gnoc_browser as B  # noqa: E402
import gnoc_tools.net as N  # noqa: E402
from bbtools import bh, lib_scope  # noqa: E402
from gnoc_core import paths as P  # noqa: E402
from gnoc_core import cli as CLI  # noqa: E402


LEG = "devidp"
FUTURE = "2099-01-01T00:00:00Z"
IDP = "idp.other.test"


class LegGate(unittest.TestCase):
    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="gnoc-leg-"))
        self.prog = "legprog"
        self.pdir = os.path.join(self.tmp, "targets", self.prog)
        os.makedirs(self.pdir)
        with open(os.path.join(self.pdir, "SCOPE.txt"), "w", encoding="utf-8") as fh:
            fh.write("# hackerone.com/p/legprog\nWILDCARD *.target.test\n")
        with open(os.path.join(self.pdir, "PROGRAM.md"), "w", encoding="utf-8") as fh:
            fh.write("# legprog - HackerOne program\nCrafted testing only.\n")
        with open(os.path.join(self.pdir, "NOSCOPE.txt"), "w", encoding="utf-8") as fh:
            fh.write("internal.target.test\n")
        self.legfile = os.path.join(self.pdir, "LEG-ALLOW.tsv")
        self._write_leg(f"{LEG}\t{IDP}\tGET,POST,OPTIONS\t{FUTURE}\tHCA candidate login page\n")
        self.saved_ws = G.WS
        G.WS = self.tmp

    def tearDown(self):
        G.WS = self.saved_ws
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _write_leg(self, text):
        with open(self.legfile, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.chmod(self.legfile, 0o644)

    # ---------------------------------------------------------------- the row itself
    def test_exact_host_and_method_are_allowed(self):
        self.assertEqual(lib_scope.leg_allows(f"https://{IDP}/idp/samlSSO", self.prog, LEG, "GET",
                                              root=self.tmp), (True, f"leg {LEG}"))
        self.assertTrue(lib_scope.leg_allows(IDP, self.prog, LEG, "POST", root=self.tmp)[0])

    def test_a_subdomain_is_not_the_exact_host(self):
        ok, why = lib_scope.leg_allows(f"https://evil.{IDP}/", self.prog, LEG, "GET", root=self.tmp)
        self.assertEqual((ok, why), (False, "host-not-in-leg"))

    def test_an_unlisted_host_is_refused(self):
        ok, why = lib_scope.leg_allows("https://other.example/", self.prog, LEG, "GET", root=self.tmp)
        self.assertEqual((ok, why), (False, "host-not-in-leg"))

    def test_the_method_must_be_named(self):
        ok, why = lib_scope.leg_allows(f"https://{IDP}/", self.prog, LEG, "DELETE", root=self.tmp)
        self.assertEqual((ok, why), (False, "method-not-in-leg"))

    def test_an_expired_row_is_dead_for_every_method(self):
        self._write_leg(f"{LEG}\t{IDP}\tGET,POST\t2000-01-01T00:00:00Z\told\n")
        for method in ("GET", "POST"):
            self.assertEqual(lib_scope.leg_allows(f"https://{IDP}/", self.prog, LEG, method, root=self.tmp),
                             (False, "leg-expired"))

    def test_expiry_without_a_timezone_is_refused(self):
        self._write_leg(f"{LEG}\t{IDP}\tGET\t2099-01-01T00:00:00\tno zone\n")
        self.assertEqual(lib_scope.leg_allows(f"https://{IDP}/", self.prog, LEG, "GET", root=self.tmp),
                         (False, "leg-expiry-without-zone"))

    def test_third_party_platforms_are_never_a_leg(self):
        self._write_leg(f"{LEG}\tgithub.com\tGET\t{FUTURE}\tcode host\n")
        self.assertEqual(lib_scope.leg_allows("https://github.com/x", self.prog, LEG, "GET", root=self.tmp),
                         (False, "third-party"))

    def test_ip_literals_are_never_a_leg(self):
        self._write_leg(f"{LEG}\t127.0.0.1\tGET\t{FUTURE}\tloopback\n")
        self.assertEqual(lib_scope.leg_allows("https://127.0.0.1/x", self.prog, LEG, "GET", root=self.tmp),
                         (False, "ip-not-allowed"))

    def test_a_missing_file_is_not_an_allow(self):
        os.unlink(self.legfile)
        self.assertEqual(lib_scope.leg_allows(f"https://{IDP}/", self.prog, LEG, "GET", root=self.tmp),
                         (False, "no-leg-file"))

    @unittest.skipIf(os.name == "nt", "Windows has no owner-only mode bits")
    def test_a_group_writable_file_is_refused(self):
        os.chmod(self.legfile, 0o664)
        self.assertEqual(lib_scope.leg_allows(f"https://{IDP}/", self.prog, LEG, "GET", root=self.tmp),
                         (False, "leg-file-writable-by-group-or-other"))

    def test_the_wrong_leg_name_does_not_match(self):
        self.assertEqual(lib_scope.leg_allows(f"https://{IDP}/", self.prog, "other", "GET", root=self.tmp),
                         (False, "host-not-in-leg"))

    def test_prose_punctuation_around_the_leg_id_is_cleaned(self):
        self.assertEqual(lib_scope.normalize_leg("devidp”, "), "devidp")
        self.assertEqual(lib_scope.normalize_leg("'devidp'"), "devidp")
        self.assertEqual(lib_scope.leg_allows(f"https://{IDP}/", self.prog, "devidp”, ", "GET",
                                              root=self.tmp), (True, "leg devidp"))

    # ---------------------------------------------------------------- the program gate
    def test_program_allows_stays_closed_without_a_leg_argument(self):
        self.assertEqual(lib_scope.program_allows(f"https://{IDP}/", self.prog, self.tmp),
                         (False, "not-in-scope"))

    def test_program_gate_refuses_the_idp_without_a_leg(self):
        _pol, err = N._program_gate(self.prog, f"https://{IDP}/")
        self.assertIn("OUT_OF_SCOPE", err or "")

    def test_program_gate_allows_only_the_named_leg_host(self):
        pol, err = N._program_gate(self.prog, f"https://{IDP}/", leg=LEG, method="GET")
        self.assertIsNone(err, err)
        self.assertEqual(pol.get("leg"), f"leg {LEG}")
        _pol, err = N._program_gate(self.prog, "https://other.example/", leg=LEG, method="GET")
        self.assertIn("host-not-in-leg", err or "")

    def test_noscope_beats_the_leg(self):
        _pol, err = N._program_gate(self.prog, "https://internal.target.test/", leg=LEG, method="GET")
        self.assertIn("noscope", err or "")

    def test_a_leg_never_receives_a_program_identity(self):
        ctx = G.Ctx({"program": self.prog, "sid": "leg-test"})
        out = G.t_http_request(ctx, f"https://{IDP}/", program=self.prog, as_identity="A", leg=LEG)
        self.assertIn("never receives a program identity", out)
        out = G.t_browser(ctx, f"https://{IDP}/", program=self.prog, as_identity="A", leg=LEG)
        self.assertIn("never receives a program identity", out)

    # ---------------------------------------------------------------- write guards
    def test_the_leg_file_is_protected_from_the_model(self):
        self.assertIn("/LEG-ALLOW.tsv", G._GATE_OWNED)
        self.assertIsNotNone(P.WRITE_DENY.search(f"targets/{self.prog}/LEG-ALLOW.tsv"))
        with mock.patch.object(P, "root", return_value=self.tmp):
            why = P._write_refusal(self.legfile)
        self.assertIn("protected", why)

    # ---------------------------------------------------------------- browser route check
    def test_browser_leg_check_is_exact_and_method_aware(self):
        check = B._leg_check(self.prog, LEG)
        saved = B._WS
        B._WS = self.tmp
        try:
            self.assertTrue(check(f"https://{IDP}/idp/samlSSO", "GET"))
            self.assertFalse(check(f"https://evil.{IDP}/", "GET"))
            self.assertFalse(check(f"https://{IDP}/", "DELETE"))
            self.assertFalse(B._leg_check(self.prog, "")("https://" + IDP + "/", "GET"))
        finally:
            B._WS = saved


class RedirectStop(unittest.TestCase):
    """An in-scope URL that redirects off-scope must be captured as the 3xx, not followed."""

    @classmethod
    def setUpClass(cls):
        class Landed(http.server.BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                body = b"landed"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_a):
                pass

        cls.target = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Landed)
        cls.target_port = cls.target.server_address[1]
        threading.Thread(target=cls.target.serve_forever, daemon=True).start()

        class Redirect(http.server.BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{cls.target_port}/landed")
                self.end_headers()

            def log_message(self, *_a):
                pass

        cls.redirect = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Redirect)
        cls.redirect_port = cls.redirect.server_address[1]
        threading.Thread(target=cls.redirect.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        for srv in (cls.redirect, cls.target):
            srv.shutdown()
            srv.server_close()

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="gnoc-redir-")
        self.scope = os.path.join(self.tmp, "SCOPE.txt")
        with open(self.scope, "w", encoding="utf-8") as fh:
            fh.write("=127.0.0.1\n")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_redirects_off_by_default_returns_the_302(self):
        r = bh.req(f"http://127.0.0.1:{self.redirect_port}/start", scope_file=self.scope, via="direct",
                   allow_redirects=False)
        self.assertEqual(r["status"], 302)
        loc = next((v for k, v in r["headers"].items() if k.lower() == "location"), "")
        self.assertIn(f"127.0.0.1:{self.target_port}", loc)
        self.assertNotEqual(r["body"], "landed")

    def test_explicit_allow_redirects_still_works(self):
        r = bh.req(f"http://127.0.0.1:{self.redirect_port}/start", scope_file=self.scope, via="direct",
                   allow_redirects=True)
        self.assertEqual(r["status"], 200)
        self.assertEqual(r["body"], "landed")


class HuntPinAdoption(unittest.TestCase):
    """HUNT_TARGET is the process pin; the chat context must agree with it when no launch folder set one."""

    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="gnoc-pin-"))
        os.makedirs(os.path.join(self.tmp, "targets", "legprog"))
        with open(os.path.join(self.tmp, "targets", "legprog", "SCOPE.txt"), "w", encoding="utf-8") as fh:
            fh.write("WILDCARD *.target.test\n")
        self.saved_ws = CLI.STATE.ws
        CLI.STATE.ws = self.tmp

    def tearDown(self):
        CLI.STATE.ws = self.saved_ws
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _agent(self, program=None):
        class Agent:
            def __init__(self):
                self.s = {}
                self.ctx = types.SimpleNamespace(program=program)
                self.saved = False

            def save(self):
                self.saved = True
        return Agent()

    def test_adopts_a_valid_pin_when_no_folder_set_a_program(self):
        agent = self._agent()
        with mock.patch.dict(os.environ, {"HUNT_TARGET": "legprog"}):
            self.assertEqual(CLI._adopt_hunt_pin(agent), "legprog")
        self.assertEqual(agent.s["program"], "legprog")
        self.assertEqual(agent.s["stance"], "hunt")
        self.assertTrue(agent.saved)

    def test_a_missing_scope_file_is_not_adopted(self):
        agent = self._agent()
        with mock.patch.dict(os.environ, {"HUNT_TARGET": "missing"}):
            self.assertEqual(CLI._adopt_hunt_pin(agent), "")
        self.assertNotIn("program", agent.s)

    def test_the_pin_replaces_a_saved_program(self):
        agent = self._agent(program="other")
        with mock.patch.dict(os.environ, {"HUNT_TARGET": "legprog"}):
            self.assertEqual(CLI._adopt_hunt_pin(agent), "legprog")
        self.assertEqual(agent.s["program"], "legprog")
        self.assertEqual(agent.s["stance"], "hunt")

    def test_the_same_pin_is_a_noop(self):
        agent = self._agent(program="legprog")
        with mock.patch.dict(os.environ, {"HUNT_TARGET": "legprog"}):
            self.assertEqual(CLI._adopt_hunt_pin(agent), "")
        self.assertNotIn("program", agent.s)

    def test_a_path_like_pin_is_refused(self):
        agent = self._agent()
        with mock.patch.dict(os.environ, {"HUNT_TARGET": "../legprog"}):
            self.assertEqual(CLI._adopt_hunt_pin(agent), "")
        self.assertNotIn("program", agent.s)

    def test_the_app_scripts_precede_a_workspace_copy(self):
        app = os.path.realpath(os.path.dirname(G.__file__))
        entries = [os.path.realpath(p) for p in sys.path if p]
        self.assertIn(app, entries)
        ws_scripts = os.path.realpath(os.path.join(G.WS, "scripts"))
        if ws_scripts != app:
            self.assertLess(entries.index(app), entries.index(ws_scripts))


if __name__ == "__main__":
    unittest.main()
