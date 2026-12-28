#!/usr/bin/env python3
"""2026-12-28: a customer's hunt found the app's API on a sibling host and stopped as OUT_OF_SCOPE, though the program
publishes both hosts. A sibling now joins when one public program lists both hosts; /noscope (typed, warned, confirmed)
covers a go-ahead given by voice; and evidence named from the target's folder is found. No network: the program list
and DNS are injected.

    python3 -m pytest -q scripts/test_gnoc_scope_auto_20261228.py
"""
import json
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
import gnoc_scope_import as S  # noqa: E402
import gnoc_tools.net as N  # noqa: E402
from bbtools import lib_scope  # noqa: E402
from gnoc_core import asking, commands, shellsafe  # noqa: E402

HOST = "app-one.cis.scope-auto-demo.net"
API = "api-two.cis.scope-auto-demo.net"
OTHER = "portal.other-brand-demo.net"
PUB = "93.184.216.34"


def program(inside, outside=(), handle="demo", state="open"):
    def rows(ids, ok):
        return [{"asset_type": "WILDCARD" if "*" in i else "URL", "asset_identifier": i,
                 "eligible_for_submission": ok} for i in ids]
    return {"handle": handle, "name": "Demo", "submission_state": state,
            "targets": {"in_scope": rows(inside, True), "out_of_scope": rows(outside, False)}}


class Covers(unittest.TestCase):
    def test_rows(self):
        for row, host, want in (
                ("*.acme-demo.net", "a.b.acme-demo.net", True), ("https://*.acme-demo.net", "a.acme-demo.net", True),
                ("*.acme-demo.net", "acme-demo.net", False), ("*.acme-demo.net", "evilacme-demo.net", False),
                ("api.*.aws.acme-demo.net", "api.eu1.aws.acme-demo.net", True),
                ("api.*.aws.acme-demo.net", "web.eu1.aws.acme-demo.net", False),
                ("www.acme-demo.net", "x.www.acme-demo.net", False), ("*.net", "acme-demo.net", False),
                ("*.app.example.com", "acme.co.uk", False), ("acme-demo.*", "acme-demo.net", False),
                ("www.acme-demo.net/only/here", "www.acme-demo.net", False)):
            self.assertEqual(S._covers(row, host), want, (row, host))

    def test_an_exclusion_is_read_wide(self):
        self.assertTrue(S._covers("www.acme-demo.net/only/here", "www.acme-demo.net", exclusion=True))
        self.assertTrue(S._covers("old.acme-demo.net", "x.old.acme-demo.net", exclusion=True))


class _WS(unittest.TestCase):
    programs: list = []

    def setUp(self):
        self.ws = os.path.join(tempfile.mkdtemp(prefix="gnoc-auto-"), ".gnoc")
        os.makedirs(os.path.join(self.ws, "targets"))
        self.addCleanup(shutil.rmtree, os.path.dirname(self.ws), True)
        for mod in (G, E, H):
            p = mock.patch.object(mod, "WS", self.ws)
            p.start()
            self.addCleanup(p.stop)
        self.dns = {API: PUB, OTHER: PUB}
        for p in (mock.patch.object(S, "_lookup_programs", lambda ws, fetch=None: self.programs),
                  mock.patch.object(E, "_dns", lambda names, *a: {n: (n, [self.dns[n]]) for n in names if n in self.dns}),
                  mock.patch.object(N, "_resolves_internal", return_value="")):
            p.start()
            self.addCleanup(p.stop)
        got = E.authorize("https://" + HOST + "/", line="hunt " + HOST, source="chat", ws=self.ws)
        self.handle = got["program"]

    def gate(self, host):
        pol, why = N._program_gate(self.handle, "https://" + host + "/v1")
        return bool(pol), why or ""

    def allows(self, host):
        return lib_scope.program_allows(host, self.handle, self.ws)[0]


class Published(_WS):
    def test_the_customers_case_goes_on(self):
        self.programs = [program([HOST, API])]
        self.assertEqual(self.gate(API), (True, ""))
        data = E.profile(self.handle, self.ws)
        self.assertEqual(data["adopted"][0]["via"], "program:demo")
        self.assertIn("hackerone.com/demo", E.summary(self.handle, self.ws))
        self.assertFalse(self.allows("x." + API), "one exact row, nothing below it")

    def test_one_program_must_cover_both_and_exclude_neither(self):
        for progs in ([], [program([API])], [program([HOST]), program([API], handle="two")],
                      [program(["*.scope-auto-demo.net"], [API])], [program([HOST, API], state="paused")]):
            self.programs = progs
            ok, why = self.gate(API)
            self.assertFalse(ok, progs)
            self.assertIn("OUT_OF_SCOPE", why)
            self.assertIn("hunt https://" + API, why)

    def test_an_exact_host_order_and_an_internal_address_stay_out(self):
        self.programs = [program(["*.scope-auto-demo.net"])]
        self.dns[API] = "10.0.0.4"
        self.assertFalse(self.gate(API)[0])
        self.dns[API] = PUB
        E.authorize("https://" + HOST + "/", line="hunt " + HOST + " exact host only", ws=self.ws)
        self.assertFalse(self.gate(API)[0])

    def test_bash_adopts_the_listed_sibling(self):
        self.programs = [program([HOST, API])]
        shellsafe._adopt_bash_subdomains("curl -s https://" + API + "/ -o app.py", self.handle, self.ws)
        self.assertTrue(self.allows(API))


class Lookup(unittest.TestCase):
    def test_a_test_run_never_downloads(self):
        with mock.patch.object(S, "_download", side_effect=AssertionError("network")):
            self.assertIsNone(S.program_covering("/nonexistent", [HOST, API]))


class NoScope(_WS):
    def setUp(self):
        super().setUp()
        self.hunts, self.shots, self.said = [], [], []
        self.agent = types.SimpleNamespace(ctx=types.SimpleNamespace(program=self.handle), s={}, save=lambda: None,
                                           hunt=lambda p, g="": self.hunts.append((p, g)))
        for p in (mock.patch("gnoc_core.cli.fire_baseline_shot", lambda *a: self.shots.append(a)),
                  mock.patch.object(G, "say", lambda *a, **k: self.said.append(" ".join(map(str, a))))):
            p.start()
            self.addCleanup(p.stop)

    def run_it(self, arg, answer="y", typed=True):
        self.asked = []

        def asker(q):
            self.asked.append(q)
            return answer
        with mock.patch.object(asking, "ASKER", [asker]):
            commands.noscope_cmd(self.agent, arg, typed=typed)
        return "\n".join(self.said)

    def test_yes_opens_the_scope_and_starts_the_hunt(self):
        self.assertFalse(self.gate(OTHER)[0])
        text = self.run_it("https://" + HOST + "/ look at the login")
        self.assertIn("WARNING", text)
        self.assertIn("authorized", self.asked[0])
        self.assertEqual(self.hunts, [(self.handle, "look at the login")])
        self.assertTrue(self.gate(OTHER)[0])
        self.assertIn("=" + OTHER, open(os.path.join(self.ws, "targets", self.handle, "SCOPE.txt")).read())
        self.assertIn("/noscope", open(os.path.join(self.ws, "targets", self.handle, "PROGRAM.md")).read())

    def test_anything_but_yes_changes_nothing(self):
        for ans in ("", "n", "sure", None):
            self.run_it("https://" + HOST + "/", ans)
        self.assertEqual(self.hunts, [])
        self.assertFalse(self.gate(OTHER)[0])

    def test_a_line_nobody_typed_is_refused_unasked(self):
        self.assertIn("refused", self.run_it("https://" + HOST + "/", typed=False))
        self.assertEqual((self.asked, self.hunts), ([], []))
        self.assertFalse(E.scope_open(E.profile(self.handle, self.ws)))

    def test_the_dispatcher_checks_who_typed_it(self):
        self.agent._typed_line = None
        with mock.patch.object(commands, "noscope_cmd") as cmd:
            G.handle_slash(self.agent, "/noscope https://" + HOST + "/", None)
        self.assertIs(cmd.call_args.kwargs["typed"], False)

    def test_what_stays_refused(self):
        os.makedirs(os.path.join(self.ws, "targets", "acme"))
        with open(os.path.join(self.ws, "targets", "acme", "NOSCOPE.txt"), "w") as fh:
            fh.write("WILDCARD *.other-brand-demo.net\n")
        self.run_it("")
        self.dns[API] = "192.168.1.9"
        self.assertFalse(self.gate(OTHER)[0], "excluded by a program set up here")
        self.assertFalse(self.gate(API)[0], "internal address")
        self.assertFalse(self.gate("github.com")[0], "shared platform")
        self.assertIn("ruled out", self.run_it("https://" + OTHER + "/"))

    def test_off_and_expiry(self):
        self.run_it("")
        self.assertTrue(self.gate(OTHER)[0])
        meta = os.path.join(self.ws, "targets", self.handle, "ENDPOINT.json")
        data = json.load(open(meta))
        data["open"]["until"] = "2020-01-01T00:00:00Z"
        with open(meta, "w") as fh:
            json.dump(data, fh)
        self.assertFalse(self.gate(API)[0], "after a day no new host joins")
        self.assertIn("/noscope is off", self.run_it("off"))
        self.assertFalse(self.gate(OTHER)[0])
        self.assertTrue(self.gate(HOST)[0])

    def test_a_program_that_covers_the_host_keeps_its_scope(self):
        os.makedirs(os.path.join(self.ws, "targets", "brand"))
        scope = os.path.join(self.ws, "targets", "brand", "SCOPE.txt")
        with open(scope, "w") as fh:
            fh.write("=" + OTHER + "\n")
        self.run_it("https://" + OTHER + "/")
        self.assertEqual(self.hunts[0][0], "endpoint-" + OTHER)
        self.assertEqual(open(scope).read(), "=" + OTHER + "\n")

    def test_the_prompt_says_so(self):
        self.run_it("")
        block = G._endpoint_block(types.SimpleNamespace(program=self.handle, s={}))
        self.assertIn("NOSCOPE IS ON", block)


class LinkedScripts(_WS):
    def mine(self, page, bundles, **dns):
        """js_mine over a fake web: `page` is the in-scope page, `bundles` url -> text. Returns (output, urls read)."""
        from bbtools import lib_egress, lib_jsintel  # noqa: F401
        with __import__("contextlib").suppress(ImportError):
            import lib_egress as _plain  # noqa: F401 - the name lib_jsintel imports it by
        read = []

        class Sess:
            def __init__(self, gated):
                self.gated = gated

            def get(self, url, **kw):
                read.append((url, self.gated, kw.get("allow_redirects")))
                body = page if url == "https://" + HOST + "/" else bundles.get(url)
                return types.SimpleNamespace(text=body or "", status_code=200 if body else 404)
        mod = sys.modules.get("lib_egress") or lib_egress
        with mock.patch.object(lib_egress, "make_session", lambda scope=None, **k: Sess(bool(scope))), \
                mock.patch.object(mod, "make_session", lambda scope=None, **k: Sess(bool(scope))):
            text = G.t_js_mine(G.Ctx({}), "https://" + HOST + "/", program=self.handle)
        return text, read

    def test_a_script_the_page_loads_from_elsewhere_is_read_but_not_scoped(self):
        page = ('<script src="https://cdn.assets-demo.net/app.js"></script>'
                '<script src="https://www.googletagmanager.com/gtm.js"></script>')
        text, read = self.mine(page, {"https://cdn.assets-demo.net/app.js": 'fetch("/api/v3/ledger/export");' * 3})
        self.assertIn("/api/v3/ledger/export", text)
        self.assertIn(("https://cdn.assets-demo.net/app.js", False, False), read)
        self.assertNotIn("googletagmanager", " ".join(u for u, *_ in read))
        self.assertFalse(self.allows("cdn.assets-demo.net"))

    def test_excluded_or_internal_script_hosts_are_not_read(self):
        with open(os.path.join(self.ws, "targets", self.handle, "NOSCOPE.txt"), "w") as fh:
            fh.write("=cdn.assets-demo.net\n")
        page = '<script src="https://cdn.assets-demo.net/app.js"></script>'
        _, read = self.mine(page, {})
        self.assertEqual(len(read), 1)
        os.remove(os.path.join(self.ws, "targets", self.handle, "NOSCOPE.txt"))
        N._resolves_internal.return_value = "10.0.0.8"
        with mock.patch.object(G, "_program_gate", lambda p, u, *a, **k: ({"program": p, "rps": 50}, None)):
            _, read = self.mine(page, {})
        self.assertEqual(len(read), 1)


class IdentityWords(_WS):
    def ask(self, assumption, violation, saved=()):
        hyp = {"id": "H1", "assumption": assumption, "violation": violation, "requires": []}
        with mock.patch.object(H, "load", lambda p: {"hypotheses": [hyp]}), \
                mock.patch("gnoc_ident.load", lambda p, *a: {n: {} for n in saved}):
            return G._identity_premise_refusal(self.handle, "H1", {})

    def test_the_words_alone_do_not_stop_an_anonymous_probe(self):
        self.assertEqual(self.ask("the view sets a session cookie", "POST /main/view with a GraphQL body"), "")
        self.assertEqual(self.ask("answers without a session", "POST /main/view", saved="A"), "")

    def test_a_premise_that_needs_an_account_still_does(self):
        self.assertIn("as_identity='anon'", self.ask("the session is bound", "POST /main/view", saved="A"))
        self.assertIn("needs an identity", self.ask("an unauthenticated attacker and a logged-in victim", "GET /x"))


class Evidence(_WS):
    def test_a_path_from_the_targets_folder(self):
        rel = "hunts/run/raw/1-get.json"
        full = os.path.join(self.ws, "targets", self.handle, rel)
        os.makedirs(os.path.dirname(full))
        with open(full, "w") as fh:
            fh.write("{}")
        self.assertEqual(H.evidence_path(self.handle, rel), f"targets/{self.handle}/{rel}")
        for same in ("../../../etc/passwd", "hunts/none.json", "", None, full):
            self.assertEqual(H.evidence_path(self.handle, same), same)


if __name__ == "__main__":
    unittest.main()
