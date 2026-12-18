#!/usr/bin/env python3
"""2026-12-16: a subdomain of an endpoint engagement works on first probe, not as a scope complaint.

The complaint: hunting a domain/endpoint kept stopping with a "scope issue" when the host was clearly a
subdomain of the one named (the redirect to www.<host>, the API host in the page). Now the probe gate adopts
a subdomain into the endpoint engagement's SCOPE.txt on first use, with the same floor/DNS/same-site check
recon uses; a sibling, the parent, an exact-host engagement and an intaken program are never widened. Typing
`/hunt <host|url>` also mints the endpoint scope instead of refusing "no program matches".

    python3 -m pytest -q scripts/test_gnoc_scope_smooth_20261216.py
"""
import os
import shutil
import sys
import types
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gnoc_agent as G  # noqa: E402
import gnoc_browser as B  # noqa: E402
import gnoc_endpoint as E  # noqa: E402
import gnoc_hunt as H  # noqa: E402
import gnoc_tools.net as N  # noqa: E402
from gnoc_core import cli  # noqa: E402
from bbtools import lib_scope  # noqa: E402
from test_gnoc_endpoint_hunt import _FakeAgent, _SAY_NAMES, _Say, _ws  # noqa: E402

HOST = "chat.scope-smooth-demo.net"
URL = "https://" + HOST + "/"
HANDLE = "endpoint-" + HOST
PUB = "93.184.216.34"


def dns(table):
    """Resolver in gnoc_endpoint._dns's shape: name -> ip | (canonical, [ips]) | None."""
    def resolve(names, *args, **kwargs):   # also stands in for _dns(names, timeout)
        out = {}
        for n in names:
            if n not in table:
                continue
            got = table[n]
            out[n] = None if got is None else (got if isinstance(got, tuple) else (n, [got]))
        return out
    return resolve


class _Base(unittest.TestCase):
    line = "hunt " + HOST

    def setUp(self):
        self.ws = _ws()
        self.saved = (G.WS, E.WS, H.WS, B._WS)
        G.WS = E.WS = H.WS = B._WS = self.ws
        self.addCleanup(self._restore)
        got = E.authorize(URL, line=self.line, source="chat", ws=self.ws)
        self.assertTrue(got["ok"], got)
        self.handle = got["program"]
        self.scope = os.path.join(self.ws, "targets", self.handle, "SCOPE.txt")

    def _restore(self):
        G.WS, E.WS, H.WS, B._WS = self.saved
        shutil.rmtree(os.path.dirname(self.ws), ignore_errors=True)

    def gate(self, url, program=None, table=None):
        with mock.patch.object(N, "_resolves_internal", return_value=""), \
                mock.patch.object(E, "_dns", dns(table or {})), \
                mock.patch("bbtools.lib_policy.policy",
                           return_value={"network_ok": True, "status": "OK", "rate": 3}):
            return N._program_gate(self.handle if program is None else program, url)


class SubdomainOnFirstProbe(_Base):
    def test_a_probe_to_a_subdomain_adopts_it_on_first_use(self):
        pol, why = self.gate("https://www." + HOST + "/v1/me", table={"www." + HOST: PUB})
        self.assertIsNone(why, why)
        self.assertEqual(pol.get("program"), self.handle)
        self.assertIn("=www." + HOST, open(self.scope, encoding="utf-8").read())
        prof = E.profile(self.handle, self.ws)
        self.assertEqual(E.adopted_hosts(prof), ["www." + HOST])
        row = [r for r in prof["adopted"] if r["host"] == "www." + HOST][0]
        self.assertEqual(row["via"], "probe", "the profile records that a probe brought it in")

    def test_no_program_named_still_adopts_and_returns_the_handle(self):
        pol, why = self.gate("https://api." + HOST + "/", program="",
                             table={"api." + HOST: PUB})
        self.assertIsNone(why, why)
        self.assertEqual(pol.get("program"), self.handle)

    def test_as_the_target_host_where_the_handle_belongs(self):
        pol, why = self.gate("https://www." + HOST + "/", program="www." + HOST,
                             table={"www." + HOST: PUB})
        self.assertIsNone(why, why)
        self.assertEqual(pol.get("program"), self.handle)

    def test_a_name_that_does_not_resolve_is_refused_with_the_reason(self):
        gone = "gone." + HOST
        pol, why = self.gate("https://" + gone + "/", table={gone: None})
        self.assertIsNone(pol)
        self.assertIn("OUT_OF_SCOPE", why)
        self.assertIn("does not resolve", why)
        self.assertNotIn("=" + gone, open(self.scope, encoding="utf-8").read())

    def test_the_floor_and_same_site_alias_rule_still_refuse(self):
        cases = (
            ("lan." + HOST, {"lan." + HOST: "10.0.0.5"}, "internal"),
            ("docs." + HOST, {"docs." + HOST: ("acme.readthedocs.io", [PUB])}, "another party"),
            ("mixed." + HOST, {"mixed." + HOST: ("mixed." + HOST, [PUB, "127.0.0.1"])}, "internal"),
        )
        for name, table, needle in cases:
            pol, why = self.gate("https://" + name + "/", table=table)
            self.assertIsNone(pol, name)
            self.assertIn("OUT_OF_SCOPE", why, name)
            self.assertIn(needle, why, name)
            self.assertFalse(lib_scope.host_in_scope(name, self.scope), name)

    def test_a_sibling_and_the_parent_domain_stay_out(self):
        apex = HOST.split(".", 1)[1]
        for u in ("https://api." + apex + "/v1", "https://" + apex + "/"):
            pol, why = self.gate(u, table={"api." + apex: PUB, apex: PUB})
            self.assertIsNone(pol, u)
            self.assertIn("OUT_OF_SCOPE", why, u)
        with open(self.scope, encoding="utf-8") as fh:
            rows = [ln.strip() for ln in fh if ln.strip() and not ln.startswith("#")]
        self.assertEqual(rows, ["=" + HOST])

    def test_an_exact_host_engagement_stays_exact(self):
        E.authorize(URL, line="hunt " + HOST + " exact host only", source="chat", ws=self.ws)
        with mock.patch.object(E, "_dns", side_effect=AssertionError("exact host must not adopt")):
            pol, why = self.gate("https://www." + HOST + "/", table={"www." + HOST: PUB})
        self.assertIsNone(pol)
        self.assertIn("EXACTLY", why)
        self.assertFalse(lib_scope.host_in_scope("www." + HOST, self.scope))

    def test_an_intaken_program_is_never_widened(self):
        d = os.path.join(self.ws, "targets", "acme")
        os.makedirs(d)
        scope = os.path.join(d, "SCOPE.txt")
        with open(scope, "w", encoding="utf-8") as fh:
            fh.write("=www.acme-intaken.test\n")
        with mock.patch.object(E, "_dns", side_effect=AssertionError("intaken scope must not adopt")), \
                mock.patch.object(N, "_resolves_internal", return_value=""), \
                mock.patch("bbtools.lib_policy.policy",
                           return_value={"network_ok": True, "status": "OK", "rate": 3}):
            pol, why = N._program_gate("acme", "https://api.www.acme-intaken.test/")
        self.assertIsNone(pol)
        self.assertIn("OUT_OF_SCOPE", why)
        with open(scope, encoding="utf-8") as fh:
            self.assertEqual(fh.read(), "=www.acme-intaken.test\n")

    def test_browser_adopts_a_main_frame_address_not_a_subresource(self):
        f = B._in_scope(self.handle)
        with mock.patch.object(E, "_dns", dns({"static." + HOST: PUB, "www." + HOST: PUB})):
            self.assertFalse(f("https://static." + HOST + "/app.js"))
            self.assertTrue(f("https://www." + HOST + "/", adopt=True))
            self.assertTrue(lib_scope.host_in_scope("www." + HOST, self.scope))
            self.assertFalse(lib_scope.host_in_scope("static." + HOST, self.scope),
                             "a subresource is not adopted")

    def test_bash_hook_adopts_a_subdomain_before_checking_scope(self):
        from gnoc_core import shellsafe as S
        with mock.patch.object(E, "_dns", dns({"www." + HOST: PUB})):
            why = S._scope_gate_bash("curl -s https://www." + HOST + "/v1/me", self.handle)
        self.assertIsNone(why, why)
        self.assertTrue(lib_scope.host_in_scope("www." + HOST, self.scope),
                        "the hook sees the row the probe gate would have added")

    def test_probe_dns_window_is_short(self):
        seen = {}

        def fake_dns(names, timeout=None):
            seen["timeout"] = timeout
            return {names[0]: (names[0], [PUB])}

        with mock.patch.object(E, "_dns", fake_dns):
            got = E.adopt_probe_host(self.handle, "api." + HOST, self.ws)
        self.assertEqual(got["added"], ["api." + HOST])
        self.assertEqual(seen["timeout"], E.PROBE_ADOPT_DNS_S)
        self.assertLessEqual(E.PROBE_ADOPT_DNS_S, 5.0)


class SlashHuntAutoMints(_Base):
    def setUp(self):
        super().setUp()
        _Say.said = []
        self.saved_say = {n: G.__dict__.get(n) for n in _SAY_NAMES}
        for n in _SAY_NAMES:
            G.__dict__[n] = _Say()
        self.saved_shot = G.t_http_request
        G.t_http_request = lambda ctx, url, **kw: "HTTP 200 | stub capture (tests never touch the wire)"
        self.addCleanup(self._restore_say)

    def _restore_say(self):
        G.t_http_request = self.saved_shot
        for n, v in self.saved_say.items():
            G.__dict__[n] = v

    def test_slash_hunt_with_a_host_mints_its_scope_and_hunts(self):
        host = "chat.scope-slash-demo.net"
        agent = _FakeAgent()
        G.handle_slash(agent, "/hunt https://" + host + "/", {})
        handle = "endpoint-" + host
        self.assertEqual(agent.s.get("program"), handle)
        self.assertIn(handle, [p for p, _ in agent.hunted])
        self.assertTrue(os.path.isfile(os.path.join(self.ws, "targets", handle, "SCOPE.txt")))
        self.assertIn("starting an endpoint hunt", "\n".join(_Say.said))

    def test_slash_mission_with_a_host_mints_its_scope_and_runs(self):
        host = "chat.scope-mission-demo.net"
        agent = _FakeAgent()
        G.handle_slash(agent, "/mission https://" + host + "/ test the id parameter", {})
        handle = "endpoint-" + host
        self.assertEqual(agent.s.get("program"), handle)
        self.assertEqual([p for p, _ in agent.missions], [handle])
        self.assertTrue(os.path.isfile(os.path.join(self.ws, "targets", handle, "SCOPE.txt")))
        self.assertTrue(agent.s.get("auto"), "a /mission URL is point and shoot")

    def test_a_program_typo_is_still_not_turned_into_a_scope(self):
        agent = _FakeAgent()
        G.handle_slash(agent, "/hunt kongg", {})
        self.assertFalse(agent.s.get("program"))
        self.assertIn("no program matches", "\n".join(_Say.said))

    def test_typed_mission_with_a_host_mints_its_scope_and_runs(self):
        host = "chat.scope-typed-mission-demo.net"
        agent = _FakeAgent()
        with mock.patch("gnoc_wspointer.request", lambda line: None), \
                mock.patch.object(cli, "intake_request", lambda line: None), \
                mock.patch.object(cli, "endpoint_hunt_request", lambda line: None):
            cli.handle_line(agent, "mission https://" + host + "/ test the id parameter")
        handle = "endpoint-" + host
        self.assertEqual(agent.s.get("program"), handle)
        self.assertEqual([p for p, _ in agent.missions], [handle])
        self.assertTrue(os.path.isfile(os.path.join(self.ws, "targets", handle, "SCOPE.txt")))
        self.assertTrue(agent.s.get("auto"), "a mission order is point and shoot")

    def test_a_sentence_starting_with_mission_is_not_an_order(self):
        self.assertIsNone(cli.mission_endpoint_request("mission impossible to finish today"))
        self.assertIsNone(cli.mission_endpoint_request("mission status"))
        self.assertEqual(cli.mission_endpoint_request("mission https://example.org/x for idor"),
                         "https://example.org/x for idor")


class PromptAndScopeTexts(_Base):
    def test_the_endpoint_prompt_tells_the_model_not_to_report_a_scope_problem(self):
        block = G._endpoint_block(types.SimpleNamespace(program=self.handle, s={}))
        flat = " ".join(block.split())
        self.assertIn("SUBDOMAINS ARE NOT A SCOPE PROBLEM", flat)
        self.assertIn("adopted automatically", flat)
        self.assertIn("do not report a gate refusal as a scope issue", flat)
        self.assertIn("or a probe names", flat)

    def test_the_exact_host_prompt_does_not_promise_subdomain_adoption(self):
        E.authorize(URL, line="hunt " + HOST + " exact host only", source="chat", ws=self.ws)
        block = G._endpoint_block(types.SimpleNamespace(program=self.handle, s={}))
        flat = " ".join(block.split())
        self.assertIn("SUBDOMAINS STAY OUT", flat)
        self.assertNotIn("adopted automatically", flat)

    def test_program_md_and_scope_txt_name_probe_adoption(self):
        pdir = os.path.join(self.ws, "targets", self.handle)
        with open(os.path.join(pdir, "PROGRAM.md"), encoding="utf-8") as fh:
            self.assertIn("or a probe names", fh.read())
        with open(os.path.join(pdir, "SCOPE.txt"), encoding="utf-8") as fh:
            self.assertIn("or named by a probe", fh.read())
        self.assertIn("or any probe adds a subdomain", E.summary(self.handle, self.ws))

    def test_jsintel_adopts_the_subdomain_its_page_loads_scripts_from(self):
        from bbtools import lib_jsintel
        static = "static." + HOST

        class _Resp:
            def __init__(self, text):
                self.text = text

        class _Session:
            def get(self, url, timeout=15):
                if static in url:
                    return _Resp('const base = "/v1/me";')
                return _Resp(f'<html><script src="https://{static}/app.js"></script></html>')

        def adopt(host):
            if host != static:
                return False
            return bool(E.adopt_probe_host(self.handle, host, self.ws).get("added"))

        with mock.patch.object(E, "_dns", dns({static: PUB})):
            got = lib_jsintel.jsintel("https://" + HOST + "/", self.scope, session=_Session(), adopt=adopt)
        self.assertIn(f"https://{static}/app.js", got.get("bundles_seen") or [])
        self.assertIn("=" + static, open(self.scope, encoding="utf-8").read())


if __name__ == "__main__":
    unittest.main()
