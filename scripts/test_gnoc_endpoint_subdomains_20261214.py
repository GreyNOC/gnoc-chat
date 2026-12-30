#!/usr/bin/env python3
"""2026-12-14: an endpoint hunt ("hunt chat.example-site.net", /redteam, a /mission one-shot) grows into the subdomains
of its host that RECON finds, so the hunt can go on past the one host the operator named.

Before, the engagement was the exact host and nothing else: recon found api.<host> in the certificate logs and the
scope gate dropped it, so the hunt stopped at the first host. Now gnoc_endpoint.adopt_subdomains adds each name recon
found that is a subdomain of the named host and passes the floor (the engagement's own floor, NOSCOPE, resolves to
public addresses only, no alias of another party's host), as its own `=sub` row. A sibling or the parent never joins,
an intaken program's scope never changes, and a line that says "exact host" keeps the engagement to the one host.
No network: DNS answers and the certificate logs are injected; every write is in a temp workspace.

    python3 -m pytest -q scripts/test_gnoc_endpoint_subdomains_20261214.py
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
import gnoc_compat  # noqa: E402
import gnoc_agent as G  # noqa: E402
import gnoc_endpoint as E  # noqa: E402
import gnoc_tools.net as N  # noqa: E402
from bbtools import lib_scope  # noqa: E402

HOST = "chat.endpoint-subs-demo.net"
URL = "https://" + HOST + "/"
HANDLE = "endpoint-" + HOST
PUB = "93.184.216.34"


def dns(table):
    """A resolver over a table: name -> ip | (canonical, [ips]) | None (no such name). A name missing from the table
    is one DNS did not answer in time."""
    def resolve(names, *args, **kwargs):   # also stands in for _dns(names, timeout)
        out = {}
        for n in names:
            if n not in table:
                continue
            got = table[n]
            out[n] = None if got is None else (got if isinstance(got, tuple) else (n, [got]))
        return out
    return resolve


class _WS(unittest.TestCase):
    line = "hunt " + HOST

    def setUp(self):
        self.ws = os.path.join(tempfile.mkdtemp(prefix="gnoc-epsub-"), ".gnoc")
        os.makedirs(os.path.join(self.ws, "targets"))
        self.addCleanup(shutil.rmtree, os.path.dirname(self.ws), True)
        saved = (G.WS, E.WS)
        self.addCleanup(lambda: (setattr(G, "WS", saved[0]), setattr(E, "WS", saved[1])))
        G.WS = E.WS = self.ws
        got = E.authorize(URL, line=self.line, source="chat", ws=self.ws)
        self.assertTrue(got["ok"], got)
        self.scope = os.path.join(self.ws, "targets", HANDLE, "SCOPE.txt")

    def adopt(self, names, table=None):
        return E.adopt_subdomains(HANDLE, names, self.ws, resolve=dns(table or {n: PUB for n in names}))

    def allows(self, host):
        return lib_scope.program_allows("https://" + host + "/", HANDLE, self.ws)[0]


class ReconFindsJoinTheScope(_WS):
    def test_a_found_subdomain_becomes_its_own_exact_row(self):
        got = self.adopt(["api." + HOST, "admin." + HOST])
        self.assertEqual(sorted(got["added"]), ["admin." + HOST, "api." + HOST])
        with open(self.scope, encoding="utf-8") as fh:
            rows = [ln.strip() for ln in fh if ln.strip() and not ln.startswith("#")]
        self.assertEqual(rows, ["=" + HOST, "=api." + HOST, "=admin." + HOST])
        self.assertTrue(self.allows(HOST))
        self.assertTrue(self.allows("api." + HOST))
        self.assertFalse(self.allows("deeper.api." + HOST), "an =sub row covers that name only, nothing below it")
        self.assertFalse(self.allows("www." + HOST), "a subdomain recon never found stays out")

    def test_never_a_sibling_or_the_parent_or_another_site(self):
        got = self.adopt(["api.endpoint-subs-demo.net", "endpoint-subs-demo.net", "api.other.test",
                          "evil" + HOST, "x." + HOST + ".evil.test"])
        self.assertEqual(got["added"], [])
        for h in ("api.endpoint-subs-demo.net", "endpoint-subs-demo.net", "evil" + HOST):
            self.assertFalse(self.allows(h), h)

    def test_the_floor_and_dns_decide_each_name(self):
        table = {
            "a." + HOST: PUB,
            "lan." + HOST: "10.0.0.5",                                   # an internal address
            "gone." + HOST: None,                                        # NXDOMAIN
            "docs." + HOST: ("acme.readthedocs.io", [PUB]),              # an alias of another party's host
            "edge." + HOST: ("edge-lb.endpoint-subs-demo.net", [PUB]),   # an alias inside the same site
            "mixed." + HOST: ("mixed." + HOST, [PUB, "127.0.0.1"]),      # one internal address is enough to refuse
        }
        names = list(table) + ["slow." + HOST, "x.localhost." + HOST]     # slow: DNS never answered
        got = E.adopt_subdomains(HANDLE, names, self.ws, resolve=dns(table))
        self.assertEqual(sorted(got["added"]), ["a." + HOST, "edge." + HOST])
        sk = got["skipped"]
        self.assertIn("internal", sk["lan." + HOST])
        self.assertIn("does not resolve", sk["gone." + HOST])
        self.assertIn("another party", sk["docs." + HOST])
        self.assertIn("internal", sk["mixed." + HOST])
        self.assertIn("did not answer", sk["slow." + HOST])

    def test_noscope_rows_are_never_added(self):
        with open(os.path.join(self.ws, "targets", HANDLE, "NOSCOPE.txt"), "w") as fh:
            fh.write("billing." + HOST + "\n")
        got = self.adopt(["billing." + HOST, "api." + HOST])
        self.assertEqual(got["added"], ["api." + HOST])
        self.assertIn("NOSCOPE", got["skipped"]["billing." + HOST])
        self.assertFalse(self.allows("billing." + HOST))

    def test_a_wildcard_certificate_name_is_its_zone_and_repeats_are_kept_once(self):
        self.adopt(["*.api." + HOST, "*." + HOST], {"api." + HOST: PUB})
        got = self.adopt(["api." + HOST, "API." + HOST + "."])
        self.assertEqual(got["added"], [])
        self.assertEqual(got["kept"], 1)
        self.assertEqual(E.adopted_hosts(E.profile(HANDLE, self.ws)), ["api." + HOST])

    def test_the_total_is_capped(self):
        with mock.patch.object(E, "MAX_ADOPTED", 3):
            got = self.adopt([f"h{i}.{HOST}" for i in range(5)])
        self.assertEqual(len(got["added"]), 3)
        self.assertEqual(len(got["skipped"]), 2)

    def test_a_refreshed_engagement_keeps_what_recon_added(self):
        self.adopt(["api." + HOST])
        self.assertTrue(E.authorize(URL, line="hunt " + HOST + " again", ws=self.ws)["ok"])
        self.assertTrue(self.allows("api." + HOST))

    def test_the_engagement_resolves_by_an_added_host(self):
        self.adopt(["api." + HOST])
        self.assertEqual(E.for_host("api." + HOST, self.ws), HANDLE)
        self.assertEqual(E.scope_hosts(HANDLE, self.ws), [HOST, "api." + HOST])
        self.assertEqual(E.near_miss("api." + HOST, self.ws), ("", ""), "an added host is no near miss")
        with mock.patch.object(N, "_resolves_internal", return_value=""), \
                mock.patch.object(E, "_dns", dns({"www." + HOST: PUB})), \
                mock.patch("bbtools.lib_policy.policy", return_value={"network_ok": True, "status": "OK", "rate": 3}):
            pol, why = N._program_gate("", "https://api." + HOST + "/v1/me")
            self.assertIsNone(why, why)
            pol, why = N._program_gate("api." + HOST, "https://api." + HOST + "/v1/me")   # the target as handle
            self.assertIsNone(why, why)
            pol, why = N._program_gate("", "https://www." + HOST + "/")
            self.assertIsNone(why, why)   # a subdomain that passes the floor is adopted on first probe
            self.assertTrue(self.allows("www." + HOST))

    def test_the_summary_counts_them(self):
        self.adopt(["api." + HOST])
        self.assertIn("+ 1 more host(s) in scope", E.summary(HANDLE, self.ws))


class ExactHostStaysExact(_WS):
    line = "hunt " + HOST + " exact host only"

    def test_an_exact_order_adds_nothing(self):
        self.assertFalse(E.adopts_subdomains(HANDLE, self.ws))
        got = self.adopt(["api." + HOST])
        self.assertEqual(got["added"], [])
        self.assertIn("exact host only", got["reason"])
        self.assertFalse(self.allows("api." + HOST))

    def test_the_wordings_that_mean_exact(self):
        for line in ("hunt x.test exact host", "hunt x.test, only this host", "hunt x.test no subdomains",
                     "test https://x.test/ without its subdomains", "hunt x.test exactly only"):
            self.assertTrue(E._EXACT_ORDER.search(line), line)
        for line in ("hunt x.test", "hunt x.test and its subdomains", "red team https://x.test/api for idor"):
            self.assertFalse(E._EXACT_ORDER.search(line), line)

    def test_saying_exact_later_takes_the_added_hosts_back_out(self):
        E.authorize(URL, line="hunt " + HOST, ws=self.ws)
        self.adopt(["api." + HOST])
        self.assertTrue(self.allows("api." + HOST))
        E.authorize(URL, line="hunt " + HOST + " no subdomains", ws=self.ws)
        self.assertFalse(self.allows("api." + HOST))
        self.assertEqual(E.adopted_hosts(E.profile(HANDLE, self.ws)), [])

    def test_the_prompt_says_exact(self):
        ctx = types.SimpleNamespace(program=HANDLE, s={})
        self.assertIn("EXACT host", G._endpoint_block(ctx))


class NeverAnIntakenProgramOrARevokedOne(_WS):
    def test_an_intaken_program_is_untouched(self):
        d = os.path.join(self.ws, "targets", "acme")
        os.makedirs(d)
        with open(os.path.join(d, "SCOPE.txt"), "w") as fh:
            fh.write("=www.acme-intaken.test\n")
        got = E.adopt_subdomains("acme", ["api.www.acme-intaken.test"], self.ws, resolve=dns({}))
        self.assertIn("not an endpoint engagement", got["reason"])
        with open(os.path.join(d, "SCOPE.txt")) as fh:
            self.assertEqual(fh.read(), "=www.acme-intaken.test\n")
        self.assertFalse(E.adopts_subdomains("acme", self.ws))

    def test_a_revoked_engagement_takes_nothing(self):
        E.revoke(HANDLE, self.ws, "done")
        got = self.adopt(["api." + HOST])
        self.assertEqual(got["added"], [])
        self.assertFalse(self.allows("api." + HOST))


class ReconAddsThem(_WS):
    """The recon tool, end to end: the names it gathers go through adopt before the gate filters them."""

    def setUp(self):
        super().setUp()
        import gnoc_sec
        saved = gnoc_sec.WS
        self.addCleanup(setattr, gnoc_sec, "WS", saved)
        gnoc_sec.WS = self.ws          # recon writes its files under its own WS

    def test_recon_on_the_engagement_brings_its_subdomains_in(self):
        import gnoc_osint
        import gnoc_sec
        found = ["api." + HOST, "www." + HOST, "api.endpoint-subs-demo.net"]
        with mock.patch.object(gnoc_sec, "_bin", return_value=None), \
                mock.patch.object(gnoc_osint, "ct_names", return_value=(found, ["crt.sh"], [])), \
                mock.patch.object(E, "_dns", dns({n: PUB for n in found})), \
                mock.patch.object(N, "_resolves_internal", return_value=""), \
                mock.patch("bbtools.lib_policy.policy", return_value={"network_ok": True, "status": "OK", "rate": 3}):
            # program= the target itself, as a small model passes it (the 2026-12-14 transcript)
            out = G.TOOLS["recon"][0](types.SimpleNamespace(program=None, s={}), domain=HOST, program=HOST)
        self.assertIn("2 subdomain(s) of " + HOST + " found by recon are now in scope", out)
        self.assertIn("3 in scope", out, "the host and both subdomains pass the gate in the same recon")
        self.assertTrue(self.allows("www." + HOST))
        self.assertFalse(self.allows("api.endpoint-subs-demo.net"), "a sibling is never added")
        recon_dir = os.path.join(self.ws, "targets", HANDLE, "recon")
        with open(os.path.join(recon_dir, os.listdir(recon_dir)[0], "in-scope.txt")) as fh:
            self.assertEqual(sorted(fh.read().split()), sorted([HOST, "api." + HOST, "www." + HOST]))

    def test_a_failing_adopt_does_not_stop_recon(self):
        import gnoc_sec
        with mock.patch.object(gnoc_sec, "_bin", return_value=None):
            out = gnoc_sec.recon(HANDLE, lambda u: ({}, None), HOST, ct=lambda d: ([], [], []),
                                 adopt=mock.Mock(side_effect=RuntimeError("boom")))
        self.assertIn("subdomains not added (RuntimeError", out)
        self.assertIn("passive names", out)


class TheHuntAsksForRecon(_WS):
    def setUp(self):
        super().setUp()
        import gnoc_hunt
        saved = gnoc_hunt.WS
        self.addCleanup(setattr, gnoc_hunt, "WS", saved)
        gnoc_hunt.WS = self.ws
        self.H = gnoc_hunt

    def test_the_recon_phase_names_recon_on_the_host(self):
        text = self.H.directive(HANDLE, briefed=False, peek=True)
        self.assertIn(f"recon(domain='{HOST}', program='{HANDLE}')", text)

    def test_not_when_it_is_kept_to_the_exact_host(self):
        E.authorize(URL, line="hunt " + HOST + " exact host only", ws=self.ws)
        text = self.H.directive(HANDLE, briefed=False, peek=True)
        self.assertNotIn("recon(domain=", text)


class TheOneShotMissionRunsReconFirst(_WS):
    def test_the_inventory_sweeps_what_recon_added(self):
        from gnoc_core import mission
        import gnoc_hunt
        saved = gnoc_hunt.WS
        self.addCleanup(setattr, gnoc_hunt, "WS", saved)
        gnoc_hunt.WS = self.ws
        order, swept = [], []

        def recon():
            order.append("recon")
            return E.adopt_note(HANDLE, ["api." + HOST], self.ws, resolve=dns({"api." + HOST: PUB}))

        def sweep(hosts):
            order.append("sweep")
            swept.extend(hosts)
            return "\n".join(f"200 {h}" for h in hosts)
        inv = mission.inventory(HANDLE, seed=URL, sweep=sweep, recon=recon)
        self.assertEqual(order, ["recon", "sweep"])
        self.assertEqual(sorted(swept), sorted([HOST, "api." + HOST]))
        with open(inv["inventory"]) as fh:
            text = fh.read()
        self.assertIn("## scope from recon", text)
        self.assertIn("api." + HOST, text)


class TheBashHookAgrees(unittest.TestCase):
    """The scope-gate hook reads SCOPE.txt itself: an added subdomain passes it, one recon never saw does not."""

    def test_curl_at_an_added_subdomain_passes_and_another_does_not(self):
        import subprocess
        import test_gnoc_endpoint_hunt as T
        ws = T._ws()
        self.addCleanup(shutil.rmtree, os.path.dirname(ws), True)
        hook = os.path.join(ws, ".claude/hooks/scope-gate.sh")
        if not os.path.isfile(hook):
            self.skipTest("scope-gate.sh is not installed in this workspace")
        self.assertTrue(E.authorize(URL, line="hunt " + HOST, ws=ws)["ok"])
        E.adopt_subdomains(HANDLE, ["api." + HOST], ws, resolve=dns({"api." + HOST: PUB}))

        def run(cmd):
            payload = {"tool_name": "Bash", "tool_input": {"command": f"HUNT_TARGET={HANDLE} {cmd}"},
                       "cwd": ws, "session_id": "endpoint-subs-test"}
            env = {k: v for k, v in os.environ.items() if k != "HUNT_TARGET"}
            p = subprocess.run([gnoc_compat.BASH, hook], input=json.dumps(payload), capture_output=True, text=True,
                               env=env, cwd=ws, timeout=30)
            return p.returncode, (p.stderr or p.stdout).strip()
        rc, msg = run("curl -s https://api." + HOST + "/v1/me")
        self.assertEqual(rc, 0, msg)
        rc, msg = run("curl -s https://www." + HOST + "/")
        self.assertEqual(rc, 2, msg)


class TheModelCannotWriteIt(unittest.TestCase):
    def test_scope_and_profile_stay_gate_owned(self):
        self.assertIn("/SCOPE.txt", G._GATE_OWNED)
        self.assertTrue(any(p.endswith("ENDPOINT.json") for p in G._GATE_OWNED))

    def test_adopt_is_not_a_model_tool(self):
        self.assertFalse(any("adopt" in n for n in G.TOOLS))


if __name__ == "__main__":
    unittest.main()
