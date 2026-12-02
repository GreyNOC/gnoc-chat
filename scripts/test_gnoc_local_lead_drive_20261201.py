#!/usr/bin/env python3
"""Regression pins for the defects a live local-9B drive of `gnoc chat` exposed on 2026-12-01.

Every class is one slip seen on screen while the chat hunted an in-scope programme with a 9B lead. Nothing here
calls a model or sends traffic: hostnames are RFC 2606 `.test` names and every fixture is in memory or a temp file.

    python3 -m pytest -q scripts/test_gnoc_local_lead_drive_20261201.py
"""
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import gnoc_agent as G  # noqa: E402
import gnoc_hunt  # noqa: E402
from bbtools import bh, lib_jsintel  # noqa: E402
from gnoc_core import receipts, toolargs  # noqa: E402


class ApexMatchIsLabelExact(unittest.TestCase):
    """/brief hung for a minute on a 237-apex scope: one LIKE term per apex. The replacement matches in code."""

    def test_subdomain_and_apex_match(self):
        apexes = {"brand.test", "shop.brand2.test"}
        self.assertTrue(gnoc_hunt.under_apex("brand.test", apexes))
        self.assertTrue(gnoc_hunt.under_apex("API.dev.Brand.test.", apexes))
        self.assertTrue(gnoc_hunt.under_apex("a.shop.brand2.test", apexes))

    def test_lookalike_and_parent_do_not_match(self):
        apexes = {"brand.test", "shop.brand2.test"}
        self.assertFalse(gnoc_hunt.under_apex("xbrand.test", apexes))
        self.assertFalse(gnoc_hunt.under_apex("brand2.test", apexes))
        self.assertFalse(gnoc_hunt.under_apex("", apexes))
        self.assertFalse(gnoc_hunt.under_apex(None, apexes))


class BurpErrorPageIsNotATargetResponse(unittest.TestCase):
    """Burp answers 200 with its own page for a host it cannot resolve; 7 of 36 swept hosts read as live."""

    PAGE = ('<html><head><title>Burp Suite Community Edition</title>\n<style type="text/css">body{}</style></head>'
            '<body><div id="container"><h1>Error</h1><p>Unknown&#32;host&#58;&#32;gone&#46;brand&#46;test</p>'
            '</div></body></html>')

    def test_error_page_is_named(self):
        self.assertEqual(bh._burp_error_page(self.PAGE), "Unknown host: gone.brand.test")

    def test_a_target_page_that_mentions_burp_is_left_alone(self):
        self.assertIsNone(bh._burp_error_page("<html><head><title>Shop</title></head><body>Burp Suite "
                                              "<h1>Error</h1></body></html>"))
        self.assertIsNone(bh._burp_error_page(""))
        self.assertIsNone(bh._burp_error_page('{"msg":"Burp Suite Community Edition"}'))


class EnumValueWithCallMarkupIsRecovered(unittest.TestCase):
    """A 9B lead's own call markup ran on into the value: action='trace_search>\\n</function>...'."""

    SPEC = {"type": "string", "enum": ["add", "search", "trace_search"]}

    def test_leading_word_wins(self):
        got = toolargs._coerce("action", "trace_search>\n</function>\n</tool_call>\n<tool_call>", self.SPEC)
        self.assertEqual(got, "trace_search")

    def test_an_unknown_word_is_still_refused(self):
        with self.assertRaises(Exception):
            toolargs._coerce("action", "hypothesize>\n</function>", self.SPEC)


class ANamedToolIsNeverTrimmed(unittest.TestCase):
    """"call host_sweep" arrived with host_sweep trimmed away behind 24 sticky tools; the lead grepped for a file."""

    def test_named_tool_survives_a_tight_budget(self):
        allt = G.turn_tools(False, False, hunt=True)
        names = [t["function"]["name"] for t in allt]
        self.assertIn("host_sweep", names)
        sticky = [n for n in names if n not in ("host_sweep", "js_mine")][:24]
        kept, _ = G.fit_tools(allt, 3000, "call host_sweep and then js_mine on what answers", sticky)
        kept = {t["function"]["name"] for t in kept}
        self.assertIn("host_sweep", kept)
        self.assertIn("js_mine", kept)


class ReceiptsContradictAnInventedAnswer(unittest.TestCase):
    """Three shapes of one failure: the answer reports wire results the capture ledger does not hold."""

    @staticmethod
    def entry(path, status=200, raw=""):
        return {"seq": 1, "method": "GET", "url": "https://portal.brand.test" + path, "status": status, "len": 149,
                "raw": raw, "actor": None, "error": ""}

    def test_nothing_sent_and_a_table_of_statuses(self):
        fake = ("| **/svc/v2/regions/get** | HTTP 200 | 1903 | application/json |\n"
                "| **/svc/v2/admin/overview** | HTTP 200 | 1903 | application/json |")
        block = receipts.lines([], fake, probe_tools_ran=False)
        self.assertTrue(block and "0 requests" in block[0])
        self.assertTrue(any("NOTHING WAS SENT" in ln for ln in block))

    def test_a_plan_with_no_results_stays_silent(self):
        self.assertEqual(receipts.lines([], "Next I will fire five GETs at the portal.", probe_tools_ran=False), [])

    def test_status_the_capture_does_not_carry(self):
        e = [self.entry("/api/system/users", 200)]
        self.assertEqual(receipts.path_status_mismatches(e, "| `/api/system/users` | 401 | 108 |"),
                         [("/api/system/users", "401", "200")])
        self.assertEqual(receipts.path_status_mismatches(e, "GET /api/system/users returned 200 len=149"), [])

    def test_routes_in_no_capture(self):
        with tempfile.TemporaryDirectory() as d:
            raw = os.path.join(d, "111111111111-get.json")
            with open(raw, "w") as fh:
                json.dump({"request": {"url": "https://portal.brand.test/server/specs/oas"},
                           "response": {"status": 401, "body": '{"errors":[{"message":"Unauthorized request"}]}'}}, fh)
            e = [self.entry("/server/specs/oas", 401, raw)]
            ans = ("The spec at `/server/specs/oas` lists:\n| `/items/articles` |\n| `/items/customers` |\n"
                   "| `/items/orders` |")
            self.assertEqual(receipts.unbacked_routes(e, ans),
                             ["/items/articles", "/items/customers", "/items/orders"])
            self.assertEqual(receipts.unbacked_routes(e, "GET /server/specs/oas answered 401. Next: /items/articles"),
                             [])
            self.assertEqual(receipts.unbacked_routes([], ans), [])


class TheMinerSeesTemplateRoutesAndTheBase(unittest.TestCase):
    """js_mine gave 11 of ~64 routes on a Vite SPA (every id-keyed one missing) and never named the API base."""

    JS = ('const a=axios.create({baseURL:"/svc/v2",timeout:5});getApiBaseUrl=()=>"/api";'
          'h.get(`/groups/${vn.value}/users?${q}`);h.delete(`/system/users/${Pn.id}`);'
          'h.post("/prospects/add",b);m.get("k");')

    def found(self, label):
        pat = dict(lib_jsintel._ENDPOINT_PATTERNS)[label]
        return {lib_jsintel._norm_endpoint(label, m.group(1)) for m in pat.finditer(self.JS)}

    def test_template_routes_are_normalised(self):
        self.assertEqual(self.found("tpl_route"), {"/groups/{id}/users", "/system/users/{id}"})

    def test_client_call_paths(self):
        self.assertEqual(self.found("client_path"), {"/prospects/add"})

    def test_base_url(self):
        self.assertEqual(self.found("base_url"), {"/svc/v2", "/api"})


class CrownAliasesASmallLeadWrites(unittest.TestCase):
    def test_unauth_access_is_auth_bypass(self):
        self.assertEqual(gnoc_hunt.node("unauth-access"), "auth-bypass")
        self.assertIn(gnoc_hunt.node("missing-auth"), gnoc_hunt.CROWNS)


if __name__ == "__main__":
    unittest.main()
