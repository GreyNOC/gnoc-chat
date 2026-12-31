#!/usr/bin/env python3
"""Vulnerability intelligence: CVE, package and keyword lookups from public feeds, and the chat tool around them.

Offline: every request goes through a fake HTTP callable that records the URL, POST body and headers.
"""
import contextlib
import json
import os
import shutil
import sys
import tempfile
import types
import unittest
import urllib.parse
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import gnoc_agent as G  # noqa: E402
import gnoc_comms  # noqa: E402
import gnoc_vuln as V  # noqa: E402
from gnoc_tools import vuln as T  # noqa: E402

KEV = {"vulnerabilities": [{
    "cveID": "CVE-2024-3400", "vendorProject": "Palo Alto Networks", "product": "PAN-OS",
    "vulnerabilityName": "PAN-OS Command Injection Vulnerability", "dateAdded": "2024-04-12",
    "dueDate": "2024-04-19", "requiredAction": "Apply mitigations per vendor instructions.",
    "knownRansomwareCampaignUse": "Known",
    "shortDescription": "A command injection vulnerability in the GlobalProtect feature of PAN-OS."}]}

NVD_ONE = {"vulnerabilities": [{"cve": {
    "id": "CVE-2024-3400", "published": "2024-04-12T00:00:00.000", "lastModified": "2024-04-15T00:00:00.000",
    "descriptions": [{"lang": "en", "value": "A command injection vulnerability in <b>PAN-OS</b> GlobalProtect."}],
    "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {
        "version": "3.1", "baseScore": 10.0, "baseSeverity": "CRITICAL",
        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}}]},
    "weaknesses": [{"description": [{"lang": "en", "value": "CWE-77"}]}],
    "configurations": [{"nodes": [{"cpeMatch": [{
        "vulnerable": True, "criteria": "cpe:2.3:o:paloaltonetworks:pan-os:*:*:*:*:*:*:*:*",
        "versionEndExcluding": "10.2.9"}]}]}],
    "references": [{"url": "https://security.paloaltonetworks.com/CVE-2024-3400", "tags": ["Vendor Advisory"]}]}}]}

OSV_VULN = {
    "id": "CVE-2024-3400", "aliases": ["GHSA-1234-5678-90ab"], "summary": "PAN-OS command injection",
    "database_specific": {"severity": "CRITICAL"},
    "affected": [{"ranges": [{"events": [{"introduced": "0"}, {"fixed": "10.2.9"}]}]}],
    "references": [{"url": "https://osv.dev/vulnerability/CVE-2024-3400"}]}

OSV_QUERY = {"vulns": [{
    "id": "GHSA-aaaa-bbbb-cccc", "aliases": ["CVE-2024-1111"], "summary": "requests cookie leak",
    "database_specific": {"severity": "HIGH"},
    "affected": [{"ranges": [{"events": [{"introduced": "0"}, {"fixed": "2.32.0"}]}]}],
    "references": [{"url": "https://osv.dev/vulnerability/GHSA-aaaa-bbbb-cccc"}]}]}

EPSS_ONE = {"data": [{"cve": "CVE-2024-3400", "epss": "0.97345", "percentile": "0.99900", "date": "2026-12-30"}]}


class FakeNet:
    """Answers like NVD, OSV, FIRST EPSS and CISA KEV; records every call."""

    def __init__(self, nvd=None, osv_vuln=None, osv_query=None, epss=None, kev=None, fail=()):
        self.nvd, self.osv_vuln, self.osv_query = nvd, osv_vuln, osv_query
        self.epss, self.kev = epss, kev
        self.fail = set(fail)
        self.calls = []

    def __call__(self, url, timeout=15, headers=None, data=None):
        self.calls.append({"url": url, "data": data, "headers": headers or {}, "timeout": timeout})
        u = urllib.parse.urlparse(url)
        host = u.hostname or ""
        if host in self.fail:
            return 0, ""
        if host == "www.cisa.gov":
            return (200, json.dumps(self.kev)) if self.kev is not None else (503, "")
        if host == "services.nvd.nist.gov":
            if isinstance(self.nvd, int):
                return self.nvd, ""
            return (200, json.dumps(self.nvd or {"vulnerabilities": []}))
        if host == "api.osv.dev":
            if u.path.startswith("/v1/vulns/"):
                if self.osv_vuln is None:
                    return 404, ""
                return 200, json.dumps(self.osv_vuln)
            if u.path == "/v1/query":
                return (200, json.dumps(self.osv_query or {"vulns": []}))
        if host == "api.first.org":
            if isinstance(self.epss, int):
                return self.epss, ""
            return (200, json.dumps(self.epss or {"data": []}))
        raise AssertionError(f"asked an unexpected host: {url}")

    def hosts(self):
        return [urllib.parse.urlparse(c["url"]).hostname for c in self.calls]


def full_net(**kw):
    return FakeNet(nvd=kw.pop("nvd", NVD_ONE), osv_vuln=kw.pop("osv_vuln", OSV_VULN),
                   osv_query=kw.pop("osv_query", OSV_QUERY), epss=kw.pop("epss", EPSS_ONE),
                   kev=kw.pop("kev", KEV), **kw)


class Base(unittest.TestCase):
    def setUp(self):
        self.cache = tempfile.mkdtemp(prefix="gnoc-vuln-cache-")
        self.addCleanup(shutil.rmtree, self.cache, True)
        env = mock.patch.dict(os.environ, {"GNOC_VULN_CACHE": self.cache, "NVD_API_KEY": ""})
        env.start()
        self.addCleanup(env.stop)
        for host in ("nvd", "kev", "osv", "epss"):
            V._last.pop(host, None)


class CveLookup(Base):
    def test_cve_combines_nvd_osv_epss_and_kev(self):
        net = full_net()
        res = V.lookup("cve-2024-3400", get=net)
        self.assertEqual(res["kind"], "cve")
        self.assertEqual(res["id"], "CVE-2024-3400")
        self.assertEqual(res["cvss"]["score"], 10.0)
        self.assertEqual(res["cvss"]["severity"], "CRITICAL")
        self.assertEqual(res["cwes"], ["CWE-77"])
        self.assertEqual(res["affected"][0]["versionEndExcluding"], "10.2.9")
        self.assertEqual(res["osv"]["fixed"], ["10.2.9"])
        self.assertEqual(res["osv"]["aliases"], ["GHSA-1234-5678-90ab"])
        self.assertEqual(res["epss"]["score"], 0.97345)
        self.assertEqual(res["kev"]["due_date"], "2024-04-19")
        self.assertEqual(res["kev"]["ransomware"], "Known")
        text = V.render(res)
        self.assertIn("CVSS: 10.0 CRITICAL", text)
        self.assertIn("CISA KEV: YES, actively exploited", text)
        self.assertIn("EPSS: 0.9735 (97.3% chance exploited in 30 days)", text)
        self.assertIn("CWE-77", text)
        self.assertIn("fixed versions: 10.2.9", text)
        self.assertIn("paloaltonetworks pan-os (<10.2.9)", text)
        self.assertIn("https://security.paloaltonetworks.com/CVE-2024-3400", text)
        # no identity or API key is sent; every call carries a timeout and only the public hosts are asked
        self.assertEqual(set(net.hosts()), {"www.cisa.gov", "services.nvd.nist.gov", "api.osv.dev", "api.first.org"})
        for c in net.calls:
            self.assertTrue(all(k not in c["url"] for k in ("mailto", "email=", "api_key=")))
            self.assertFalse(c["headers"].get("apiKey"))
            self.assertGreater(c["timeout"], 0)

    def test_nvd_key_rides_only_as_a_header_when_the_operator_sets_one(self):
        net = full_net()
        with mock.patch.dict(os.environ, {"NVD_API_KEY": "nvd-test-key"}):
            V.lookup("CVE-2024-3400", get=net)
        nvd = [c for c in net.calls if "services.nvd.nist.gov" in c["url"]]
        self.assertTrue(nvd)
        self.assertEqual(nvd[0]["headers"].get("apiKey"), "nvd-test-key")
        self.assertNotIn("nvd-test-key", nvd[0]["url"])

    def test_kev_catalogue_is_cached_and_a_stale_copy_is_used_when_refresh_fails(self):
        net = full_net()
        V.lookup("CVE-2024-3400", get=net)
        self.assertEqual(net.hosts().count("www.cisa.gov"), 1)
        net2 = full_net()
        V.lookup("CVE-2024-3400", get=net2)
        self.assertNotIn("www.cisa.gov", net2.hosts())          # served from the day cache
        path = os.path.join(self.cache, "kev.json")
        os.utime(path, (0, 0))                                  # make it stale
        net3 = full_net(fail=("www.cisa.gov",))
        res = V.lookup("CVE-2024-3400", get=net3)
        self.assertEqual(res["kev"]["date_added"], "2024-04-12")
        self.assertTrue(any("using the cached catalogue" in n for n in res["notes"]), res["notes"])

    def test_a_dead_nvd_is_a_note_and_the_other_sources_still_answer(self):
        net = full_net(nvd=429)
        res = V.lookup("CVE-2024-3400", get=net)
        self.assertTrue(any("NVD answered HTTP 429" in n for n in res["notes"]), res["notes"])
        self.assertEqual(res["cvss"], None)
        self.assertEqual(res["kev"]["date_added"], "2024-04-12")
        self.assertIsNotNone(res["epss"])
        text = V.render(res)
        self.assertIn("CISA KEV: YES", text)
        self.assertIn("note: NVD answered HTTP 429", text)

    def test_no_kev_record_says_not_listed_and_unknown_cve_is_still_answered(self):
        net = full_net(nvd={"vulnerabilities": []}, osv_vuln=None, epss={"data": []},
                       kev={"vulnerabilities": []})
        res = V.lookup("CVE-2099-99999", get=net)
        self.assertIsNone(res["kev"])
        text = V.render(res)
        self.assertIn("CISA KEV: not listed", text)
        self.assertIn("CVE-2099-99999", text)


class PackageLookup(Base):
    def test_package_query_posts_an_osv_query_and_enriches_cve_aliases(self):
        net = full_net(epss={"data": [{"cve": "CVE-2024-1111", "epss": "0.42", "percentile": "0.90",
                                       "date": "2026-12-30"}]},
                       kev={"vulnerabilities": [{"cveID": "CVE-2024-1111", "vendorProject": "Python",
                                                 "product": "requests", "vulnerabilityName": "requests issue",
                                                 "dateAdded": "2026-12-01", "dueDate": "2026-12-20",
                                                 "requiredAction": "Upgrade", "knownRansomwareCampaignUse": "Unknown",
                                                 "shortDescription": "requests cookie leak"}]})
        res = V.lookup("pypi:requests@2.31.0", get=net)
        self.assertEqual((res["kind"], res["ecosystem"], res["package"], res["version"]),
                         ("package", "PyPI", "requests", "2.31.0"))
        posted = [json.loads(c["data"].decode()) for c in net.calls if c["url"] == V.OSV_QUERY]
        self.assertEqual(posted, [{"package": {"name": "requests", "ecosystem": "PyPI"}, "version": "2.31.0"}])
        self.assertEqual(res["vulns"][0]["fixed"], ["2.32.0"])
        self.assertEqual(res["enrich"]["CVE-2024-1111"]["kev"]["date_added"], "2026-12-01")
        text = V.render(res)
        self.assertIn("GHSA-aaaa-bbbb-cccc [HIGH]: requests cookie leak", text)
        self.assertIn("fixed in 2.32.0", text)
        self.assertIn("CVE-2024-1111: CISA KEV: YES", text)
        self.assertIn("EPSS 0.4200 (42.0% chance", text)

    def test_package_with_no_vulnerabilities_says_so_without_fetching_kev(self):
        net = FakeNet(nvd=NVD_ONE, osv_query={"vulns": []}, kev=KEV, epss=EPSS_ONE)
        res = V.lookup("requests", "PyPI", "2.32.0", get=net)
        self.assertEqual(res["vulns"], [])
        self.assertNotIn("www.cisa.gov", net.hosts())
        self.assertIn("no vulnerabilities listed by OSV", V.render(res))

    def test_parse_package_forms_and_refusals(self):
        cases = [
            (("pypi:requests@2.31.0", "", ""), ("PyPI", "requests", "2.31.0")),
            (("requests==2.31.0", "pip", ""), ("PyPI", "requests", "2.31.0")),
            (("requests", "PyPI", "2.31.0"), ("PyPI", "requests", "2.31.0")),
            (("npm:@scope/pkg@1.2.3", "", ""), ("npm", "@scope/pkg", "1.2.3")),
            (("cargo:serde@1.0.0", "", ""), ("crates.io", "serde", "1.0.0")),
            (("lodash", "npm", ""), ("npm", "lodash", "")),
        ]
        for args, want in cases:
            self.assertEqual(V.parse_package(*args), want, args)
        self.assertEqual(V.parse_package("requests", "", ""), (None, None, ""))
        self.assertEqual(V.parse_package("requests", "not-an-ecosystem", ""), (None, None, ""))

    def test_package_without_an_ecosystem_asks_for_one_and_bad_names_are_refused(self):
        net = full_net()
        res = V.lookup("requests@2.31.0", get=net)
        self.assertEqual(res["kind"], "error")
        self.assertIn("ecosystem", res["error"])
        self.assertEqual(net.calls, [])
        self.assertIn("refused", V.render(res))
        res2 = V.lookup_package("PyPI", "bad name!", "1.0", get=net)
        self.assertEqual(res2["kind"], "error")
        self.assertEqual(net.calls, [])
        res3 = V.lookup("something", "unknown-eco", "", get=net)
        self.assertEqual(res3["kind"], "error")
        self.assertIn("unknown ecosystem", res3["error"])


class KeywordLookup(Base):
    def test_keyword_search_marks_kev_rows_and_lists_kev_matches(self):
        nvd = {"vulnerabilities": [NVD_ONE["vulnerabilities"][0], {"cve": {
            "id": "CVE-2023-0001", "descriptions": [{"lang": "en", "value": "Other PAN-OS issue"}],
            "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {
                "version": "3.1", "baseScore": 7.5, "baseSeverity": "HIGH", "vectorString": "CVSS:3.1/AV:N"}}]}}}]}
        net = full_net(nvd=nvd)
        res = V.lookup("PAN-OS command injection", get=net)
        self.assertEqual(res["kind"], "keyword")
        self.assertEqual(len(res["cves"]), 2)
        self.assertEqual(len(res["kev"]), 1)
        text = V.render(res)
        self.assertIn("CVE-2024-3400 [CISA KEV] [10.0 CRITICAL", text)
        self.assertIn("CVE-2023-0001 [7.5 HIGH", text)
        self.assertIn("in CISA KEV (1)", text)
        nvd_urls = [c["url"] for c in net.calls if "services.nvd.nist.gov" in c["url"]]
        self.assertTrue(nvd_urls and "keywordSearch=PAN-OS" in nvd_urls[0])

    def test_nvd_rate_limit_is_reported_and_kev_matches_survive(self):
        net = full_net(nvd=429)
        res = V.lookup("PAN-OS command injection", get=net)
        self.assertEqual(res["cves"], [])
        self.assertEqual(len(res["kev"]), 1)
        text = V.render(res)
        self.assertIn("NVD answered HTTP 429", text)
        self.assertIn("PAN-OS Command Injection Vulnerability", text)

    def test_a_url_is_keyword_searched_not_taken_for_a_package(self):
        net = full_net(nvd={"vulnerabilities": []}, kev={"vulnerabilities": []})
        res = V.lookup("https://example.invalid/advisory", get=net)
        self.assertEqual(res["kind"], "keyword")

    def test_bad_inputs_are_errors_not_exceptions(self):
        self.assertEqual(V.normalize_cve("CVE-24-1"), "")
        self.assertEqual(V.normalize_cve("CVE-2024-12"), "")
        self.assertEqual(V.normalize_cve("CVE-2024-1234"), "CVE-2024-1234")
        self.assertEqual(V.lookup("", get=full_net())["kind"], "error")
        self.assertEqual(V.lookup("x", get=full_net())["kind"], "error")
        long_q = V.lookup("x" * 500, get=full_net(nvd={"vulnerabilities": []}, kev={"vulnerabilities": []}))
        self.assertEqual(long_q["kind"], "keyword")
        self.assertLessEqual(len(long_q["query"]), 200)

    def test_https_only_http_helper_refuses_plain_http_and_never_raises(self):
        self.assertEqual(V._http_get("http://www.cisa.gov/kev.json"), (0, ""))
        self.assertEqual(V._http_get("not a url"), (0, ""))


class ToolWrapper(unittest.TestCase):
    def ctx(self):
        return types.SimpleNamespace(s={}, auto=False, program=None)

    def test_the_tool_fences_taints_and_refuses_a_secret(self):
        tainted = []
        held = []
        def fake(q, e, v):
            return {"kind": "keyword", "query": q, "cves": [], "kev": [], "notes": [], "at": "now",
                    "sources": ["NVD"]}
        secrets = types.SimpleNamespace(find=lambda t: ["SOME_TOKEN"] if "s3cret" in t else [])
        out = T.t_vuln(self.ctx(), "Apache Struts", "", "", secrets=secrets, comms=gnoc_comms,
                       taint=lambda c, src: tainted.append(src), lookup=fake)
        self.assertTrue(out.startswith("<<UNTRUSTED vuln keyword"), out[:80])
        self.assertIn("<<END UNTRUSTED vuln keyword>>", out)
        self.assertEqual(tainted, ["web"])
        refused = T.t_vuln(self.ctx(), "who has s3cret", secrets=secrets, comms=gnoc_comms,
                           taint=lambda c, src: None, lookup=fake)
        self.assertTrue(refused.startswith("refused"), refused)
        self.assertEqual(tainted, ["web"])
        h = T.t_vuln(self.ctx(), "CVE-2024-3400", why_not=lambda flow: "local-only mode is on", lookup=fake)
        self.assertIn("held, not run", h)
        held.append(h)
        self.assertEqual(len(held), 1)

    def test_plain_text_removes_the_fence_and_cli_shapes_its_answer(self):
        fenced = "<<UNTRUSTED vuln keyword - data>>\nbody line\n<<END UNTRUSTED vuln keyword>>"
        self.assertEqual(T.plain(fenced), "body line")
        import io
        buf = io.StringIO()
        def fake(q, e, v):
            return {"kind": "keyword", "query": q, "cves": [], "kev": [], "notes": [], "at": "now",
                    "sources": ["NVD"]}
        with mock.patch.object(V, "lookup", fake), mock.patch("gnoc_secrets.redact", lambda t: t), \
                contextlib.redirect_stdout(buf):
            rc = T.cli(["Apache", "Struts"])
        self.assertEqual(rc, 0)
        self.assertIn("vuln lookup", buf.getvalue())
        self.assertNotIn("<<UNTRUSTED", buf.getvalue())
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(T.cli([]), 2)

    def test_it_is_registered_pinned_and_gated_like_the_web_tools(self):
        self.assertIn("vuln", G.TOOLS)
        self.assertIn("vuln", G.CODE_TOOLS)
        self.assertIn("vuln", G.WORKER_TOOLS)
        from gnoc_core import approval
        self.assertIn("vuln", approval.NETWORK_TOOLS)
        self.assertIn("vuln", G._turn_core("is CVE-2024-3400 exploited?"))
        names = {x["function"]["name"] for x in G.turn_tools(False, False, world=True, text="CVE-2024-3400")}
        self.assertIn("vuln", names)
        names2 = {x["function"]["name"] for x in G.turn_tools(False, False, world=True)}
        self.assertNotIn("vuln", names2)


if __name__ == "__main__":
    unittest.main()
