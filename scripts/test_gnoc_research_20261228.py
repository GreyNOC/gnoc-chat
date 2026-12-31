#!/usr/bin/env python3
"""The research tool: what it reads, what it refuses to open, and what it says it could not read. Every reply here is a
fixture in the shape the public indexes document; nothing touches the network.

    python3 -m unittest test_gnoc_research_20261228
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
import gnoc_research as R  # noqa: E402
import gnoc_web as W  # noqa: E402

Q = "does creatine improve sleep quality in adults?"


def reply(status=200, body=None, text="", headers=None, url="", content=None):
    return types.SimpleNamespace(status_code=status, json=lambda: body, text=text, headers=headers or {}, url=url,
                                 content=content)


OPENALEX = {"results": [
    {"title": "Creatine and sleep quality in adults", "publication_year": 2024, "doi": "https://doi.org/10.1/a",
     "authorships": [{"author": {"display_name": n}} for n in ("A One", "B Two", "C Three", "D Four")],
     "primary_location": {"source": {"display_name": "J Sleep"}}, "cited_by_count": 12, "is_retracted": False,
     "type": "article", "open_access": {"oa_url": "https://pdf.invalid/a.pdf"},
     "abstract_inverted_index": {"Creatine": [0], "improved": [1], "sleep": [2], "quality": [3], "in": [4], "adults.": [5]}},
    {"title": "Creatine, sleep and adults: a withdrawn trial", "publication_year": 2020, "doi": "https://doi.org/10.1/b",
     "authorships": [], "primary_location": None, "cited_by_count": 3, "is_retracted": True, "type": "article",
     "abstract_inverted_index": None},
    {"title": "Soil bacteria of Norway", "publication_year": 2021, "doi": "https://doi.org/10.1/c", "authorships": []}]}
ARXIV = """<?xml version="1.0"?><feed xmlns="http://www.w3.org/2005/Atom"><entry><id>http://arxiv.org/abs/2401.1v1</id>
<published>2024-01-02T00:00:00Z</published><title>Creatine and Sleep Quality in Adults</title><summary>same one</summary></entry>
<entry><id>http://arxiv.org/abs/2402.2v1</id><published>2024-02-02T00:00:00Z</published><title>Modelling adult sleep after
creatine</title><summary>We model sleep quality.</summary><author><name>E Five</name></author></entry></feed>"""
PAGE = ("Home | About | Contact\n" + "Creatine changed sleep quality by 0.4 points in 60 adults over eight weeks of daily use. " * 2
        + "\n" + "The weather in Oslo was mild and the trams ran on time that whole week. " * 20)


class Base(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self.api = {"openalex": reply(body=OPENALEX), "arxiv": reply(text=ARXIV), "crossref": reply(500),
                    "europepmc": reply(body={"resultList": {"result": []}})}
        self.exact = {}

        def get(url, params=None, **k):
            if "/works/doi:" in url and "doi" in self.exact:
                self.calls.append(("doi", params))
                return self.exact["doi"]
            name = next(n for n in self.api if n in url)
            self.calls.append((name, params))
            return self.api[name]
        self.rows = [("Creatine and sleep", "https://one.invalid/a", "snippet one"),
                     ("Two", "https://two.invalid/b", "snippet two")]
        self.pages = {"https://one.invalid/a": (True, "200 https://one.invalid/a\n\n" + PAGE),
                      "https://two.invalid/b": (False, "fetch failed: Timeout"),
                      "https://pdf.invalid/a.pdf": (True, "200 https://pdf.invalid/a.pdf\n\n" + PAGE)}
        env = mock.patch.dict(os.environ, {"GNOC_RERANK": "0"})
        env.start()
        self.addCleanup(env.stop)
        for m in (mock.patch.object(W, "_api_get", get), mock.patch.object(R, "_wait", lambda *a: None),
                  mock.patch.object(W, "search", lambda q, n=10: (self.rows, "")),
                  mock.patch.object(W, "fetch", lambda u, a=None, b=None: self.pages[u])):
            m.start()
            self.addCleanup(m.stop)


class Papers(Base):
    def test_year_authors_citations_and_retraction(self):
        text, urls = R.research(Q, "papers")
        self.assertIn("A One, B Two, C Three et al.; 2024; J Sleep; cited 12 times", text)
        self.assertIn("RETRACTED: Creatine, sleep and adults: a withdrawn trial", text)
        self.assertIn("abstract: Creatine improved sleep quality in adults.", text)
        self.assertIn("free full text: https://pdf.invalid/a.pdf", text)
        self.assertIn("no abstract in the index", text)
        self.assertIn("https://doi.org/10.1/a", urls)
        self.assertIn("full text: ", text)                  # the open-access PDF was read for passages
        self.assertIn("https://pdf.invalid/a.pdf", urls)

    def test_other_subjects_and_doubles_are_dropped(self):
        got, _ = R.papers(Q)
        titles = [p["title"] for p in got]
        self.assertNotIn("Soil bacteria of Norway", titles)
        self.assertEqual(sum(t.lower() == "creatine and sleep quality in adults" for t in titles), 1)
        self.assertIn("Modelling adult sleep after creatine", titles)

    def test_crossref_stands_in_and_the_trouble_is_said(self):
        self.api["openalex"] = reply(429)
        self.api["crossref"] = reply(body={"message": {"items": [
            {"title": ["Creatine for sleep in adults"], "issued": {"date-parts": [[2019]]}, "DOI": "10.2/x",
             "author": [{"given": "F", "family": "Six"}], "updated-by": [{"type": "retraction"}]}]}})
        text, _ = R.research(Q, "papers")
        self.assertIn("RETRACTED: Creatine for sleep in adults", text)
        self.assertIn("OpenAlex answered HTTP 429", text)

    def test_a_feed_with_entities_is_not_parsed(self):
        self.api["arxiv"] = reply(text='<!DOCTYPE x [<!ENTITY a "b">]><feed/>')
        self.assertIn("arXiv sent something that is not its feed", R.papers(Q)[1])

    def test_no_identity_is_sent(self):
        R.papers(Q)
        for _, params in self.calls:
            self.assertFalse({"mailto", "email", "api_key"} & set(params))


class Pages(Base):
    def test_the_passage_comes_back_and_the_unread_page_is_named(self):
        text, urls = R.research(Q, "web")
        self.assertIn("changed sleep quality by 0.4 points", text)
        self.assertLess(text.count("trams"), 4)     # the page has twenty
        self.assertIn("NOT READ, search snippet only", text)
        self.assertIn("https://two.invalid/b (fetch failed", text)
        self.assertEqual(urls, ["https://one.invalid/a"])

    def test_the_programs_hosts_are_not_opened(self):
        opened = []
        with mock.patch.object(W, "fetch", lambda u, a=None, b=None: opened.append(u) or self.pages[u]):
            text, _ = R.research(Q, "web", in_scope=lambda h: h == "one.invalid", barred=lambda h: h == "two.invalid")
        self.assertEqual(opened, [])
        self.assertNotIn("changed sleep", text)

    def test_two_results_a_site(self):
        rows = [(str(i), f"https://one.invalid/{i}", "") for i in range(5)] + [("z", "https://z.invalid/", "")]
        self.assertEqual([r[0] for r in R.pick(rows, 5)], ["0", "1", "z"])

    def test_nothing_found_is_nothing(self):
        self.rows = []
        self.assertEqual(R.research(Q, "web"), ("", []))


class Tool(Base):
    def ctx(self):
        return types.SimpleNamespace(s={}, auto=False, program=None)

    def test_the_tool_answers_and_marks_the_chat_as_having_read_the_web(self):
        with mock.patch.object(G, "_in_active_scope", lambda *a, **k: False):
            out = G.t_research(self.ctx(), Q)
        self.assertIn("RESEARCH on:", out)
        self.assertIn(R.HOW[:40], out)

    def test_it_is_registered_pinned_and_gated_like_the_web_tools(self):
        self.assertIn("research", G.TOOLS)
        self.assertIn("research", G.CODE_TOOLS)
        self.assertIn("research", G._turn_core("what do studies say about creatine and sleep"))
        with_key = mock.patch("gnoc_secrets.find", lambda t: ["SOME_TOKEN"] if "s3cret" in t else [])
        with with_key:
            self.assertIn("refused", G.t_research(self.ctx(), "who uses the key s3cret"))
        self.assertEqual(self.calls, [])
        self.assertIn("bad arguments", G.t_research(self.ctx(), "  "))


class Redirects(unittest.TestCase):
    """fetch() follows a redirect only to a place it would have opened directly."""

    def go(self, hops, **k):
        def get(url, *a, **kw):
            to = hops.get(url)
            return reply(302, headers={"location": to}, url=url) if to else reply(text="<p>hello there</p>", url=url,
                                                                               headers={"content-type": "text/html"})
        with mock.patch.object(W, "_get", get), mock.patch.object(W, "public_host", lambda h: not h.startswith("in.")):
            return W.fetch("https://a.invalid/", **k)

    def test_followed(self):
        ok, text = self.go({"https://a.invalid/": "/next", "https://a.invalid/next": "https://b.invalid/"})
        self.assertTrue(ok)
        self.assertIn("200 https://b.invalid/", text)

    def test_never_to_an_internal_scoped_or_barred_host(self):
        self.assertFalse(self.go({"https://a.invalid/": "https://in.invalid/"})[0])
        for k in ("in_scope", "barred"):
            self.assertFalse(self.go({"https://a.invalid/": "https://b.invalid/"}, **{k: lambda h: h == "b.invalid"})[0], k)
        self.assertFalse(self.go({"https://a.invalid/": "file:///etc/passwd"})[0])

    def test_a_loop_ends(self):
        ok, text = self.go({"https://a.invalid/": "https://a.invalid/"})
        self.assertFalse(ok)
        self.assertIn("redirects", text)


class Pdf(unittest.TestCase):
    def test_a_page_that_is_no_pdf_says_so(self):
        text, why = W.pdf_text(b"%PDF-1.4 broken")
        self.assertIsNone(text)
        self.assertTrue(why)

    @unittest.skipUnless(shutil.which("pdftotext"), "needs pdftotext")
    def test_a_small_pdf_is_read(self):
        stream = b"BT /F1 24 Tf 72 700 Td (Creatine and sleep) Tj ET"
        objs = [b"<</Type/Catalog/Pages 2 0 R>>", b"<</Type/Pages/Kids[3 0 R]/Count 1>>",
                b"<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]/Contents 4 0 R/Resources<</Font<</F1 5 0 R>>>>>>",
                b"<</Length %d>>stream\n%s\nendstream" % (len(stream), stream),
                b"<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>"]
        out, at = b"%PDF-1.4\n", []
        for i, o in enumerate(objs, 1):
            at.append(len(out))
            out += b"%d 0 obj%s\nendobj\n" % (i, o)
        xref = len(out)
        out += b"xref\n0 6\n0000000000 65535 f \n" + b"".join(b"%010d 00000 n \n" % a for a in at)
        out += b"trailer<</Size 6/Root 1 0 R>>\nstartxref\n%d\n%%%%EOF" % xref
        self.assertIn("Creatine and sleep", W.pdf_text(out)[0])


class Links(unittest.TestCase):
    def test_a_link_nothing_showed_is_named(self):
        seen = ["[1] https://one.invalid/a", "see https://two.invalid/x/"]
        self.assertEqual(R.unseen_links("As https://one.invalid/a says (https://two.invalid/x).", seen), [])
        self.assertEqual(R.unseen_links("Source: https://one.invalid/made-up.", seen), ["https://one.invalid/made-up"])
        self.assertEqual(R.unseen_links("```\ncurl https://api.invalid/v1\n```", seen), [])


class Identifiers(unittest.TestCase):
    def test_dois_arxiv_pmids_and_pmcids_are_found_in_order_and_deduplicated(self):
        got = R.identifiers("See 10.1000/xyz123. Also arXiv:2401.12345 and arXiv 2401.12345; "
                            "PMID: 12345678; PMC7654321")
        self.assertEqual(got, [("doi", "10.1000/xyz123"), ("arxiv", "2401.12345"),
                               ("pmid", "12345678"), ("pmcid", "PMC7654321")])
        self.assertEqual(R.identifiers("no identifier here, just 2026 and version 1.2.3"), [])
        self.assertEqual(R.identifiers("https://arxiv.org/abs/2402.99999v2"), [("arxiv", "2402.99999v2")])

    def test_a_question_that_is_only_an_identifier_has_no_topic_words(self):
        self.assertEqual(R._topic_words("10.1000/xyz123"), [])
        self.assertEqual(R._topic_words("https://arxiv.org/abs/2401.12345"), [])
        self.assertIn("sleep", R._topic_words("did 10.1000/xyz123 find that creatine improves sleep?"))


class ExactLookup(Base):
    def test_a_pasted_doi_is_looked_up_directly_and_leads_the_answer(self):
        self.exact["doi"] = reply(body={
            "title": "Creatine and sleep quality in adults", "publication_year": 2024,
            "doi": "https://doi.org/10.1000/xyz123", "authorships": [{"author": {"display_name": "A One"}}],
            "primary_location": {"source": {"display_name": "J Sleep"}}, "cited_by_count": 4,
            "is_retracted": False, "type": "article", "open_access": {"oa_url": "https://pdf.invalid/a.pdf"},
            "abstract_inverted_index": {"Creatine": [0], "improved": [1], "sleep": [2], "quality": [3]}})
        got, _notes = R.papers("10.1000/xyz123")
        self.assertEqual([p["title"] for p in got], ["Creatine and sleep quality in adults"])
        self.assertTrue(got[0]["exact"])
        self.assertEqual({c[0] for c in self.calls}, {"doi", "europepmc"})     # no keyword search for a bare DOI
        text, urls = R.research("10.1000/xyz123", "papers")
        self.assertIn("Creatine and sleep quality in adults", text)
        self.assertIn("https://doi.org/10.1000/xyz123", urls)

    def test_a_pmid_goes_to_europe_pmc_and_a_retraction_leads(self):
        self.api["europepmc"] = reply(body={"resultList": {"result": [{
            "title": "Creatine sleep trial", "pubYear": "2023", "authorString": "A One, B Two.",
            "journalTitle": "J Sleep", "pmid": "12345678", "pmcid": "PMC7654321", "citedByCount": 9,
            "isOpenAccess": "N", "abstractText": "Creatine improved sleep quality in adults.",
            "commentCorrectionList": {"commentCorrection": [{"type": "Retraction in"}]}}]}})
        got, _ = R.papers("PMID: 12345678")
        self.assertEqual(len(got), 1)
        self.assertTrue(got[0]["retracted"])
        self.assertTrue(got[0]["exact"])
        text, _urls = R.research("PMID: 12345678", "papers")
        self.assertIn("RETRACTED: Creatine sleep trial", text)
        self.assertIn("PMID 12345678", text)
        self.assertIn("PMC7654321", text)

    def test_europe_pmc_keyword_search_and_its_open_full_text_are_used(self):
        self.api["openalex"] = reply(body={"results": []})
        self.api["arxiv"] = reply(text='<?xml version="1.0"?><feed xmlns="http://www.w3.org/2005/Atom"></feed>')
        self.pages["https://europepmc.invalid/full"] = (True, "200 https://europepmc.invalid/full\n\n" + PAGE)
        self.api["europepmc"] = reply(body={"resultList": {"result": [{
            "title": "Creatine and adult sleep quality", "pubYear": "2023", "authorString": "A One, B Two.",
            "journalTitle": "J Sleep", "doi": "10.9/epmc", "pmid": "12345678", "pmcid": "PMC7654321",
            "citedByCount": 7, "isOpenAccess": "Y", "abstractText": "Creatine improved sleep quality in adults.",
            "fullTextUrlList": {"fullTextUrl": [{"availability": "Open access", "documentStyle": "html",
                                                  "url": "https://europepmc.invalid/full"}]}}]}})
        text, urls = R.research(Q, "papers")
        self.assertIn("Creatine and adult sleep quality", text)
        self.assertIn("PMID 12345678", text)
        self.assertIn("full text: ", text)
        self.assertIn("https://europepmc.invalid/full", urls)


class Ranking(unittest.TestCase):
    def test_passages_use_a_ranker_and_fall_back_when_it_fails(self):
        text = ("Alpha study found X. " * 30 + "\n" + "Beta study found Y. " * 30 + "\n"
                + "Gamma study found Z. " * 30)
        q = "alpha beta gamma"
        base = R.passages(text, q, most=2)
        calls = []

        def rank(question, docs):
            calls.append((question, len(docs)))
            return [float(i) for i in range(len(docs))]            # the last candidate scores highest

        got = R.passages(text, q, most=2, rank=rank)
        self.assertTrue(calls)
        self.assertEqual(len(got), 2)
        self.assertTrue(any(g.startswith("Gamma") for g in got), got)

        def broken(question, docs):
            raise RuntimeError("engine down")
        self.assertEqual(R.passages(text, q, most=2, rank=broken), base)

        def wrong_length(question, docs):
            return [1.0]
        self.assertEqual(R.passages(text, q, most=2, rank=wrong_length), base)


class ResearchRanking(Base):
    def test_a_ranker_reaches_research_and_a_broken_one_does_not_break_it(self):
        def rank(question, docs):
            return [1.0 if "trams" in d else 0.0 for d in docs]

        text, _ = R.research(Q, "web", rank=rank)
        self.assertIn("trams", text)

        def broken(question, docs):
            raise RuntimeError("engine down")
        text2, _ = R.research(Q, "web", rank=broken)
        self.assertIn("changed sleep quality by 0.4 points", text2)


if __name__ == "__main__":
    unittest.main()
