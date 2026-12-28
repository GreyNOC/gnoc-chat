#!/usr/bin/env python3
"""2026-12-11, a chat on a local model asked for a place to eat in a small town: one turn sent the same web_search five
times and the same web_fetch (a review site that turns automated readers away) four times, then wrote "I've hit the
search rate limit" over and over until its reply was cut. A repeat in one turn is answered from the first call and the
third switches the tool off; a search every source refused ends searching for the turn; a refused page says so; and
the search falls back to the user's SearXNG and to Wikipedia when DuckDuckGo turns it away. Fake HTTP only.

    python3 -m pytest -q scripts/test_gnoc_web_loops_20261211.py
"""
import os
import sys
import types
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import gnoc_agent as G  # noqa: E402
import gnoc_web  # noqa: E402
from gnoc_core import rails  # noqa: E402

CHALLENGE = '<html><form id="challenge-form"></form><div class="anomaly-modal">Unfortunately, bots use DuckDuckGo too.'
WIKI = {"query": {"search": [{"title": "Example Town, Somestate",
                              "snippet": 'A <span class="searchmatch">village</span> by a lake.'}]}}


def _resp(status, text="", data=None):
    return types.SimpleNamespace(status_code=status, text=text, headers={}, json=lambda: data)


def _ctx():
    return G.Ctx({"sid": "t", "_calls": {}})


class ARepeatInOneTurnIsNotRunAgain(unittest.TestCase):
    def test_the_same_search_runs_once_then_the_tool_goes_off(self):
        ran = []
        ctx = _ctx()
        with mock.patch.object(gnoc_web, "search", lambda q, n=8: ran.append(q) or ([("T", "https://e.org", "s")], "")):
            first = G.t_web_search(ctx, "best places to eat near Example Town")
            second = G.t_web_search(ctx, "Best places  to eat near example town", n=10)
            third = G.t_web_search(ctx, "best places to eat near Example Town")
        self.assertEqual(len(ran), 1, "the same words, any case or spacing, are one search")
        self.assertIn("https://e.org", first)
        self.assertIn("already ran this turn", second)
        self.assertIn("off for the rest of the turn", third)
        self.assertIn("web_search", ctx.s["_turn_off"])

    def test_different_words_are_a_new_search(self):
        ran = []
        ctx = _ctx()
        with mock.patch.object(gnoc_web, "search", lambda q, n=8: ran.append(q) or ([("T", "https://e.org", "s")], "")):
            G.t_web_search(ctx, "restaurants Example Town")
            G.t_web_search(ctx, "diners Example Town")
        self.assertEqual(len(ran), 2)

    def test_the_same_page_is_fetched_once(self):
        got = []
        ctx = _ctx()
        with mock.patch.object(gnoc_web, "fetch", lambda url, in_scope=None, barred=None: got.append(url) or (True, "200 x\n\nhi")):
            G.t_web_fetch(ctx, "https://reviews.example.com/search?q=food")
            again = G.t_web_fetch(ctx, "https://reviews.example.com/search?q=food")
        self.assertEqual(len(got), 1)
        self.assertIn("already ran this turn", again)

    def test_a_new_turn_may_search_the_same_words(self):
        ran = []
        ctx = _ctx()
        with mock.patch.object(gnoc_web, "search", lambda q, n=8: ran.append(q) or ([("T", "https://e.org", "s")], "")):
            G.t_web_search(ctx, "example town")
            rails._reset_turn_rails(ctx.s)
            G.t_web_search(ctx, "example town")
        self.assertEqual(len(ran), 2)


class ARefusedSearchEndsSearchingForTheTurn(unittest.TestCase):
    def test_every_source_refused_switches_web_search_off(self):
        ctx = _ctx()
        note = "no results: the search engine refused this automated search (HTTP 202, a bot challenge page)"
        with mock.patch.object(gnoc_web, "search", lambda q, n=8: ([], note)):
            out = G.t_web_search(ctx, "restaurants Example Town")
        self.assertIn("web_search is off for the rest of this turn", out)
        self.assertIn("tell them plainly, once", out)
        self.assertIn("web_search", ctx.s["_turn_off"])

    def test_a_network_failure_switches_it_off_too(self):
        ctx = _ctx()
        with mock.patch.object(gnoc_web, "search", lambda q, n=8: (None, "search failed: OSError: no route")):
            out = G.t_web_search(ctx, "restaurants Example Town")
        self.assertIn("off for the rest of this turn", out)

    def test_one_empty_search_may_be_reworded_once(self):
        ctx = _ctx()
        note = "no results: the results page had no results (or changed shape)"
        with mock.patch.object(gnoc_web, "search", lambda q, n=8: ([], note)):
            first = G.t_web_search(ctx, "restaurants Example Town")
            self.assertNotIn("web_search", ctx.s.get("_turn_off") or [])
            second = G.t_web_search(ctx, "diners Example Town")
        self.assertIn("try clearly different words once", first)
        self.assertIn("off for the rest of this turn", second)

    def test_the_dispatcher_refuses_web_search_once_it_is_off(self):
        ctx = _ctx()
        ctx.s["_turn_off"] = ["web_search"]
        name, args, pre = G._plan_call("web_search", {"query": "x"}, ctx, False, None)
        self.assertIn("switched off for the rest of this turn", pre)


class ARefusedPageSaysSo(unittest.TestCase):
    def test_a_403_page_tells_the_model_not_to_fetch_it_again(self):
        with mock.patch.object(gnoc_web, "fetch", lambda url, in_scope=None, barred=None: (True, "403 https://r.example.com\n\nno")):
            out = G.t_web_fetch(_ctx(), "https://r.example.com/x")
        self.assertIn("refused this automated reader (HTTP 403)", out)

    def test_a_200_page_has_no_such_note(self):
        with mock.patch.object(gnoc_web, "fetch", lambda url, in_scope=None, barred=None: (True, "200 https://r.example.com\n\nok")):
            out = G.t_web_fetch(_ctx(), "https://r.example.com/y")
        self.assertNotIn("refused this automated reader", out)


class SearchFallsBack(unittest.TestCase):
    def setUp(self):
        env = mock.patch.dict(os.environ, {"GNOC_SEARCH_WIKI_LANG": "", "GNOC_SEARXNG_URL": ""})
        env.start()
        self.addCleanup(env.stop)
        self.api = []

    def _refused(self):
        return mock.patch.multiple(gnoc_web, _get=lambda url: _resp(202, CHALLENGE),
                                   _post=lambda url, data: _resp(202, CHALLENGE))

    def test_wikipedia_answers_when_duckduckgo_refuses(self):
        def api(url, params, timeout=20):
            self.api.append((url, params))
            return _resp(200, data=WIKI)
        with self._refused(), mock.patch.object(gnoc_web, "_api_get", api):
            rows, note = gnoc_web.search("Example Town", 5)
        self.assertEqual(rows, [("Example Town, Somestate", "https://en.wikipedia.org/wiki/Example_Town%2C_Somestate",
                                 "A village by a lake.")])
        self.assertIn("results from Wikipedia only", note)
        self.assertIn("bot challenge", note)
        self.assertEqual(self.api[0][0], "https://en.wikipedia.org/w/api.php")
        self.assertEqual(self.api[0][1]["srsearch"], "Example Town")

    def test_wikipedia_is_not_asked_when_duckduckgo_has_results(self):
        page = ('<a class="result__a" href="https://e.org/a">A</a><a class="result__snippet" href="x">s</a>')
        with mock.patch.object(gnoc_web, "_get", lambda url: _resp(200, page)), \
                mock.patch.object(gnoc_web, "_api_get", lambda *a, **k: self.fail("no fallback needed")):
            rows, note = gnoc_web.search("a", 5)
        self.assertEqual(rows[0][1], "https://e.org/a")
        self.assertEqual(note, "")

    def test_the_fallback_can_be_turned_off(self):
        with mock.patch.dict(os.environ, {"GNOC_SEARCH_WIKI_LANG": "off"}), self._refused(), \
                mock.patch.object(gnoc_web, "_api_get", lambda *a, **k: self.fail("fallback is off")):
            rows, note = gnoc_web.search("x", 5)
        self.assertEqual(rows, [])
        self.assertTrue(gnoc_web.refused(note))

    def test_a_bad_language_value_is_not_put_in_a_host_name(self):
        for bad in ("en.evil.example/", "../x", "EN US", "a"):
            with mock.patch.dict(os.environ, {"GNOC_SEARCH_WIKI_LANG": bad}):
                self.assertIsNone(gnoc_web._wiki_lang(), bad)
        with mock.patch.dict(os.environ, {"GNOC_SEARCH_WIKI_LANG": "de"}):
            self.assertEqual(gnoc_web._wiki_lang(), "de")

    def test_a_failing_fallback_still_says_why(self):
        def boom(*a, **k):
            raise OSError("no route")
        with self._refused(), mock.patch.object(gnoc_web, "_api_get", boom):
            rows, note = gnoc_web.search("x", 5)
        self.assertEqual(rows, [])
        self.assertIn("bot challenge", note)
        self.assertIn("Wikipedia: OSError", note)

    def test_the_users_searxng_is_asked_first(self):
        data = {"results": [{"title": "Diner", "url": "https://diner.example", "content": "Breakfast."},
                            {"title": "bad", "url": "javascript:alert(1)", "content": ""}]}

        def api(url, params, timeout=20):
            self.api.append((url, params))
            return _resp(200, data=data)
        with mock.patch.dict(os.environ, {"GNOC_SEARXNG_URL": "https://searx.example/"}), \
                mock.patch.object(gnoc_web, "_api_get", api), \
                mock.patch.object(gnoc_web, "_get", lambda url: self.fail("SearXNG answered")):
            rows, note = gnoc_web.search("diner", 5)
        self.assertEqual(rows, [("Diner", "https://diner.example", "Breakfast.")])
        self.assertEqual(self.api[0], ("https://searx.example/search", {"q": "diner", "format": "json"}))

    def test_searxng_over_plain_http_only_on_this_machine(self):
        cases = {"http://127.0.0.1:8888": "http://127.0.0.1:8888", "http://localhost:8080/": "http://localhost:8080",
                 "http://searx.example": None, "ftp://searx.example": None, "https://searx.example": "https://searx.example"}
        for raw, want in cases.items():
            with mock.patch.dict(os.environ, {"GNOC_SEARXNG_URL": raw}):
                self.assertEqual(gnoc_web._searxng_url(), want, raw)

    def test_refused_tells_a_refusal_from_an_empty_page(self):
        self.assertTrue(gnoc_web.refused("no results: the search engine answered HTTP 403"))
        self.assertTrue(gnoc_web.refused("search failed: OSError: x"))
        self.assertFalse(gnoc_web.refused("no results: the results page had no results (or changed shape)"))
        self.assertFalse(gnoc_web.refused(""))


if __name__ == "__main__":
    unittest.main()
