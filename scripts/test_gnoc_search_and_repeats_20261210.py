#!/usr/bin/env python3
"""2026-12-10, a chat on a local model: one question ran the same web_search twice side by side and showed it twice,
and the empty result read as "no such place". A search the engine refused now says so, the same call twice in one
step runs once, and an empty search tells the model what to do instead. Fake HTTP and tools only, no network.

    python3 -m pytest -q scripts/test_gnoc_search_and_repeats_20261210.py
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

PAGE = ('<div><a rel="nofollow" class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.org%2Ftown">'
        'Example Town</a><a class="result__snippet" href="x">A town by a lake.</a></div>')
CHALLENGE = '<html><form id="challenge-form"></form><div class="anomaly-modal">Unfortunately, bots use DuckDuckGo too.'


def _resp(status, text):
    return types.SimpleNamespace(status_code=status, text=text, headers={})


class SearchSaysWhyItIsEmpty(unittest.TestCase):
    def setUp(self):
        # DuckDuckGo alone here; the SearXNG and Wikipedia fallbacks have their own tests (2026-12-11)
        env = mock.patch.dict(os.environ, {"GNOC_SEARCH_WIKI_LANG": "off", "GNOC_SEARXNG_URL": ""})
        env.start()
        self.addCleanup(env.stop)

    def test_results_from_the_get_page(self):
        with mock.patch.object(gnoc_web, "_get", lambda url: _resp(200, PAGE)), \
                mock.patch.object(gnoc_web, "_post", lambda *a, **k: self.fail("no POST when GET has results")):
            rows, note = gnoc_web.search("example town", 5)
        self.assertEqual(rows, [("Example Town", "https://example.org/town", "A town by a lake.")])
        self.assertEqual(note, "")

    def test_a_challenged_get_falls_back_to_the_form_post(self):
        posts = []
        with mock.patch.object(gnoc_web, "_get", lambda url: _resp(202, CHALLENGE)), \
                mock.patch.object(gnoc_web, "_post", lambda url, data: posts.append(data) or _resp(200, PAGE)):
            rows, note = gnoc_web.search("example town", 5)
        self.assertEqual(posts, [{"q": "example town"}])
        self.assertEqual(len(rows), 1)

    def test_a_refused_search_says_it_was_refused(self):
        with mock.patch.object(gnoc_web, "_get", lambda url: _resp(202, CHALLENGE)), \
                mock.patch.object(gnoc_web, "_post", lambda url, data: _resp(202, CHALLENGE)):
            rows, note = gnoc_web.search("example town", 5)
        self.assertEqual(rows, [])
        self.assertIn("refused this automated search", note)
        self.assertIn("HTTP 202", note)

    def test_a_network_failure_is_still_a_failure(self):
        def boom(*a, **k):
            raise OSError("no route")
        with mock.patch.object(gnoc_web, "_get", boom), mock.patch.object(gnoc_web, "_post", boom):
            rows, note = gnoc_web.search("example town", 5)
        self.assertIsNone(rows)
        self.assertIn("search failed: OSError", note)

    def test_the_tool_tells_the_model_what_to_do_with_nothing(self):
        why = "no results: the results page had no results (or changed shape)"
        with mock.patch.object(gnoc_web, "search", lambda q, n=8: ([], why)):
            out = G.t_web_search(G.Ctx({"sid": "t"}), "example town")
        self.assertIn("had no results", out)
        self.assertIn("Do not search the same words again", out)


class TheSameCallTwiceInOneStepRunsOnce(unittest.TestCase):
    def setUp(self):
        self.ran = []
        self.shown = []

    def _exec(self, name, args, ctx):
        self.ran.append((args["query"], args["n"]))
        return f"results for {args['query']}"

    def _run(self, calls):
        ctx = G.Ctx({"sid": "t", "_calls": {}})
        with mock.patch.object(G, "_exec", self._exec), \
                mock.patch.object(G, "show_result", lambda p, name, args, res, announced=False:
                                  self.shown.append((name, res))), \
                mock.patch.object(G, "say", lambda *a, **k: None):
            return G.run_tools(calls, ctx, interactive=False)

    @staticmethod
    def _call(query, n=10):
        return {"function": {"name": "web_search", "arguments": {"query": query, "n": n}}}

    def test_an_identical_copy_is_not_run_or_shown_but_is_answered(self):
        msgs = self._run([self._call("lake town"), self._call("lake town")])
        self.assertEqual(self.ran, [("lake town", 10)])
        self.assertEqual(len(self.shown), 1)
        self.assertEqual(len(msgs), 2, "every call the model made still gets its tool message")
        self.assertIn("results for lake town", msgs[1]["content"])
        self.assertIn("run once", msgs[1]["content"])

    def test_different_arguments_both_run(self):
        self._run([self._call("lake town"), self._call("lake town parks")])
        self.assertEqual(sorted(q for q, _ in self.ran), ["lake town", "lake town parks"])
        self.assertEqual(len(self.shown), 2)


if __name__ == "__main__":
    unittest.main()
