#!/usr/bin/env python3
"""Local evidence ranking through the engine: model discovery, rerank and embedding scores, and safe fallbacks.

Offline: a fake HTTP callable stands in for the engine, so nothing touches a socket.
"""
import os
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import gnoc_rerank as RR  # noqa: E402


class FakeEngine:
    def __init__(self, models, rerank_answer=None, embed_answer=None, fail=False):
        self.models = models
        self.rerank_answer = rerank_answer
        self.embed_answer = embed_answer
        self.fail = fail
        self.calls = []

    def __call__(self, url, body=None, timeout=None):
        self.calls.append((url, body))
        if self.fail:
            raise OSError("engine down")
        if url.endswith("/api/tags"):
            return {"models": self.models}
        if url.endswith("/v1/rerank"):
            if self.rerank_answer is None:
                raise OSError("no reranker")
            return self.rerank_answer
        if url.endswith("/api/embed"):
            if self.embed_answer is None:
                raise OSError("no embeddings")
            return self.embed_answer
        raise AssertionError(f"unexpected url {url}")


def tags(*models):
    return [{"name": n, "details": {"capabilities": list(c)}} for n, c in models]


class Discover(unittest.TestCase):
    def setUp(self):
        RR.reset()

    def test_a_reranker_is_preferred_over_an_embedding_model(self):
        eng = FakeEngine(tags(("embed:latest", ["embedding"]), ("rerank:latest", ["rerank"]),
                              ("chat:latest", ["completion"])))
        self.assertEqual(RR.discover("http://127.0.0.1:11434", http=eng), ("rerank", "rerank:latest"))
        self.assertEqual(len(eng.calls), 1)

    def test_an_embedding_model_is_the_fallback_and_discovery_is_cached(self):
        eng = FakeEngine(tags(("embed:latest", ["embedding"]), ("chat:latest", ["completion"])))
        self.assertEqual(RR.discover("http://127.0.0.1:11434", http=eng), ("embed", "embed:latest"))
        self.assertEqual(RR.discover("http://127.0.0.1:11434", http=eng), ("embed", "embed:latest"))
        self.assertEqual(len(eng.calls), 1)                       # /api/tags asked once

    def test_no_model_and_an_unreachable_engine_both_return_none(self):
        eng = FakeEngine(tags(("chat:latest", ["completion"])))
        self.assertEqual(RR.discover("http://127.0.0.1:11434", http=eng), (None, None))
        RR.reset()
        self.assertEqual(RR.discover("http://127.0.0.1:9", http=FakeEngine([], fail=True)), (None, None))

    def test_the_named_model_wins(self):
        eng = FakeEngine(tags(("embed:latest", ["embedding"]), ("rerank:latest", ["rerank"])))
        with mock.patch.dict(os.environ, {"GNOC_RERANK_MODEL": "embed"}):
            self.assertEqual(RR.discover("http://127.0.0.1:11434", http=eng), ("embed", "embed:latest"))


class Scores(unittest.TestCase):
    def setUp(self):
        RR.reset()
        env = mock.patch.dict(os.environ, {"GNOC_RERANK": "1", "GNOC_RERANK_MODEL": ""})
        env.start()
        self.addCleanup(env.stop)

    def test_rerank_results_are_mapped_back_to_input_order(self):
        eng = FakeEngine(tags(("rr:latest", ["rerank"])),
                         rerank_answer={"results": [{"index": 2, "relevance_score": 0.92},
                                                    {"index": 0, "relevance_score": 0.15}],
                                        "usage": {"prompt_tokens": 11}})
        got = RR.rank("sleep quality", ["a", "b", "c"], http=eng, addr="http://127.0.0.1:11434")
        self.assertEqual(len(got), 3)
        self.assertAlmostEqual(got[0], 0.15)
        self.assertEqual(got[1], float("-inf"))            # not returned by the reranker: lowest
        self.assertAlmostEqual(got[2], 0.92)
        call = eng.calls[-1]
        self.assertTrue(call[0].endswith("/v1/rerank"))
        self.assertEqual(call[1]["query"], "sleep quality")
        self.assertEqual(call[1]["top_n"], 3)

    def test_tei_and_parallel_scores_and_bad_answers(self):
        eng = FakeEngine(tags(("rr:latest", ["rerank"])),
                         rerank_answer=[{"index": 1, "score": 0.8}, {"index": 0, "score": 0.1}])
        got = RR.rank("q", ["a", "b"], http=eng, addr="http://127.0.0.1:11434")
        self.assertEqual([round(x, 2) for x in got], [0.1, 0.8])
        eng.rerank_answer = {"scores": [0.2, 0.7]}
        self.assertEqual([round(x, 2) for x in RR.rank("q", ["a", "b"], http=eng, addr="http://127.0.0.1:11434")],
                         [0.2, 0.7])
        eng.rerank_answer = {"unexpected": True}
        self.assertIsNone(RR.rank("q", ["a", "b"], http=eng, addr="http://127.0.0.1:11434"))
        eng.rerank_answer = {"results": [{"index": 99, "relevance_score": 1.0}]}
        self.assertIsNone(RR.rank("q", ["a", "b"], http=eng, addr="http://127.0.0.1:11434"))

    def test_embedding_cosine_similarity_fallback(self):
        eng = FakeEngine(tags(("emb:latest", ["embedding"])), embed_answer={
            "embeddings": [[1.0, 0.0], [1.0, 0.0], [0.0, 1.0]]})
        got = RR.rank("q", ["same", "different"], http=eng, addr="http://127.0.0.1:11434")
        self.assertEqual(len(got), 2)
        self.assertAlmostEqual(got[0], 1.0)
        self.assertAlmostEqual(got[1], 0.0)
        call = eng.calls[-1]
        self.assertTrue(call[0].endswith("/api/embed"))
        self.assertEqual(len(call[1]["input"]), 3)
        # a malformed vector list is not trusted
        eng.embed_answer = {"embeddings": [[1.0, 0.0]]}
        self.assertIsNone(RR.rank("q", ["a", "b"], http=eng, addr="http://127.0.0.1:11434"))

    def test_off_no_model_and_errors_are_none_never_raises(self):
        eng = FakeEngine(tags(("rr:latest", ["rerank"])),
                         rerank_answer={"results": [{"index": 0, "relevance_score": 1.0}]})
        with mock.patch.dict(os.environ, {"GNOC_RERANK": "0"}):
            self.assertIsNone(RR.rank("q", ["a"], http=eng, addr="http://127.0.0.1:11434"))
        self.assertEqual(eng.calls, [])
        self.assertIsNone(RR.rank("", ["a"], http=eng, addr="http://127.0.0.1:11434"))
        self.assertIsNone(RR.rank("q", [], http=eng, addr="http://127.0.0.1:11434"))
        self.assertIsNone(RR.rank("q", ["a"] * (RR.MAX_DOCS + 1), http=eng, addr="http://127.0.0.1:11434"))
        self.assertIsNone(RR.rank("q", ["a"], http=FakeEngine([], fail=True), addr="http://127.0.0.1:11434"))
        RR.reset()
        self.assertIsNone(RR.rank("q", ["a"], http=FakeEngine(tags(("chat:latest", ["completion"]))),
                                  addr="http://127.0.0.1:11434"))
        # a raising transport in the score call itself
        RR.reset()
        eng2 = FakeEngine(tags(("rr:latest", ["rerank"])))
        eng2.rerank_answer = None
        self.assertIsNone(RR.rank("q", ["a", "b"], http=eng2, addr="http://127.0.0.1:11434"))

    def test_documents_are_cut_for_scoring_only(self):
        seen = {}

        def eng(url, body=None, timeout=None):
            if url.endswith("/api/tags"):
                return {"models": tags(("rr:latest", ["rerank"]))}
            seen["body"] = body
            return {"results": [{"index": 0, "relevance_score": 0.5}, {"index": 1, "relevance_score": 0.4}]}
        long = "x" * (RR.MAX_CHARS + 500)
        got = RR.rank("q", [long, "short"], http=eng, addr="http://127.0.0.1:11434")
        self.assertEqual(len(got), 2)
        self.assertEqual(len(seen["body"]["documents"][0]), RR.MAX_CHARS)

    def test_engine_url_reads_the_override_and_default(self):
        with mock.patch.dict(os.environ, {"GNOC_RERANK_URL": "127.0.0.1:9/"}):
            self.assertEqual(RR.engine_url(), "http://127.0.0.1:9")
        with mock.patch.dict(os.environ, {"GNOC_RERANK_URL": "ftp://bad"}):
            self.assertEqual(RR.engine_url(), "")
        with mock.patch.dict(os.environ, {"GNOC_RERANK_URL": ""}), \
                mock.patch("llm_endpoints.HOSTS", {"local": "127.0.0.1:11434"}):
            self.assertEqual(RR.engine_url(), "http://127.0.0.1:11434")


if __name__ == "__main__":
    unittest.main()
