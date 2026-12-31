"""gnoc_engine: the model store, the downloads, and the Ollama-shaped HTTP API, against a stand-in llama-server
(a small script that speaks llama-server's /health and streaming /v1/chat/completions), so no model is needed."""
import contextlib
import errno
import hashlib
import http.client
import http.server
import io
import json
import os
import re
import shutil
import socket
import stat
import struct
import sys
import tarfile
import tempfile
import threading
import time
import types
import unittest
import unittest.mock
import urllib.error
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gnoc_engine as E  # noqa: E402

REMOTE_KIND = E.remote_kind   # the real one: Store patches it out so no test reaches the network

FAKE_SERVER = r'''#!/usr/bin/env python3
import json, os, sys
from http.server import BaseHTTPRequestHandler, HTTPServer
a = sys.argv
if "--help" in a:
    print("--reranking\n--pooling\n--embeddings")
    sys.exit(0)
port, ctx = int(a[a.index("--port") + 1]), int(a[a.index("-c") + 1])
print("load_tensors: offloaded 3/4 layers to GPU", flush=True)
class H(BaseHTTPRequestHandler):
    def log_message(self, *x): pass
    def _j(self, obj, code=200):
        out = json.dumps(obj).encode()
        self.send_response(code); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out))); self.end_headers(); self.wfile.write(out)
    def do_GET(self):
        if self.path == "/props":
            return self._j({"bos_token": "<s>"})
        self.send_response(200); self.send_header("Content-Length", "2"); self.end_headers(); self.wfile.write(b"ok")
    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        body = json.loads(raw)
        with open(os.environ["FAKE_LOG"], "a") as f:
            f.write(json.dumps({"path": self.path, "ctx": ctx, "argv": a[1:], "body": body}) + "\n")
        if self.path == "/tokenize":      # a token a word
            return self._j({"tokens": list(range(len(body["content"].split())))})
        if self.path == "/detokenize":
            return self._j({"content": " ".join("w%d" % t for t in body["tokens"])})
        if self.path == "/apply-template":
            last = body["messages"][-1]["content"]
            return self._j({"prompt": "<s>U:" + last + "\nA:"})
        if self.path in ("/completion", "/infill"):
            self.send_response(200); self.send_header("Content-Type", "text/event-stream"); self.end_headers()
            for i, piece in enumerate(["fil", "led"]):
                self.wfile.write(b"data: " + json.dumps({"content": piece, "stop": False, "tokens": [100 + i]}).encode()
                                 + b"\n\n")
            self.wfile.write(b"data: " + json.dumps({"content": "", "stop": True, "stop_type": "limit", "tokens": [],
                             "tokens_evaluated": 4, "tokens_predicted": 2, "timings": {"prompt_ms": 1.0,
                             "predicted_ms": 2.0}}).encode() + b"\n\n")
            return
        text = json.dumps(body.get("messages"))
        if "OVERFLOW" in text:
            err = json.dumps({"error": {"code": 400, "type": "exceed_context_size_error", "n_prompt_tokens": 20378,
                                        "n_ctx": ctx, "message": "request (20378 tokens) exceeds the available context size"}}).encode()
            self.send_response(400); self.send_header("Content-Length", str(len(err))); self.end_headers()
            return self.wfile.write(err)
        if self.path.endswith("/embeddings"):
            if "--embeddings" not in a:
                err = json.dumps({"error": {"code": 501, "message": "This server does not support embeddings"}}).encode()
                self.send_response(501); self.send_header("Content-Length", str(len(err))); self.end_headers()
                return self.wfile.write(err)
            texts = body["input"] if isinstance(body["input"], list) else [body["input"]]
            ub = int(a[a.index("-ub") + 1]) if "-ub" in a else 512     # an input must fit one batch, as llama.cpp's
            big = [len(t.split()) for t in texts if len(t.split()) > ub]
            if big:
                return self._j({"error": {"code": 400, "type": "invalid_request_error", "message": "input (%d tokens) "
                                "is too large to process. increase the physical batch size (current batch size: %d)"
                                % (big[0], ub)}}, 400)
            # out of order on purpose: the engine must put them back by index
            data = [{"index": i, "embedding": [float(i), float(len(t)), 0.5]} for i, t in enumerate(texts)][::-1]
            out = json.dumps({"data": data, "usage": {"prompt_tokens": 7}}).encode()
            self.send_response(200); self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out))); self.end_headers()
            return self.wfile.write(out)
        if self.path.endswith("/rerank"):
            if "--reranking" not in a and "--embeddings" not in a:
                return self._j({"error": {"message": "rerank endpoint is not enabled"}}, 501)
            q = str(body.get("query") or "").lower().split()
            docs = body.get("documents") or []
            scores = []
            for i, d in enumerate(docs):
                hit = any(w in str(d).lower() for w in q if len(w) > 2)
                scores.append({"index": i, "relevance_score": round(0.9 if hit else 0.1 + i * 0.001, 4)})
            scores.sort(key=lambda x: -x["relevance_score"])
            top = body.get("top_n")
            if isinstance(top, int):
                scores = scores[:top]
            out = json.dumps({"model": a[a.index("-m") + 1], "object": "list", "results": scores,
                              "usage": {"prompt_tokens": 9, "total_tokens": 9}}).encode()
            self.send_response(200); self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out))); self.end_headers()
            return self.wfile.write(out)
        if not self.path.endswith("/chat/completions") or not body.get("stream"):
            out = json.dumps({"model": a[a.index("-m") + 1], "choices": [{"message": {"role": "assistant",
                              "content": "plain"}}]}).encode()
            self.send_response(200); self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out))); self.end_headers()
            return self.wfile.write(out)
        self.send_response(200); self.send_header("Content-Type", "text/event-stream"); self.end_headers()
        def ev(delta, finish=None, **extra):
            d = dict({"choices": [{"index": 0, "delta": delta, "finish_reason": finish}]}, **extra)
            self.wfile.write(b"data: " + json.dumps(d).encode() + b"\n\n"); self.wfile.flush()
        ev({"reasoning_content": "let me think"})
        if body.get("tools"):
            ev({"tool_calls": [{"index": 0, "id": "c1", "type": "function", "function": {"name": "read_file", "arguments": "{\"pa"}}]})
            ev({"tool_calls": [{"index": 0, "function": {"arguments": "th\": \"/etc/hostname\"}"}}]})
            ev({}, "tool_calls")
        elif body.get("logprobs"):
            for t in ("hel", "lo"):
                ev({"content": t}, logprobs=None)
                self.wfile.write(b"data: " + json.dumps({"choices": [{"index": 0, "delta": {}, "logprobs": {"content": [
                    {"token": t, "logprob": -0.5, "bytes": list(t.encode()), "top_logprobs": []}]}}]}).encode() + b"\n\n")
            ev({}, "stop")
        else:
            ev({"content": "hel"}); ev({"content": "lo"}); ev({}, "stop")
        self.wfile.write(b"data: " + json.dumps({"choices": [], "usage": {"prompt_tokens": 11, "completion_tokens": 3},
                         "timings": {"prompt_ms": 5.0, "predicted_ms": 7.0}}).encode() + b"\n\ndata: [DONE]\n\n")
class S(HTTPServer):
    def server_bind(self):   # no reverse-DNS lookup of 127.0.0.1 before listening (~30 s on the macOS runner)
        import socketserver
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = "127.0.0.1", self.server_address[1]
S(("127.0.0.1", port), H).serve_forever()
'''


def gguf_bytes(arch="qwen3", template="{% if tools %}<tool_call>{% endif %}{{ enable_thinking }}", ctx=32768,
               file_type=15, size_label="8B", pad=64, pooling=None, gtype=None, gname=None):
    def s(x):
        b = x.encode()
        return struct.pack("<Q", len(b)) + b

    kvs = [("general.architecture", 8, s(arch)), ("general.size_label", 8, s(size_label)),
           ("general.file_type", 4, struct.pack("<I", file_type)),
           # an array of strings (the vocabulary) and one of numbers: both must be stepped over
           ("tokenizer.ggml.tokens", 9, struct.pack("<IQ", 8, 3) + s("a") + s("bb") + s("ccc")),
           ("tokenizer.ggml.scores", 9, struct.pack("<IQ", 6, 3) + struct.pack("<3f", 1, 2, 3)),
           (arch + ".context_length", 4, struct.pack("<I", ctx))]
    if template:
        kvs.append(("tokenizer.chat_template", 8, s(template)))
    if pooling is not None:
        kvs.append((arch + ".pooling_type", 4, struct.pack("<I", pooling)))
    if gtype is not None:
        kvs.insert(0, ("general.type", 8, s(gtype)))
    if gname is not None:
        kvs.append(("general.name", 8, s(gname)))
    out = b"GGUF" + struct.pack("<IQQ", 3, 0, len(kvs))
    for k, t, v in kvs:
        out += s(k) + struct.pack("<I", t) + v
    return out + os.urandom(pad)


class Store(unittest.TestCase):
    """A scratch engine home and model store for every test."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="gnoc-engine-test-")
        home, mdl = os.path.join(self.tmp, "home"), os.path.join(self.tmp, "models")
        self.patches = [mock.patch.object(E, "HOME", home), mock.patch.object(E, "MODELS", mdl),
                        mock.patch.object(E, "BLOBS", os.path.join(mdl, "blobs")),
                        mock.patch.object(E, "MANIFESTS", os.path.join(mdl, "manifests")),
                        mock.patch.object(E, "PIDFILE", os.path.join(home, "engine.pid")),
                        mock.patch.object(E, "POOL", E.Pool()),
                        # the ranged header peek before a Hugging Face download: never the network in a test
                        mock.patch.object(E, "remote_kind", lambda url: "model")]
        for p in self.patches:
            p.start()
        self.addCleanup(self._clean)

    def _clean(self):
        E.POOL.close()
        for p in self.patches:
            p.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def gguf(self, name="m.gguf", **kw):
        p = os.path.join(self.tmp, name)
        with open(p, "wb") as f:
            f.write(gguf_bytes(**kw))
        return p


class ReadingAGguf(Store):
    def test_metadata_and_capabilities_come_from_the_file(self):
        d = E.describe(self.gguf())
        self.assertEqual((d["family"], d["parameter_size"], d["quantization_level"], d["context_length"]),
                         ("qwen3", "8B", "Q4_K_M", 32768))
        self.assertEqual(d["capabilities"], ["completion", "tools", "thinking"])

    def test_a_projector_means_vision_and_no_template_means_no_tools(self):
        d = E.describe(self.gguf(template=""), mmproj="blobs/x")
        self.assertEqual(d["capabilities"], ["completion", "vision"])
        self.assertFalse(d["has_template"])

    def test_a_reranker_is_told_from_chat_and_embedding_models(self):
        p = self.gguf("r.gguf", arch="xlm-roberta", template="", pooling=4)
        d = E.describe(p)
        self.assertEqual((d["capabilities"], d["pooling"]), (["rerank"], 4))
        self.assertFalse(E.is_embedder({"name": "r", "model": "r.gguf", "info": d}))
        self.assertTrue(E.is_reranker({"name": "r", "model": "r.gguf", "info": d}))
        # a reranker conversion with no pooling_type but "rerank" in its name and no chat template
        d2 = E.describe(self.gguf("r2.gguf", arch="bert", template="", gname="bge-reranker-v2-m3"))
        self.assertEqual(d2["capabilities"], ["rerank"])
        # an embedding model is not mistaken for a reranker
        d3 = E.describe(self.gguf("e.gguf", arch="nomic-bert", template="", pooling=1, gname="nomic-embed"))
        self.assertEqual(d3["capabilities"], ["embedding"])
        self.assertFalse(E.is_reranker({"name": "e", "model": "e.gguf", "info": d3}))

    def test_a_file_that_is_not_gguf_is_refused_by_pull(self):
        p = os.path.join(self.tmp, "x.gguf")
        with open(p, "wb") as f:
            f.write(b"<html>not a model</html>")
        with self.assertRaises(E.EngineError) as c:
            E.pull(p)
        self.assertIn("not a GGUF file", str(c.exception))
        self.assertEqual(E.models(), [])


class TheStore(Store):
    def test_names(self):
        self.assertEqual(E.canon("qwen3-oc:latest"), "qwen3-oc")
        self.assertEqual(E.canon("https://huggingface.co/a/b:Q4_K_M"), "hf.co/a/b:Q4_K_M")
        self.assertEqual((E.shown("qwen3-oc"), E.shown("qwen3:8b"), E.shown("hf.co/a/b:Q4_K_M")),
                         ("qwen3-oc:latest", "qwen3:8b", "hf.co/a/b:Q4_K_M"))

    def test_a_file_on_disk_is_stored_by_its_checksum_without_a_second_copy(self):
        src = self.gguf("My-Model.Q4_K_M.gguf")
        m = E.pull(src)
        sha = hashlib.sha256(open(src, "rb").read()).hexdigest()
        self.assertEqual((m["name"], m["model"]), ("my-model.q4_k_m", os.path.join("blobs", "sha256-" + sha)))
        self.assertTrue(os.path.samefile(src, E.blob_path(m["model"])))     # a hard link
        self.assertEqual([x["name"] for x in E.tags()["models"]], ["my-model.q4_k_m:latest"])

    def test_a_path_is_not_pulled_for_a_caller_on_another_machine(self):
        with self.assertRaises(E.EngineError) as c:
            E.pull(self.gguf(), local_ok=False)
        self.assertEqual(c.exception.status, 403)

    def test_an_alias_has_its_own_parameters_and_digest_and_shares_the_weights(self):
        base = E.pull(self.gguf(), name="hf.co/o/r:Q4_K_M")
        alias = E.create("r-oc", "hf.co/o/r:Q4_K_M", {"num_ctx": 16384, "temperature": 0.2})
        self.assertEqual(alias["model"], base["model"])
        self.assertNotEqual(alias["digest"], base["digest"])
        mf = E.show("r-oc:latest")["modelfile"]
        # llm_endpoints._from_blob reads the weights' identity out of this line
        self.assertTrue(re.search(r"^FROM\s+\S*?(sha256[-:][0-9a-f]{12,})", mf, re.M))
        self.assertIn("PARAMETER num_ctx 16384", mf)

    def test_weights_are_deleted_only_with_the_last_name_that_uses_them(self):
        base = E.pull(self.gguf(), name="base")
        E.create("alias", "base")
        blob = E.blob_path(base["model"])
        E.delete("base")
        self.assertTrue(os.path.exists(blob))
        E.delete("alias:latest")
        self.assertFalse(os.path.exists(blob))
        with self.assertRaises(E.EngineError) as c:
            E.delete("alias")
        self.assertEqual(c.exception.status, 404)

    def test_ollamas_downloads_are_adopted_by_hard_link(self):
        store = os.path.join(self.tmp, "ollama")
        blob = gguf_bytes()
        sha = hashlib.sha256(blob).hexdigest()
        par = json.dumps({"num_ctx": 8192, "stop": ["<|im_end|>"], "junk": 1}).encode()
        psha = hashlib.sha256(par).hexdigest()
        os.makedirs(os.path.join(store, "blobs"))
        for h, data in ((sha, blob), (psha, par)):
            with open(os.path.join(store, "blobs", "sha256-" + h), "wb") as f:
                f.write(data)
        # an alias Ollama 0.40 made itself lives in a second directory, under another host name
        for rel in ("manifests/registry.ollama.ai/library/qwen3/8b", "manifests/hf.co/o/r-GGUF/Q4_K_M",
                    "manifests-v2/ollama.com/library/r-oc/latest", "manifests-v2/hf.co/o/r-GGUF/Q4_K_M"):
            os.makedirs(os.path.dirname(os.path.join(store, rel)))
            with open(os.path.join(store, rel), "w") as f:
                json.dump({"layers": [{"mediaType": "application/vnd.ollama.image.model", "digest": "sha256:" + sha},
                                      {"mediaType": "application/vnd.ollama.image.params",
                                       "digest": "sha256:" + psha}]}, f)
        with mock.patch.object(E, "OLLAMA_STORES", [store]):
            made = E.import_ollama()
        self.assertEqual(sorted(m["name"] for m in made), ["hf.co/o/r-GGUF:Q4_K_M", "qwen3:8b", "r-oc"])
        self.assertEqual(E.need("qwen3:8b")["params"], {"num_ctx": 8192, "stop": ["<|im_end|>"]})
        self.assertTrue(os.path.samefile(os.path.join(store, "blobs", "sha256-" + sha),
                                         E.blob_path(E.need("qwen3:8b")["model"])))


class WhatFitsThisComputer(unittest.TestCase):
    BY = {"Q4_K_M": ("Q4_K_M", 9e9), "Q3_K_M": ("Q3_K_M", 7e9), "Q8_0": ("Q8_0", 16e9), "Q2_K": ("Q2_K", 5e9)}

    def test_q4_k_m_when_it_fits_and_nothing_is_said(self):
        self.assertEqual(E.pick_quant(self.BY, (10e9, 20e9, "the 8 GB GPU")), ("Q4_K_M", ""))

    def test_a_smaller_one_when_it_does_not_and_the_reason_is_given(self):
        pick, note = E.pick_quant(self.BY, (8e9, 20e9, "the 6 GB GPU"))
        self.assertEqual(pick, "Q3_K_M")
        self.assertIn("Q4_K_M (9.0 GB) is too big for the 6 GB GPU", note)

    def test_nothing_fits_the_gpu_takes_the_usual_one_that_runs_split(self):
        pick, note = E.pick_quant(self.BY, (2e9, 12e9, "the 2 GB GPU"))
        self.assertEqual(pick, "Q4_K_M")
        self.assertIn("partly on the CPU", note)

    def test_nothing_fits_at_all_takes_the_smallest_and_warns(self):
        pick, note = E.pick_quant(self.BY, (1e9, 2e9, "2 GB of memory"))
        self.assertEqual(pick, "Q2_K")
        self.assertIn("very slow", note)

    def test_fit_words(self):
        b = (8e9, 20e9, "the 6 GB GPU")
        self.assertEqual([E.fit_word(x, b) for x in (7e9, 15e9, 30e9)],
                         ["fits", "runs partly on the CPU (slower)", "too big for the 6 GB GPU"])

    @unittest.skipIf(os.name == "nt", "os.sysconf is POSIX")
    def test_memory_that_cannot_be_read_limits_nothing(self):
        with mock.patch.object(E, "gpu", return_value=("", 0)), mock.patch("os.sysconf", side_effect=ValueError):
            self.assertEqual(E.fit_budget(), (float("inf"), float("inf"), ""))
        with mock.patch.object(E, "gpu", return_value=("amd", 8 * 2 ** 30)), \
                mock.patch("os.sysconf", side_effect=lambda k: {"SC_PAGE_SIZE": 4096, "SC_PHYS_PAGES": 2 ** 23}[k]):
            well, at_all, what = E.fit_budget()
        self.assertEqual((well, at_all, what), (10 * 2 ** 30, 24 * 2 ** 30, "the 8 GB GPU"))


class FromHuggingFace(Store):
    TREE = [{"type": "file", "path": "m.Q4_K_M.gguf", "size": 10, "lfs": {"oid": "a" * 64}},
            {"type": "file", "path": "m.Q8_0.gguf", "size": 20, "lfs": {"oid": "b" * 64}},
            {"type": "file", "path": "big.Q6_K-00001-of-00002.gguf", "size": 5, "lfs": {"oid": "c" * 64}},
            {"type": "file", "path": "big.Q6_K-00002-of-00002.gguf", "size": 6, "lfs": {"oid": "d" * 64}},
            {"type": "file", "path": "mmproj-m-f16.gguf", "size": 3, "lfs": {"oid": "e" * 64}},
            {"type": "file", "path": "README.md", "size": 1}]

    def pull(self, spec, tree=None, **kw):
        got = []

        def fetch(url, dest, size=0, sha256=None, progress=None, label=""):
            got.append(url.rsplit("/", 1)[-1])
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with open(dest, "wb") as f:
                f.write(gguf_bytes())
            return sha256
        with mock.patch.object(E, "_json", return_value=tree or self.TREE), mock.patch.object(E, "fetch", fetch):
            return E.pull(spec, **kw), got

    def test_specs(self):
        self.assertEqual(E.parse_hf("https://huggingface.co/o/r-GGUF/tree/main:q5_k_m"), ("o/r-GGUF", "Q5_K_M", None))
        self.assertEqual(E.parse_hf("hf.co/o/r"), ("o/r", None, None))
        self.assertEqual(E.parse_hf("https://huggingface.co/o/r/resolve/main/sub/x.gguf?download=true"),
                         ("o/r", None, "sub/x.gguf"))
        with self.assertRaises(E.EngineError):
            E.parse_hf("hf.co/just-one-part")

    def test_the_asked_quant_is_fetched_with_the_projector_and_named_like_ollama_names_it(self):
        m, got = self.pull("https://huggingface.co/o/r:Q8_0")
        self.assertEqual(got, ["m.Q8_0.gguf", "mmproj-m-f16.gguf"])
        self.assertEqual((m["name"], m["model"], m["mmproj"]),
                         ("hf.co/o/r:Q8_0", os.path.join("blobs", "sha256-" + "b" * 64),
                          os.path.join("blobs", "sha256-" + "e" * 64)))
        self.assertIn("vision", m["info"]["capabilities"])

    def test_no_quant_asked_takes_q4_k_m_and_a_bare_owner_repo_is_hugging_face(self):
        m, got = self.pull("o/r")
        self.assertEqual((got[0], m["name"]), ("m.Q4_K_M.gguf", "hf.co/o/r:Q4_K_M"))

    def test_no_quant_asked_on_a_small_computer_takes_one_that_fits_and_says_so(self):
        said = []
        tree = [dict(r, size=r["size"] * 10 ** 9) for r in self.TREE[:2]]    # Q4_K_M 10 GB, Q8_0 20 GB
        tree.append({"type": "file", "path": "m.Q3_K_M.gguf", "size": 7 * 10 ** 9, "lfs": {"oid": "f" * 64}})
        with mock.patch.object(E, "fit_budget", return_value=(8e9, 9e9, "the 6 GB GPU")):
            m, got = self.pull("o/r", tree=tree, progress=said.append)
        self.assertEqual((got, m["name"]), (["m.Q3_K_M.gguf"], "hf.co/o/r:Q3_K_M"))
        self.assertTrue(any("too big for the 6 GB GPU" in str(r.get("status")) for r in said))

    def test_a_missing_quant_names_the_ones_there_are(self):
        with self.assertRaises(E.EngineError) as c:
            self.pull("o/r:Q2_K")
        self.assertIn("Q4_K_M, Q6_K, Q8_0", str(c.exception))

    def test_a_split_model_keeps_every_part_together_under_its_own_names(self):
        m, got = self.pull("o/r:Q6_K", tree=[r for r in self.TREE if "mmproj" not in r["path"]])
        self.assertEqual(got, ["big.Q6_K-00001-of-00002.gguf", "big.Q6_K-00002-of-00002.gguf"])
        d = os.path.dirname(E.blob_path(m["model"]))
        self.assertEqual(sorted(os.listdir(d)), got)
        self.assertEqual(m["size"], 2 * len(gguf_bytes()))
        E.delete(m["name"])
        self.assertFalse(os.path.exists(d))

    def test_weights_already_in_the_store_are_not_downloaded_again(self):
        tree = [dict(self.TREE[0], size=len(gguf_bytes()))]
        self.pull("o/r:Q4_K_M", tree=tree)
        _m, got = self.pull("o/r:Q4_K_M", tree=tree, name="again")
        self.assertEqual(got, [])

    def test_a_stored_copy_of_the_wrong_size_is_fetched_again_not_trusted(self):
        os.makedirs(E.BLOBS)
        blob = os.path.join(E.BLOBS, "sha256-" + "a" * 64)
        with open(blob, "wb") as f:
            f.write(b"cut short")
        whole = gguf_bytes()
        tree = [dict(self.TREE[0], size=len(whole))]
        m, got = self.pull("o/r:Q4_K_M", tree=tree)
        self.assertEqual(got, ["m.Q4_K_M.gguf"])                       # it was downloaded again
        self.assertEqual(os.path.getsize(blob), len(whole))
        self.assertIn("thinking", m["info"]["capabilities"])           # and read from the whole file
        _m, got = self.pull("o/r:Q4_K_M", tree=tree, name="again")
        self.assertEqual(got, [])                                      # the whole copy is trusted

    def test_a_finished_download_left_beside_a_stored_file_is_cleared_away(self):
        os.makedirs(E.BLOBS)
        for name in ("sha256-" + "e" * 64, "incoming-mm-" + "e" * 24):
            with open(os.path.join(E.BLOBS, name), "wb") as f:
                f.write(b"mm!")
        self.pull("o/r:Q8_0")
        self.assertEqual([f for f in os.listdir(E.BLOBS) if f.startswith("incoming")], [])

    def test_a_registry_entry_with_no_checksum_is_an_error_in_words_not_a_crash(self):
        man = {"layers": [{"mediaType": "application/vnd.ollama.image.model", "digest": "sha256:", "size": 5}]}
        with mock.patch.object(E, "_json", return_value=man), \
                mock.patch.object(E, "fetch", side_effect=E.EngineError("download failed: HTTP 404 for x", 502)):
            with self.assertRaises(E.EngineError) as c:
                E.pull("somemodel:1b")
        self.assertEqual(c.exception.status, 502)

    def test_a_library_name_comes_from_the_publishers_gguf_repo_under_the_name_asked_for(self):
        urls = []
        with mock.patch.object(E, "_json", side_effect=lambda u, *a, **k: urls.append(u) or self.TREE[:1]), \
                mock.patch.object(E, "fetch", side_effect=lambda url, dest, *a, **k: (
                    os.makedirs(os.path.dirname(dest), exist_ok=True), open(dest, "wb").write(gguf_bytes()),
                    "a" * 64)[-1]):
            m = E.pull("qwen3:8b")
        self.assertEqual(m["name"], "qwen3:8b")
        self.assertIn("huggingface.co/api/models/Qwen/Qwen3-8B-GGUF/", urls[0])


class _Files(http.server.BaseHTTPRequestHandler):
    data, ranges, ignore_range = b"", [], False

    def log_message(self, *a):
        pass

    def do_GET(self):
        rng = self.headers.get("Range")
        type(self).ranges.append(rng)
        start = int(rng.split("=")[1].rstrip("-")) if rng and not self.ignore_range else 0
        body = self.data[start:]
        self.send_response(206 if start else 200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class Downloading(Store):
    def setUp(self):
        super().setUp()
        _Files.data, _Files.ranges, _Files.ignore_range = os.urandom(300000), [], False
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Files)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.srv.shutdown)
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}/f.gguf"
        self.sha = hashlib.sha256(_Files.data).hexdigest()

    def test_a_partial_file_is_resumed_and_the_whole_is_verified(self):
        dest = os.path.join(self.tmp, "f")
        with open(dest + ".part", "wb") as f:
            f.write(_Files.data[:100000])
        self.assertEqual(E.fetch(self.url, dest, len(_Files.data), self.sha), self.sha)
        self.assertEqual(_Files.ranges, ["bytes=100000-"])
        self.assertEqual(open(dest, "rb").read(), _Files.data)

    def test_a_server_that_ignores_the_range_starts_over_instead_of_corrupting_the_file(self):
        _Files.ignore_range = True
        dest = os.path.join(self.tmp, "f")
        with open(dest + ".part", "wb") as f:
            f.write(b"x" * 1000)
        E.fetch(self.url, dest, len(_Files.data), self.sha)
        self.assertEqual(open(dest, "rb").read(), _Files.data)

    def test_a_wrong_checksum_is_refused_and_nothing_is_kept(self):
        dest = os.path.join(self.tmp, "f")
        with self.assertRaises(E.EngineError) as c:
            E.fetch(self.url, dest, len(_Files.data), "0" * 64)
        self.assertIn("checksum mismatch", str(c.exception))
        self.assertEqual([f for f in os.listdir(self.tmp) if f.startswith("f")], [])

    def test_a_download_the_disk_cannot_hold_is_refused_before_it_starts(self):
        usage = shutil._ntuple_diskusage(100 << 30, 99 << 30, 1 << 29)      # half a GB free
        with mock.patch("shutil.disk_usage", return_value=usage):
            with self.assertRaises(E.EngineError) as c:
                E.fetch(self.url, os.path.join(self.tmp, "f"), 5 << 30, None, label="big.gguf")
        self.assertEqual(c.exception.status, 507)
        self.assertIn("not enough disk space for big.gguf", str(c.exception))
        self.assertEqual(_Files.ranges, [])                                 # nothing was asked of the server

    def test_two_downloads_never_write_one_file_and_a_finished_one_frees_it(self):
        dest = os.path.join(self.tmp, "f")
        with E._one_download(dest + ".part"):
            with self.assertRaises(E.EngineError) as c:
                E.fetch(self.url, dest, len(_Files.data), self.sha)
            self.assertEqual(c.exception.status, 409)
            self.assertIn("f is already being downloaded", str(c.exception))
            # the refused one must not have unlocked the file for a third
            with self.assertRaises(E.EngineError):
                E.fetch(self.url, dest, len(_Files.data), self.sha)
        self.assertEqual(E.fetch(self.url, dest, len(_Files.data), self.sha), self.sha)
        self.assertFalse(os.path.exists(dest + ".part.lock"))

    def test_a_caller_that_went_away_stops_the_download_and_the_partial_file_stays_for_next_time(self):
        _Files.data = os.urandom(3 << 20)
        dest, calls = os.path.join(self.tmp, "f"), []

        def progress(row):
            calls.append(row)
            raise E.Cancelled("the caller went away", 499)
        with self.assertRaises(E.Cancelled):
            E.fetch(self.url, dest, len(_Files.data), None, progress)
        self.assertEqual(len(calls), 1)
        self.assertFalse(os.path.exists(dest))
        self.assertTrue(0 < os.path.getsize(dest + ".part") < len(_Files.data))
        self.assertEqual(E.fetch(self.url, dest, len(_Files.data), hashlib.sha256(_Files.data).hexdigest()),
                         hashlib.sha256(_Files.data).hexdigest())           # and the next pull resumes it

    def test_a_gguf_url_is_pulled(self):
        _Files.data = gguf_bytes()
        m = E.pull(self.url)
        self.assertEqual(m["name"], "f")
        self.assertEqual(m["blob"], hashlib.sha256(_Files.data).hexdigest())

    def test_a_url_that_served_a_web_page_can_be_pulled_again_when_it_is_fixed(self):
        _Files.data = b"<html>not a model</html>"
        with self.assertRaises(E.EngineError) as c:
            E.pull(self.url)
        self.assertIn("not a GGUF", str(c.exception))
        _Files.data = gguf_bytes()
        _Files.ranges.clear()
        m = E.pull(self.url)
        self.assertEqual(m["name"], "f")
        self.assertEqual(_Files.ranges, [None])      # back to the server; the bad file was not reused

    def test_the_token_never_follows_a_redirect_to_another_host(self):
        req = urllib.request.Request("https://huggingface.co/o/r/resolve/main/x.gguf",
                                     headers={"Authorization": "Bearer hf_secret", "User-Agent": "t"})
        r = E._Redirect()
        away = r.redirect_request(req, None, 302, "Found", {}, "https://cdn.example.net/x?sig=1")
        same = r.redirect_request(req, None, 302, "Found", {}, "https://huggingface.co/other")
        self.assertNotIn("authorization", {k.lower() for k in away.headers})
        self.assertIn("authorization", {k.lower() for k in same.headers})

    def test_only_hugging_face_is_sent_the_token(self):
        with mock.patch.object(E, "hf_token", return_value="hf_secret"):
            self.assertIn("Authorization", E._headers("https://huggingface.co/api/models/o/r"))
            self.assertNotIn("Authorization", E._headers("https://example.com/x.gguf"))
            self.assertNotIn("Authorization", E._headers("https://registry.ollama.ai/v2/library/x/manifests/y"))


def _builds_run(test):
    """The fake builds of these tests are not programs: their test run before an install is taken as passed."""
    p = mock.patch.object(E, "_runs", lambda exe, why=False: "" if why else True)
    p.start()
    test.addCleanup(p.stop)


class InstallingLlamaCpp(Store):
    def setUp(self):
        super().setUp()
        _builds_run(self)

    def release(self, members):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as t:
            for name, data in members:
                ti = tarfile.TarInfo(name)
                ti.size, ti.mode = len(data), 0o755
                t.addfile(ti, io.BytesIO(data))
        return buf.getvalue()

    def install(self, members, **kw):
        arc = self.release(members)
        rel = [{"tag_name": "b9", "assets": [
            {"name": "llama-b9-bin-ubuntu-x64.tar.gz", "browser_download_url": "https://x/cpu", "size": 1},
            {"name": "llama-b9-bin-ubuntu-vulkan-x64.tar.gz", "browser_download_url": "https://x/vk",
             "size": len(arc), "digest": "sha256:" + hashlib.sha256(arc).hexdigest()}]}]
        seen = {}

        def fetch(url, dest, size=0, sha256=None, progress=None, label=""):
            seen.update(url=url, sha=sha256)
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with open(dest, "wb") as f:
                f.write(arc)
        with mock.patch.object(E, "_json", return_value=rel), mock.patch.object(E, "fetch", fetch), \
                mock.patch.object(E, "pick_variant", return_value="ubuntu-vulkan-x64"), \
                mock.patch.object(E, "_exe", return_value="llama-server"), mock.patch.dict(os.environ):
            os.environ.pop("GNOC_LLAMA_SERVER", None)
            return E.install(**kw), seen

    def test_the_build_for_this_machine_is_fetched_with_its_published_checksum(self):
        got, seen = self.install([("llama-b9/llama-server", b"#!/bin/sh\n"), ("llama-b9/libllama.so", b"x")])
        self.assertEqual(seen["url"], "https://x/vk")
        self.assertEqual(len(seen["sha"]), 64)
        self.assertEqual((got["tag"], got["variant"]), ("b9", "ubuntu-vulkan-x64"))
        self.assertTrue(os.access(got["server"], os.X_OK))
        with mock.patch.dict(os.environ):
            os.environ.pop("GNOC_LLAMA_SERVER", None)
            self.assertEqual(E.server_path(), got["server"])

    def test_update_installs_a_newer_build_removes_the_old_one_and_is_quiet_when_current(self):
        got, _seen = self.install([("llama-b9/llama-server", b"#!/bin/sh\n")])
        old = os.path.dirname(os.path.dirname(got["server"]))
        newer = [{"tag_name": "b10", "assets": [{"name": "llama-b10-bin-ubuntu-vulkan-x64.tar.gz"}]},
                 {"tag_name": "b9", "assets": [{"name": "llama-b9-bin-ubuntu-vulkan-x64.tar.gz"}]}]

        def install(variant, tag, progress=None):
            d = os.path.join(E.HOME, "llama.cpp", f"{tag}-{variant}", f"llama-{tag}")
            os.makedirs(d)
            E._write_json(os.path.join(E.HOME, "current.json"), {"server": os.path.join(d, "llama-server"),
                                                                "tag": tag, "variant": variant})
            open(os.path.join(d, "llama-server"), "w").close()
            return {"server": os.path.join(d, "llama-server"), "tag": tag, "variant": variant}
        with mock.patch.object(E, "_json", return_value=newer), mock.patch.object(E, "install", install), \
                mock.patch.dict(os.environ):
            os.environ.pop("GNOC_LLAMA_SERVER", None)
            self.assertEqual(E.update(), {"tag": "b10", "was": "b9", "changed": True})
            # the build before stays, to go back to with no download; the one before that goes
            self.assertTrue(os.path.exists(old))
            self.assertEqual(E.update(), {"tag": "b10", "was": "b10", "changed": False})
        newest = [{"tag_name": "b11", "assets": [{"name": "llama-b11-bin-ubuntu-vulkan-x64.tar.gz"}]}]
        with mock.patch.object(E, "_json", return_value=newest), mock.patch.object(E, "install", install), \
                mock.patch.dict(os.environ):
            os.environ.pop("GNOC_LLAMA_SERVER", None)
            self.assertEqual(E.update(), {"tag": "b11", "was": "b10", "changed": True})
            self.assertFalse(os.path.exists(old))
            self.assertEqual(sorted(os.listdir(os.path.join(E.HOME, "llama.cpp"))),
                             ["b10-ubuntu-vulkan-x64", "b11-ubuntu-vulkan-x64"])

    def test_android_keeps_its_android_build_name(self):
        rel = {"tag_name": "b1", "assets": [
            {"name": "llama-b1-bin-android-arm64.tar.gz", "browser_download_url": "u1", "size": 1}]}
        fetched = []

        def fetch(url, arc, size, sha, progress, label):
            fetched.append(url)
            os.makedirs(os.path.dirname(arc), exist_ok=True)
            open(arc, "w").close()

        def unpack(arc, dest, label):
            os.makedirs(dest, exist_ok=True)
            open(os.path.join(dest, "llama-server"), "w").close()

        with mock.patch.object(E, "_releases", return_value=[rel]), \
                mock.patch.object(E, "fetch", side_effect=fetch), \
                mock.patch.object(E, "_unpack", side_effect=unpack), \
                mock.patch.object(E, "pick_variant", return_value="android-arm64"), \
                mock.patch.object(E, "_exe", return_value="llama-server"), mock.patch.dict(os.environ):
            os.environ.pop("GNOC_LLAMA_SERVER", None)
            got = E.install()
        self.assertEqual(got["variant"], "android-arm64")
        self.assertEqual(fetched, ["u1"])

    def test_update_does_not_downgrade_a_newer_build_already_installed(self):
        got, _seen = self.install([("llama-b9/llama-server", b"#!/bin/sh\n")])
        info = E.build_info()
        info["tag"] = "b11"
        E._write_json(os.path.join(E.HOME, "current.json"), info)
        older = [{"tag_name": "b10", "assets": [{"name": "llama-b10-bin-ubuntu-vulkan-x64.tar.gz"}]}]
        with mock.patch.object(E, "_json", return_value=older), \
                mock.patch.object(E, "install", side_effect=AssertionError("downgraded")), \
                mock.patch.dict(os.environ):
            os.environ.pop("GNOC_LLAMA_SERVER", None)
            self.assertEqual(E.update(), {"tag": "b11", "was": "b11", "changed": False})
        self.assertTrue(os.path.isfile(got["server"]))

    def test_an_unknown_variant_lists_the_real_ones(self):
        with self.assertRaises(E.EngineError) as c:
            self.install([("llama-server", b"")], variant="ubuntu-quantum-x64")
        self.assertIn("ubuntu-vulkan-x64", str(c.exception))

    def test_an_archive_that_writes_outside_its_directory_is_refused(self):
        with self.assertRaises(Exception):
            self.install([("../../escaped", b"x"), ("llama-server", b"")])
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "home", "escaped")))
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "escaped")))


class Translating(unittest.TestCase):
    def test_an_ollama_chat_becomes_a_llama_server_chat(self):
        body = {"messages": [
            {"role": "user", "content": "look", "images": ["QUJD"]},
            {"role": "assistant", "content": "", "tool_calls": [{"function": {"name": "f", "arguments": {"a": 1}}}]},
            {"role": "tool", "tool_name": "f", "content": "done"}],
            "options": {"num_ctx": 4096, "temperature": 0.3, "num_predict": 64, "top_k": 20},
            "format": {"type": "object"}, "think": False, "tools": [{"type": "function"}], "keep_alive": "30m"}
        r = E.to_openai(body, {"params": {"temperature": 0.9, "repeat_penalty": 1.1}})
        self.assertEqual(r["messages"][0]["content"][1]["image_url"]["url"], "data:image/jpeg;base64,QUJD")
        call = r["messages"][1]["tool_calls"][0]
        self.assertEqual((call["type"], call["function"]["arguments"]), ("function", '{"a": 1}'))
        self.assertEqual(r["messages"][2]["tool_call_id"], call["id"])       # the answer names the call it answers
        self.assertEqual((r["temperature"], r["repeat_penalty"], r["max_tokens"], r["top_k"]), (0.3, 1.1, 64, 20))
        self.assertEqual(r["response_format"]["json_schema"]["schema"], {"type": "object"})
        self.assertEqual(r["chat_template_kwargs"], {"enable_thinking": False})
        self.assertNotIn("num_ctx", r)

    def test_json_format_and_a_reasoning_depth(self):
        r = E.to_openai({"messages": [], "format": "json", "think": "high"}, {})
        self.assertEqual(r["response_format"], {"type": "json_object"})
        self.assertEqual(r["chat_template_kwargs"]["reasoning_effort"], "high")

    def test_an_embedding_model_is_told_from_a_chat_model_by_its_file(self):
        tmp = tempfile.mkdtemp(prefix="gnoc-engine-test-")
        self.addCleanup(shutil.rmtree, tmp, True)
        p = os.path.join(tmp, "e.gguf")
        with open(p, "wb") as f:
            f.write(gguf_bytes(arch="nomic-bert", template="", pooling=1))
        self.assertEqual(E.describe(p)["capabilities"], ["embedding"])
        with open(p, "wb") as f:      # a chat model that also names a pooling type is still a chat model
            f.write(gguf_bytes(pooling=1))
        self.assertIn("completion", E.describe(p)["capabilities"])
        with open(p, "wb") as f:      # a reranker (rank pooling) is neither of those
            f.write(gguf_bytes(arch="xlm-roberta", template="", pooling=4))
        self.assertEqual(E.describe(p)["capabilities"], ["rerank"])

    def test_keep_alive(self):
        self.assertEqual([E.keep_alive_secs(v) for v in ("30m", "1h30m", 0, "0", -1, "45s", 12.5)],
                         [1800, 5400, 0, 0, -1, 45, 12.5])


class ListensWithoutAskingDns(unittest.TestCase):
    def test_the_engine_and_the_gui_listen_without_a_reverse_lookup(self):
        # HTTPServer looks up its own address with getfqdn() before listen(): on a Mac whose resolver does not
        # answer for 127.0.0.1 the port stayed shut ~30 s
        import socket
        import gnoc_gui
        with mock.patch.object(socket, "getfqdn", side_effect=AssertionError("reverse DNS asked")):
            for cls, handler in ((E._Server, E.Handler), (gnoc_gui._Server, None)):
                srv = cls(("127.0.0.1", 0), handler)
                try:
                    self.assertEqual(srv.server_name, "127.0.0.1")
                    socket.create_connection(srv.server_address, timeout=2).close()
                finally:
                    srv.server_close()


class ApiCase(Store):
    """The engine's HTTP server over a stand-in llama-server, with two stored models."""

    def setUp(self):
        super().setUp()
        fake = os.path.join(self.tmp, "llama-server")
        with open(fake, "w") as f:
            f.write(FAKE_SERVER)
        os.chmod(fake, os.stat(fake).st_mode | stat.S_IEXEC)
        self.log = os.path.join(self.tmp, "fake.log")
        env = mock.patch.dict(os.environ, {"GNOC_LLAMA_SERVER": fake, "FAKE_LOG": self.log, "GNOC_ENGINE_ARGS": ""})
        env.start()
        self.addCleanup(env.stop)
        E.pull(self.gguf(), name="base", params={"num_ctx": 8192})
        E.create("other", "base", {"num_ctx": 2048})
        self.srv = E._Server(("127.0.0.1", 0), E.Handler)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)
        self.at = f"127.0.0.1:{self.srv.server_address[1]}"

    def call(self, path, body=None, method=None, headers=None):
        req = urllib.request.Request(f"http://{self.at}{path}", json.dumps(body).encode() if body is not None else None,
                                     dict({"Content-Type": "application/json"}, **(headers or {})), method=method)
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return r.status, [json.loads(ln) for ln in r.read().splitlines() if ln.strip()]
        except urllib.error.HTTPError as e:
            with e:
                return e.code, [json.loads(e.read() or b"{}")]

    def sent(self):
        with open(self.log) as f:
            return [json.loads(ln) for ln in f]

    def chat(self, **kw):
        return self.call("/api/chat", dict({"model": "base", "messages": [{"role": "user", "content": "hi"}]}, **kw))


@unittest.skipIf(os.name == "nt", "the stand-in llama-server is a #! script")
class TheApi(ApiCase):
    def test_messages_that_are_not_a_list_of_messages_are_a_400(self):
        for bad in ("hi", ["hi"], {"role": "user"}):
            st, rows = self.chat(messages=bad)
            self.assertEqual(st, 400, bad)
            self.assertIn("messages must be a list", json.dumps(rows))

    def test_a_streamed_chat_has_ollamas_shape(self):
        st, rows = self.chat(options={"num_ctx": 4096})
        self.assertEqual(st, 200)
        self.assertEqual("".join(r["message"].get("thinking", "") for r in rows), "let me think")
        self.assertEqual("".join(r["message"]["content"] for r in rows), "hello")
        end = rows[-1]
        self.assertEqual((end["done"], end["done_reason"], end["prompt_eval_count"], end["eval_count"],
                          end["eval_duration"], end["model"]), (True, "stop", 11, 3, 7000000, "base:latest"))
        self.assertTrue(all(r["done"] is False for r in rows[:-1]))

    def test_think_false_keeps_reasoning_out_and_turns_it_off_in_the_template(self):
        _st, rows = self.chat(think=False)
        self.assertFalse(any(r["message"].get("thinking") for r in rows))
        self.assertEqual(self.sent()[-1]["body"]["chat_template_kwargs"], {"enable_thinking": False})

    def test_tool_call_fragments_arrive_as_one_call_with_parsed_arguments(self):
        st, rows = self.chat(stream=False, tools=[{"type": "function", "function": {"name": "read_file"}}])
        self.assertEqual((st, len(rows)), (200, 1))
        call = rows[0]["message"]["tool_calls"][0]
        self.assertEqual((call["function"]["name"], call["function"]["arguments"], call["id"]),
                         ("read_file", {"path": "/etc/hostname"}, "c1"))
        self.assertEqual(rows[0]["message"]["thinking"], "let me think")

    def test_a_prompt_over_the_window_is_a_400_carrying_what_gnoc_reads(self):
        st, rows = self.call("/api/chat", {"model": "base", "messages": [{"role": "user", "content": "OVERFLOW"}]})
        self.assertEqual(st, 400)
        self.assertIn("exceed_context_size", rows[0]["error"])
        self.assertEqual(re.search(r"n_prompt_tokens[^0-9]*(\d+)", rows[0]["error"]).group(1), "20378")

    def test_an_unknown_model_is_a_404(self):
        st, rows = self.call("/api/chat", {"model": "nope", "messages": [{"role": "user", "content": "x"}]})
        self.assertEqual((st, rows[0]["error"]), (404, "model 'nope' not found"))

    def test_the_window_is_the_requests_then_the_models_and_a_different_one_reloads(self):
        self.chat()
        self.assertEqual(self.sent()[-1]["ctx"], 8192)                # the model's own num_ctx
        self.chat()
        self.assertEqual(len({tuple(s["argv"]) for s in self.sent()}), 1)   # same runner, not reloaded
        self.chat(options={"num_ctx": 16384})
        self.assertEqual(self.sent()[-1]["ctx"], 16384)
        self.chat()                                                   # no window asked: the loaded one is kept
        self.assertEqual(self.sent()[-1]["ctx"], 16384)
        _st, ps = self.call("/api/ps")
        m = ps[0]["models"][0]
        self.assertEqual((m["name"], m["context_length"]), ("base:latest", 16384))
        self.assertEqual(m["size_vram"], int(m["size"] * 3 / 4))      # from the layer split the runner logged

    def test_a_window_is_never_asked_beyond_what_the_model_was_trained_for(self):
        self.chat(options={"num_ctx": 999999})
        self.assertEqual(self.sent()[-1]["ctx"], 32768)

    def test_one_model_is_loaded_at_a_time_and_the_idle_one_makes_room(self):
        self.chat()
        self.call("/api/chat", {"model": "other", "messages": [{"role": "user", "content": "hi"}]})
        self.assertEqual(self.sent()[-1]["ctx"], 2048)
        _st, ps = self.call("/api/ps")
        self.assertEqual([m["name"] for m in ps[0]["models"]], ["other:latest"])

    def test_keep_alive_zero_with_no_prompt_unloads_and_an_empty_prompt_loads(self):
        st, rows = self.call("/api/generate", {"model": "base", "prompt": "", "keep_alive": "30m"})
        self.assertEqual((st, rows[0]["done_reason"]), (200, "load"))
        self.assertEqual(len(self.call("/api/ps")[1][0]["models"]), 1)
        st, rows = self.call("/api/generate", {"model": "base", "keep_alive": 0})
        self.assertEqual((st, rows[0]["done_reason"]), (200, "unload"))
        self.assertEqual(self.call("/api/ps")[1][0]["models"], [])

    def test_a_chat_with_keep_alive_zero_answers_and_then_unloads(self):
        _st, rows = self.chat(keep_alive=0)
        self.assertEqual("".join(r["message"]["content"] for r in rows), "hello")
        self.assertEqual(self.call("/api/ps")[1][0]["models"], [])

    def test_an_idle_runner_is_reaped_when_its_keep_alive_ends(self):
        """The reaper frees a model whose client died without sending keep_alive 0 (the server's
        own guarantee; the chat's close-time unload is a second, faster path)."""
        self.call("/api/generate", {"model": "base", "prompt": "", "keep_alive": "30m"})
        self.assertEqual(len(self.call("/api/ps")[1][0]["models"]), 1)
        runner = E.POOL.ps()[0]
        runner.expires = time.time() - 0.001
        E.POOL.reap()
        self.assertEqual(self.call("/api/ps")[1][0]["models"], [])
        E.POOL.settle()             # it exits in the background, the pool lock not held for it
        self.assertFalse(runner.alive())

    def vision(self, name="eyes"):
        """A model with a vision projector beside it, as a Hugging Face pull stores one."""
        base = E.need("base")
        mm = os.path.join("blobs", "sha256-" + "c" * 64)
        with open(E.blob_path(mm), "wb") as f:
            f.write(gguf_bytes(arch="clip", gtype="mmproj"))
        return E._save(name, base["model"], mm, source="hf.co/o/r:Q4_K_M", digest="c" * 64)

    def test_generate_with_an_image_answers_in_response(self):
        self.vision()
        st, rows = self.call("/api/generate", {"model": "eyes", "prompt": "what is this", "images": ["QUJD"],
                                               "stream": False})
        self.assertEqual((st, rows[0]["response"], rows[0]["done"]), (200, "hello", True))
        self.assertEqual(self.sent()[-1]["body"]["messages"][-1]["content"][1]["type"], "image_url")

    def test_an_image_to_a_model_with_no_vision_part_is_a_plain_refusal_20261219(self):
        """llama-server's own answer was a raw 500 JSON ("image input is not supported - hint: ... mmproj")."""
        for path, body in (("/api/generate", {"prompt": "what is this", "images": ["QUJD"]}),
                           ("/api/chat", {"messages": [{"role": "user", "content": "this?", "images": ["QUJD"]}]})):
            st, rows = self.call(path, dict(body, model="base", stream=False))
            self.assertEqual(st, 400)
            self.assertIn("does not read images", rows[0]["error"])

    def test_create_show_tags_delete_over_http(self):
        st, rows = self.call("/api/create", {"model": "third", "from": "base", "parameters": {"num_ctx": 4096}})
        self.assertEqual((st, rows[-1]), (200, {"status": "success"}))
        self.assertEqual(self.call("/api/show", {"model": "third"})[1][0]["capabilities"],
                         ["completion", "tools", "thinking"])
        self.assertIn("third:latest", [m["name"] for m in self.call("/api/tags")[1][0]["models"]])
        self.assertEqual(self.call("/api/delete", {"model": "third"}, method="DELETE")[0], 200)
        self.assertEqual(self.call("/api/delete", {"model": "third"}, method="DELETE")[0], 404)
        self.assertEqual(E.who(self.at), "gnoc")

    def test_pull_over_http_reports_progress_then_success_or_the_error(self):
        st, rows = self.call("/api/pull", {"model": self.gguf("second.gguf")})
        self.assertEqual((st, rows[-1]), (200, {"status": "success"}))
        self.assertIsNotNone(E.get("second"))
        st, rows = self.call("/api/pull", {"model": os.path.join(self.tmp, "missing.gguf")})
        self.assertIn("no such file", rows[-1]["error"])
        with self.assertRaises(E.EngineError) as c:
            E.remote_pull(self.at, os.path.join(self.tmp, "missing.gguf"), show=False)
        self.assertIn("no such file", str(c.exception))

    def test_the_openai_endpoints_pass_through_to_the_runner(self):
        st, rows = self.call("/v1/chat/completions", {"model": "base", "messages": [{"role": "user", "content": "x"}]})
        self.assertEqual((st, rows[0]["choices"][0]["message"]["content"]), (200, "plain"))
        self.assertEqual(self.sent()[-1]["path"], "/v1/chat/completions")
        self.assertEqual(self.call("/v1/models")[1][0]["data"][0]["id"], "base:latest")

    def test_the_openai_endpoints_work_with_a_trailing_slash(self):
        st, _rows = self.call("/v1/chat/completions/",
                              {"model": "base", "messages": [{"role": "user", "content": "x"}]})
        self.assertEqual(st, 200)
        self.assertEqual(self.sent()[-1]["path"], "/v1/chat/completions")
        E.pull(self.gguf("emb.gguf", arch="nomic-bert", template="", pooling=1), name="emb")
        st, rows = self.call("/v1/embeddings/", {"model": "emb", "input": "hey"})
        self.assertEqual(st, 200)
        self.assertEqual(rows[0]["data"][0]["embedding"], [0.0, 3.0, 0.5])

    def test_a_web_page_cannot_drive_the_engine(self):
        st, _ = self.call("/api/delete", {"model": "base"}, method="DELETE", headers={"Origin": "https://evil.example"})
        self.assertEqual(st, 403)
        st, _ = self.call("/api/tags", headers={"Host": "rebound.evil.example:11434"})
        self.assertEqual(st, 403)
        self.assertIsNotNone(E.get("base"))
        self.assertEqual(self.call("/api/tags", headers={"Origin": "http://localhost:3000"})[0], 200)

    def test_an_embedding_model_gives_vectors_in_the_order_asked_and_does_not_chat(self):
        E.pull(self.gguf("emb.gguf", arch="nomic-bert", template="", pooling=1), name="emb")
        st, rows = self.call("/api/embed", {"model": "emb", "input": ["a", "bbb"]})
        self.assertEqual((st, rows[0]["embeddings"], rows[0]["prompt_eval_count"], rows[0]["model"]),
                         (200, [[0.0, 1.0, 0.5], [1.0, 3.0, 0.5]], 7, "emb:latest"))
        argv = self.sent()[-1]["argv"]
        self.assertIn("--embeddings", argv)
        self.assertNotIn("--pooling", argv)                # it carries its own
        self.assertEqual(self.call("/api/embed", {"model": "emb", "input": "one"})[1][0]["embeddings"],
                         [[0.0, 3.0, 0.5]])
        self.assertEqual(self.call("/api/embeddings", {"model": "emb", "prompt": "hey"})[1][0],
                         {"embedding": [0.0, 3.0, 0.5]})
        self.assertEqual(self.call("/v1/embeddings", {"model": "emb", "input": "hey"})[1][0]["usage"],
                         {"prompt_tokens": 7})
        for path, body in (("/api/chat", {"messages": [{"role": "user", "content": "hi"}]}),
                           ("/api/generate", {"prompt": "hi"}), ("/v1/chat/completions", {"messages": []})):
            st, rows = self.call(path, dict(body, model="emb"))
            self.assertEqual(st, 400, path)
            self.assertIn("is an embedding model", rows[0]["error"])
        self.assertEqual(self.call("/api/embed", {"model": "emb", "input": [1, 2]})[0], 400)

    def test_a_reranker_model_scores_passages_and_refuses_chat_and_vectors(self):
        E.pull(self.gguf("rr.gguf", arch="xlm-roberta", template="", pooling=4), name="rr")
        st, rows = self.call("/v1/rerank", {"model": "rr", "query": "sleep quality",
                                             "documents": ["creatine improves sleep quality", "soil bacteria",
                                                           "sleep and adults"], "top_n": 2,
                                             "return_documents": True})
        self.assertEqual(st, 200, rows)
        out = rows[0]
        self.assertEqual((out["object"], out["model"], [r["index"] for r in out["results"]],
                          out["usage"]["prompt_tokens"]), ("list", "rr:latest", [0, 2], 9))
        self.assertIn("creatine", out["results"][0]["document"]["text"])
        argv = self.sent()[-1]["argv"]
        self.assertIn("--reranking", argv)
        self.assertNotIn("--embeddings", argv)
        # TEI texts shape, an alias, and no model named: the only stored reranker is chosen
        st, rows = self.call("/v1/reranking", {"query": "sleep", "texts": ["a sleep study", "unrelated"]})
        self.assertEqual((st, rows[0]["results"][0]["index"], rows[0]["results"][0]["relevance_score"]),
                         (200, 0, 0.9))
        self.assertEqual(self.call("/api/rerank", {"model": "rr", "query": "x", "documents": ["a"]})[0], 200)
        # the reranker cannot chat or make vectors; a chat model cannot rank passages
        for path, body in (("/api/chat", {"messages": [{"role": "user", "content": "hi"}]}),
                           ("/api/generate", {"prompt": "hi"}), ("/api/embed", {"input": "x"}),
                           ("/v1/chat/completions", {"messages": []})):
            st, rows = self.call(path, dict(body, model="rr"))
            self.assertEqual(st, 400, path)
            self.assertIn("is a reranker model", rows[0]["error"])
        st, rows = self.call("/v1/rerank", {"model": "base", "query": "x", "documents": ["y"]})
        self.assertEqual(st, 400)
        self.assertIn("not a reranker", rows[0]["error"])
        for bad in ({"model": "rr", "query": "", "documents": ["a"]},
                    {"model": "rr", "query": "q", "documents": []},
                    {"model": "rr", "query": "q", "documents": [1]},
                    {"model": "rr", "query": "q", "documents": ["a"], "top_n": 0},
                    {"model": "rr", "query": "q", "documents": "a"}):
            st, _rows = self.call("/v1/rerank", bad)
            self.assertEqual(st, 400, bad)
        self.assertEqual(self.call("/v1/rerank", {"model": "nope", "query": "q", "documents": ["a"]})[0], 404)

    def test_rerank_answer_shapes_and_the_old_llama_cpp_command(self):
        man = {"name": "rr", "model": "r.gguf", "info": {"capabilities": ["rerank"]}}
        with mock.patch.object(E, "_runner_json", lambda r, path, body, timeout=600:
                               [{"index": 1, "score": 0.9}, {"index": 0, "score": 0.2}]):
            got, n = E.rerank(None, "q", ["a", "b"], man)
        self.assertEqual((got, n), ([{"index": 1, "relevance_score": 0.9},
                                     {"index": 0, "relevance_score": 0.2}], 0))
        with mock.patch.object(E, "_runner_json", lambda r, path, body, timeout=600:
                               {"scores": [0.1, 0.8], "documents": ["a", "b"]}):
            got, _ = E.rerank(None, "q", ["a", "b"], man, top_n=1)
        self.assertEqual(got, [{"index": 1, "relevance_score": 0.8}])
        with mock.patch.object(E, "_runner_json", lambda r, path, body, timeout=600: {"weird": 1}):
            with self.assertRaises(E.EngineError) as c:
                E.rerank(None, "q", ["a"], man)
        self.assertIn("unexpected rerank answer", str(c.exception))
        r = E.Runner(man, 4096, embed=True)
        with mock.patch.object(E, "server_supports", lambda exe, flag: flag == "--pooling"):
            cmd = r._command("/x/llama-server")
        self.assertIn("--embeddings", cmd)
        self.assertEqual(cmd[cmd.index("--pooling"):cmd.index("--pooling") + 2], ["--pooling", "rank"])

    def test_a_chat_model_reloads_once_to_give_vectors_and_then_does_both(self):
        self.chat()
        self.assertNotIn("--embeddings", self.sent()[-1]["argv"])
        st, rows = self.call("/api/embed", {"model": "base", "input": ["x"]})
        self.assertEqual((st, len(rows[0]["embeddings"])), (200, 1))
        argv = self.sent()[-1]["argv"]
        self.assertEqual(argv[argv.index("--embeddings"):argv.index("--embeddings") + 3],
                         ["--embeddings", "--pooling", "mean"])
        _st, rows = self.chat()                            # the same runner still chats: no reload back
        self.assertEqual("".join(r["message"]["content"] for r in rows), "hello")
        self.assertEqual(self.sent()[-1]["argv"], argv)

    def test_with_a_key_set_another_computer_must_send_it_and_this_one_need_not(self):
        with mock.patch.dict(os.environ, {"GNOC_ENGINE_KEY": "s3cret"}):
            self.assertEqual(self.call("/api/tags")[0], 200)                       # this computer: no key needed
            with mock.patch.object(E, "_is_local", return_value=False):            # as if from another computer
                st, rows = self.call("/api/tags")
                self.assertEqual(st, 401)
                self.assertIn("Authorization: Bearer", rows[0]["error"])
                self.assertEqual(self.call("/api/tags", headers={"Authorization": "Bearer wrong"})[0], 401)
                self.assertEqual(self.call("/api/tags", headers={"Authorization": "Bearer s3cret"})[0], 200)
                self.assertEqual(E.who(self.at), "gnoc")                           # the client helpers send it
        with mock.patch.object(E, "_is_local", return_value=False):
            self.assertEqual(self.call("/api/tags")[0], 200)                       # no key set: as before

    def test_a_pull_whose_caller_hangs_up_is_stopped(self):
        started, stopped = threading.Event(), threading.Event()

        def slow_pull(src, name, params, progress, local_ok):
            started.set()
            try:
                while True:
                    progress({"status": "pulling x", "total": 10, "completed": 1})
                    threading.Event().wait(0.05)
            except E.Cancelled:
                stopped.set()
                raise
        with mock.patch.object(E, "pull", slow_pull):
            host, port = self.at.split(":")
            import socket
            sk = socket.create_connection((host, int(port)))
            body = json.dumps({"model": "o/r"}).encode()
            sk.sendall(b"POST /api/pull HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n"
                       + f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
            self.assertTrue(started.wait(5))
            sk.recv(200)
            sk.close()                                      # the caller pressed Ctrl-C
            self.assertTrue(stopped.wait(10), "the pull kept running after its caller left")

    def test_a_llama_server_that_drops_the_connection_is_an_error_the_caller_can_read(self):
        self.chat()                                         # the model is loaded

        class Gone:
            def request(self, *a, **k):
                raise ConnectionResetError("reset by peer")

            def close(self):
                pass
        with mock.patch.object(E.Runner, "conn", lambda self, timeout=None: Gone()):
            for path, body in (("/api/chat", {"messages": [{"role": "user", "content": "hi"}], "stream": False}),
                               ("/api/embed", {"input": "x"}), ("/v1/chat/completions", {"messages": []})):
                if path == "/api/embed":
                    continue                                # it would reload first; covered by the two others
                st, rows = self.call(path, dict(body, model="base"))
                self.assertEqual(st, 502, path)
                self.assertIn("llama-server stopped answering for base:latest (ConnectionResetError)",
                              rows[0]["error"])
            st, rows = self.chat()                          # streamed: the error arrives as the stream's line
            self.assertIn("stopped answering", rows[-1]["error"])

    def test_a_llama_server_that_has_exited_is_not_started_even_if_its_port_answers(self):
        man = E.need("base")
        r = E.Runner(man, 4096)
        real = E.subprocess.Popen

        def exited(*a, **k):                # the process is gone before the first look at it
            proc = real(*a, **k)
            proc.wait()
            return proc
        with mock.patch.object(E.Runner, "_command", lambda self, exe: [sys.executable, "-c", "pass"]), \
                mock.patch.object(E.subprocess, "Popen", exited), \
                mock.patch.object(E.Runner, "_healthy", lambda self: True):     # something else answers its port
            with self.assertRaises(E.EngineError) as c:
                r.start()
        self.assertIn("llama-server exited while loading base", str(c.exception))

    def test_no_llama_cpp_is_said_in_words(self):
        with mock.patch.object(E, "server_path", return_value=None):
            st, rows = self.chat()
        self.assertEqual(st, 503)
        self.assertIn("gnoc engine install", rows[0]["error"])


@unittest.skipIf(os.name == "nt", "the stand-in llama-server is a #! script")
class TalkingInTheTerminal(ApiCase):
    def run_chat(self, *a, lines=()):
        out, feed = io.StringIO(), iter(lines)

        def ask(prompt):
            out.write(prompt)
            return next(feed)       # StopIteration never reaches here: the script ends with /bye
        host, port = self.at.split(":")
        with mock.patch.object(E, "start", return_value=("running", self.at)), \
                mock.patch.object(E, "addr", return_value=(host, int(port))):
            rc = E.run_chat(*a, ask=ask, out=out)
        return rc, out.getvalue()

    def test_one_question_prints_the_answer_without_the_reasoning(self):
        rc, text = self.run_chat("base", "hi")
        self.assertEqual(rc, 0)
        self.assertTrue(text.rstrip().endswith("hello"))
        self.assertNotIn("let me think", text)

    def test_a_conversation_carries_its_history_and_clear_drops_it(self):
        rc, _text = self.run_chat("base", lines=["one", "two", "/clear", "three", "/bye"])
        self.assertEqual(rc, 0)
        sent = [[m["content"] for m in s["body"]["messages"]] for s in self.sent()]
        self.assertEqual(sent, [["one"], ["one", "hello", "two"], ["three"]])

    def test_an_unknown_model_is_said_before_anything_is_started(self):
        with mock.patch.object(E, "start", side_effect=AssertionError("must not start")):
            with self.assertRaises(E.EngineError) as c:
                E.run_chat("nope", "hi")
        self.assertEqual(c.exception.status, 404)

    def test_a_model_in_ollamas_own_format_says_what_to_do(self):
        man = dict(E.need("base"), source="ollama:qwen2.5vl:7b", name="vl")
        self.assertIn("pull a GGUF build", E.Runner(man, 4096)._format_hint())
        self.assertEqual(E.Runner(dict(man, source="hf.co/o/r:Q4_K_M"), 4096)._format_hint(), "")


class TheStandaloneDownload(Store):
    def test_a_hint_is_respelled_once_however_many_layers_it_passes(self):
        for prog in ("gnoc-engine", "python3 -m gnoc engine"):
            with mock.patch.object(E, "PROG", prog):
                once = E._say("not installed yet: gnoc engine install")
                self.assertEqual(once, f"not installed yet: {prog} install")
                self.assertEqual(E._say(E._say(once)), once)

    def test_a_reply_that_is_not_json_is_the_servers_fault_and_the_callers_own_errors_stay_theirs(self):
        class Lines(io.BytesIO):
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False
        with mock.patch("urllib.request.urlopen", return_value=Lines(b'{"message": {"content": "hi"}}\n{not json\n')):
            with self.assertRaises(E.EngineError) as c:
                E._ask("127.0.0.1:1", "m", [], io.StringIO())
            self.assertEqual(c.exception.status, 502)
            self.assertIn("stopped answering", str(c.exception))
        closed = io.StringIO()
        closed.close()
        with mock.patch("urllib.request.urlopen", return_value=Lines(b'{"message": {"content": "hi"}}\n')):
            with self.assertRaises(ValueError):          # a closed terminal is not "the engine stopped answering"
                E._ask("127.0.0.1:1", "m", [], closed)

    def test_help_and_hints_name_the_command_the_user_types(self):
        with mock.patch.object(E, "PROG", "gnoc-engine"):
            self.assertIn("gnoc-engine pull <source>", E._say(E.__doc__))
            self.assertNotIn("gnoc engine install", E._say("llama.cpp is not installed yet: gnoc engine install"))
        self.assertIn("gnoc engine pull <source>", E._say(E.__doc__))

    def test_the_package_is_the_engine_its_readme_and_an_installer_stamped_with_the_version(self):
        try:
            import gnoc_release as R
        except ImportError:
            self.skipTest("the release builder is not part of a shipped copy")
        rel = os.path.join(self.tmp, "rel")
        os.makedirs(os.path.join(rel, "scripts"))
        for name, body in (("scripts/gnoc_engine.py", "print('engine')\n"), ("scripts/gnoc_update.py", "# signed\n"),
                           ("LICENSE", "MIT\n")):
            with open(os.path.join(rel, name), "w") as f:
                f.write(body)
        dist = os.path.join(self.tmp, "dist")
        os.makedirs(dist)
        with mock.patch.object(R, "REL", rel), mock.patch.object(R, "VERSION", "9.9.9"):
            built = R._engine_packages(dist)
        self.assertEqual(built, {"engine": "gnoc-engine-9.9.9.tar.gz", "engine_zip": "gnoc-engine-9.9.9.zip"})
        with tarfile.open(os.path.join(dist, built["engine"])) as t:
            names = sorted(t.getnames())
            self.assertEqual(names, ["gnoc-engine-9.9.9/" + n for n in
                                     ("LICENSE", "README.md", "VERSION", "gnoc_engine.py", "gnoc_update.py",
                                      "install.sh")])   # gnoc_update.py: the release key's checks, for self-update
            self.assertTrue(t.getmember("gnoc-engine-9.9.9/install.sh").mode & 0o100)
            readme = t.extractfile("gnoc-engine-9.9.9/README.md").read().decode()
        self.assertIn("Version 9.9.9.", readme)
        self.assertNotIn("@VERSION@", readme)
        import zipfile
        with zipfile.ZipFile(os.path.join(dist, built["engine_zip"])) as z:
            self.assertIn("gnoc-engine-9.9.9/gnoc-engine.cmd", z.namelist())
            self.assertNotIn("gnoc-engine-9.9.9/install.sh", z.namelist())
            self.assertIn(b">nul", z.read("gnoc-engine-9.9.9/gnoc-engine.cmd"))


class NvidiaRunsOnCuda(unittest.TestCase):
    """2026-11-23: an RTX 5060 under WSL got the Vulkan build, which ran on llvmpipe (the CPU): "hello" stalled."""

    def setUp(self):
        import gnoc_engine
        self.E = gnoc_engine
        self.tmp = tempfile.mkdtemp(prefix="gnoc-engine-cuda-")
        self.saved = self.E.HOME
        self.E.HOME = self.tmp
        _builds_run(self)

    def tearDown(self):
        self.E.HOME = self.saved
        shutil.rmtree(self.tmp, ignore_errors=True)

    @unittest.skipIf(os.name == "nt", "it plays a Linux machine, and Windows paths do not")
    def test_an_nvidia_card_on_linux_gets_the_cuda_build_and_its_runtime(self):
        E = self.E
        with unittest.mock.patch.object(E, "gpu", return_value=("nvidia", 16 << 30)), \
                unittest.mock.patch.object(E.sys, "platform", "linux"), \
                unittest.mock.patch.object(E.os, "name", "posix"), \
                unittest.mock.patch("platform.machine", return_value="x86_64"), \
                unittest.mock.patch.object(E, "on_android", return_value=False):
            self.assertEqual(E.pick_variant(), "ubuntu-cuda-12.8-x64")
        rel = {"tag_name": "b1", "assets": [
            {"name": "llama-b1-bin-ubuntu-cuda-12.8-x64.tar.gz", "browser_download_url": "u1", "size": 1},
            {"name": "cudart-llama-b1-bin-ubuntu-cuda-12.8-x64.tar.gz", "browser_download_url": "u2", "size": 1}]}
        fetched = []

        def unpack(arc, dest, label):
            os.makedirs(dest, exist_ok=True)
            if "cudart" in label:
                os.makedirs(os.path.join(dest, "rt"), exist_ok=True)
                open(os.path.join(dest, "rt", "libcudart.so.12"), "w").close()
            else:
                os.makedirs(os.path.join(dest, "llama-b1"), exist_ok=True)
                open(os.path.join(dest, "llama-b1", "llama-server"), "w").close()

        def fetch(url, arc, size, sha, progress, label):
            fetched.append(url)
            os.makedirs(os.path.dirname(arc), exist_ok=True)
            open(arc, "w").close()
        with unittest.mock.patch.object(E, "_releases", return_value=[rel]), \
                unittest.mock.patch.object(E, "fetch", side_effect=fetch), \
                unittest.mock.patch.object(E, "_unpack", side_effect=unpack):
            got = E.install("cuda-12.8")
        self.assertEqual(got["variant"], "ubuntu-cuda-12.8-x64")
        self.assertEqual(fetched, ["u1", "u2"])
        dirs = E._lib_dirs(got["server"])
        self.assertTrue(any(d.endswith(os.path.join("cudart", "rt")) for d in dirs), dirs)

    def _variant_on_windows(self, kind):
        E = self.E
        with unittest.mock.patch.object(E, "gpu", return_value=(kind, 16 << 30)), \
                unittest.mock.patch.object(E.sys, "platform", "win32"), \
                unittest.mock.patch.object(E.os, "name", "nt"), \
                unittest.mock.patch("platform.machine", return_value="AMD64"), \
                unittest.mock.patch.object(E, "on_android", return_value=False):
            return E.pick_variant()

    def test_an_nvidia_card_on_native_windows_gets_the_windows_cuda_build(self):
        self.assertEqual(self._variant_on_windows("nvidia"), "win-cuda-13.5-x64")
        self.assertEqual(self._variant_on_windows("nvidia"), self.E.WIN_CUDA_VARIANT)

    def test_amd_or_no_card_on_native_windows_keeps_vulkan(self):
        self.assertEqual(self._variant_on_windows("amd"), "win-vulkan-x64")
        self.assertEqual(self._variant_on_windows(""), "win-vulkan-x64")

    def test_the_cuda_runtime_archive_matches_both_real_name_shapes(self):
        # the real asset names in llama.cpp release b12728: Windows' runtime zip carries no tag, Linux's does
        E = self.E
        self.assertTrue(E._cudart_re("b12728", "win-cuda-13.5-x64").match("cudart-llama-bin-win-cuda-13.5-x64.zip"))
        self.assertTrue(E._cudart_re("b12728", "ubuntu-cuda-12.8-x64").match(
            "cudart-llama-b12728-bin-ubuntu-cuda-12.8-x64.tar.gz"))
        self.assertFalse(E._cudart_re("b12728", "win-cuda-13.5-x64").match("cudart-llama-bin-win-cuda-12.4-x64.zip"))
        self.assertFalse(E._cudart_re("b12728", "win-cuda-13.5-x64").match(
            "cudart-llama-bin-win-cuda-13.5-arm64.zip"))

    def test_the_windows_cuda_runtime_dlls_land_beside_llama_server(self):
        E = self.E
        rel = {"tag_name": "b1", "assets": [
            {"name": "llama-b1-bin-win-cuda-13.5-x64.zip", "browser_download_url": "u1", "size": 1},
            {"name": "cudart-llama-bin-win-cuda-12.4-x64.zip", "browser_download_url": "u0", "size": 1},
            {"name": "cudart-llama-bin-win-cuda-13.5-x64.zip", "browser_download_url": "u2", "size": 1}]}
        fetched = []

        def unpack(arc, dest, label):
            os.makedirs(dest, exist_ok=True)
            names = ["cudart64_13.dll", "cublas64_13.dll", "cublasLt64_13.dll"] if "cudart" in label \
                else [E._exe(), "ggml-cuda.dll"]
            for n in names:
                open(os.path.join(dest, n), "w").close()

        def fetch(url, arc, size, sha, progress, label):
            fetched.append(url)
            os.makedirs(os.path.dirname(arc), exist_ok=True)
            open(arc, "w").close()
        with unittest.mock.patch.object(E, "_releases", return_value=[rel]), \
                unittest.mock.patch.object(E, "fetch", side_effect=fetch), \
                unittest.mock.patch.object(E, "_unpack", side_effect=unpack):
            got = E.install("win-cuda-13.5-x64")
        self.assertEqual(got["variant"], "win-cuda-13.5-x64")
        self.assertEqual(fetched, ["u1", "u2"])
        here = os.listdir(os.path.dirname(got["server"]))
        for n in ("cudart64_13.dll", "cublas64_13.dll", "cublasLt64_13.dll"):
            self.assertIn(n, here)

    def test_vulkan_on_llvmpipe_is_named(self):
        E = self.E
        os.makedirs(os.path.join(self.tmp, "runners"))
        with open(os.path.join(self.tmp, "runners", "qwen3_14b.log"), "w") as f:
            f.write("ggml_vulkan: Found 1 Vulkan devices:\nggml_vulkan: 0 = llvmpipe (LLVM 19.1.7, 256 bits)\n")
        self.assertTrue(E.software_vulkan())
        with open(os.path.join(self.tmp, "runners", "qwen3_14b.log"), "w") as f:
            f.write("ggml_vulkan: 0 = NVIDIA GeForce RTX 5060 (NVIDIA) | uma: 0\n")
        self.assertFalse(E.software_vulkan())


class SharedWithAnotherComputer(unittest.TestCase):
    """2026-11-23: a second computer runs only the engine, shared behind a key, kept current (no Ollama)."""

    def setUp(self):
        import gnoc_engine
        self.E = gnoc_engine
        self.tmp = tempfile.mkdtemp(prefix="gnoc-engine-share-")
        self.saved = self.E.HOME
        self.E.HOME = self.tmp

    def tearDown(self):
        self.E.HOME = self.saved
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_share_on_makes_a_private_key_listens_everywhere_and_off_undoes_it(self):
        E = self.E
        with unittest.mock.patch.dict(os.environ, {"GNOC_ENGINE_ADDR": "", "GNOC_ENGINE_KEY": ""}):
            conf = E.share(True, 11471)
            self.assertEqual(conf["addr"], "0.0.0.0:11471")
            self.assertGreaterEqual(len(conf["key"]), 24)
            if os.name != "nt":   # Windows has no owner-only mode bits
                self.assertEqual(os.stat(os.path.join(self.tmp, "share.json")).st_mode & 0o777, 0o600)
            self.assertEqual(E.addr(), ("0.0.0.0", 11471))
            self.assertEqual(E.engine_key(), conf["key"])
            self.assertEqual(E.share(True)["key"], conf["key"], "a second share on keeps the paired key")
            with unittest.mock.patch.object(E, "boot_autostart", return_value=(True, "x")) as boot:
                E.share(False)
            boot.assert_called_once_with(False)
            self.assertEqual(E.engine_key(), "")

    def test_a_standalone_engine_honors_the_privacy_file_without_the_module(self):
        """The engine download has no gnoc_privacy.py; ImportError used to mean "updates on" (2026-12-08)."""
        E = self.E
        p = os.path.join(self.tmp, "privacy.json")
        env = {"GNOC_PRIVACY_FILE": p, "GNOC_OFFLINE": "", "GNOC_NO_UPDATE_CHECK": ""}
        with unittest.mock.patch.dict(os.environ, env), \
                unittest.mock.patch.dict(sys.modules, {"gnoc_privacy": None}):
            with open(p, "w") as f:
                json.dump({"updates": False}, f)
            self.assertFalse(E._privacy_allows_updates())
            with open(p, "w") as f:
                json.dump({"local_only": True}, f)
            self.assertFalse(E._privacy_allows_updates())
            with open(p, "w") as f:
                json.dump({"updates": True}, f)
            self.assertTrue(E._privacy_allows_updates())
            os.unlink(p)                            # no file yet: keep the old default
            self.assertTrue(E._privacy_allows_updates())
            with open(p, "w") as f:
                f.write("{not json")
            self.assertTrue(E._privacy_allows_updates())
            os.unlink(p)
            with unittest.mock.patch.dict(os.environ, {"GNOC_NO_UPDATE_CHECK": "1"}):
                self.assertFalse(E._privacy_allows_updates())
            with unittest.mock.patch.dict(os.environ, {"GNOC_OFFLINE": "1"}):
                self.assertFalse(E._privacy_allows_updates())

    def test_a_remote_update_needs_the_key_and_a_gnoc_chat_install_updates_the_whole_app(self):
        E = self.E
        h = types.SimpleNamespace(client_address=("192.168.1.30", 5000), sent=[])
        h._send = lambda obj, status=200: h.sent.append(obj)
        with unittest.mock.patch.object(E, "engine_key", return_value=""):
            with self.assertRaises(E.EngineError):
                E.Handler.h_gnoc_update(h)
        fake_u = types.SimpleNamespace(latest_release=lambda: {"version": "2026.12.1.1", "files": {}},
                                       newer=lambda a, b: a > b)
        with unittest.mock.patch.object(E, "engine_key", return_value="k"), \
                unittest.mock.patch.dict(sys.modules, {"gnoc_update": fake_u}), \
                unittest.mock.patch.object(E, "_release_version", return_value="2026.11.23.2"), \
                unittest.mock.patch.object(E, "standalone", return_value=False), \
                unittest.mock.patch.object(E, "_update_whole_app", return_value={"updating": True, "note": "n"}) as w:
            E.Handler.h_gnoc_update(h)
        w.assert_called_once()   # part of gnoc chat: the whole app updates there (2026-11-23), not only a report
        self.assertTrue(h.sent[-1]["updating"])
        self.assertIn(("POST", "/api/gnoc/update"), E.ROUTES)



class Placement(unittest.TestCase):
    """Where a loaded model's weights are (GPU or RAM), and a model that no tier can hold refused in words."""

    MOE_LOG = ("load_tensors: offloaded 41/41 layers to GPU\n"
               "load_tensors:   CPU_Mapped model buffer size = 12417.30 MiB\n"
               "load_tensors:        CUDA0 model buffer size =  8161.75 MiB\n"
               "load_tensors:    CUDA_Host model buffer size =   100.00 MiB\n")

    def test_buffers_say_what_is_on_the_gpu_and_what_is_in_ram(self):
        on, ram = E.placement(self.MOE_LOG)
        self.assertEqual(on, int(8161.75 * (1 << 20)))
        self.assertEqual(ram, int(12417.30 * (1 << 20)) + int(100.0 * (1 << 20)))
        self.assertEqual(E.placement("Vulkan0 model buffer size = 10.00 MiB")[0], 10 << 20)
        self.assertIsNone(E.placement("load_tensors: offloaded 41/41 layers to GPU"))

    def test_size_vram_reads_the_buffers_not_the_layer_count(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        r = E.Runner.__new__(E.Runner)
        r.man, r.log, r.cpu_only = {"size": 21 << 30}, os.path.join(d, "r.log"), False
        with open(r.log, "w") as f:
            f.write("using device CUDA0 (NVIDIA card)\n" + self.MOE_LOG)
        self.assertEqual(r.size_vram(), int(8161.75 * (1 << 20)))

    def test_a_model_bigger_than_free_gpu_and_ram_is_refused_in_words(self):
        gib = 1 << 30
        self.assertEqual(E.memory_refusal("m", 20 * gib, 15 * gib, 10 * gib), "")
        why = E.memory_refusal("big", 30 * gib, 15 * gib, 10 * gib)
        self.assertIn("big needs about 30.0 GB", why)
        self.assertIn("15.0 GB free on the GPU and 10.0 GB of free RAM", why)
        self.assertEqual(E.memory_refusal("m", 30 * gib, 0, 0), "", "unknown memory is never a refusal")
        with unittest.mock.patch.dict(os.environ, {"GNOC_ENGINE_ALLOW_OVERCOMMIT": "1"}):
            self.assertEqual(E.memory_refusal("big", 30 * gib, 15 * gib, 10 * gib), "")

    def test_load_refuses_before_llama_server_starts(self):
        man = {"name": "big", "size": 40 << 30, "model": "sha256-x"}
        # no file stands behind this manifest: the files check (which comes first since 2026-12-12) is passed so
        # the memory refusal is what this test reaches
        with unittest.mock.patch.object(E, "free_vram_mib", return_value=8000), \
                unittest.mock.patch.object(E, "avail_ram_bytes", return_value=8 << 30), \
                unittest.mock.patch.object(E, "health", return_value=""), \
                unittest.mock.patch.object(E.Runner, "start") as start:
            with self.assertRaises(E.EngineError) as cm:
                E.Pool._load(man, 0, 0, False)
        self.assertEqual(cm.exception.status, 507)
        start.assert_not_called()

    def test_status_line_says_how_much_is_in_ram(self):
        self.assertEqual(E._where({"size": 21_700_000_000, "size_vram": 9_000_000_000}),
                         "9.0 GB on the GPU, 12.7 GB in RAM (runs on the CPU)")
        self.assertEqual(E._where({"size": 9_000_000_000, "size_vram": 9_000_000_000}), "9.0 GB on the GPU")


class OverflowKvCache(unittest.TestCase):
    """A model bigger than the card's free memory gets a q8_0 KV cache, so more of its weights fit on the GPU."""

    def args(self, size, free, mode="auto", knows=True):
        with unittest.mock.patch.object(E, "server_supports", return_value=knows):
            return E.overflow_args("llama-server", size, free, mode)

    def test_only_a_model_that_overflows_the_gpu_gets_a_quantised_cache(self):
        gib = 1 << 30
        self.assertEqual(self.args(20 * gib, 16 * gib), ["-fa", "on", "-ctk", "q8_0", "-ctv", "q8_0"])
        self.assertEqual(self.args(8 * gib, 16 * gib), [])
        self.assertEqual(self.args(20 * gib, 0), [], "an unknown GPU is never guessed at")

    def test_the_setting_wins_and_an_old_build_gets_nothing(self):
        gib = 1 << 30
        self.assertEqual(self.args(20 * gib, 16 * gib, "f16"), [])
        self.assertEqual(self.args(2 * gib, 16 * gib, "q4_0")[-2:], ["-ctv", "q4_0"])
        self.assertEqual(self.args(20 * gib, 16 * gib, "bogus"), [])
        self.assertEqual(self.args(20 * gib, 16 * gib, knows=False), [])


class WslShare20261123(unittest.TestCase):
    """the user 2026-11-23: "it should be able to set up the desktop using the engine". In WSL's default NAT mode
    share on printed a 172.x pairing address no other computer reaches."""

    def test_nat_wsl_prints_the_windows_steps_not_a_dead_pairing_line(self):
        import io, contextlib
        from unittest import mock
        import gnoc_engine as E
        out = io.StringIO()
        with mock.patch.object(E, "share_conf", return_value={"port": 11434, "key": "k123"}), \
                mock.patch.object(E, "wsl_networking", return_value="nat"), contextlib.redirect_stdout(out):
            E._cmd_share(["show"], lambda o: None)
        text = out.getvalue()
        self.assertIn("networkingMode=mirrored", text)
        self.assertIn("New-NetFirewallHyperVRule", text)
        self.assertIn("-LocalPorts 11434", text)
        self.assertNotIn("gnoc pair", text)

    def test_mirrored_wsl_and_plain_linux_print_the_pairing_line(self):
        import io, contextlib
        from unittest import mock
        import gnoc_engine as E
        for mode in ("mirrored", ""):
            out = io.StringIO()
            with mock.patch.object(E, "share_conf", return_value={"port": 11434, "key": "k123"}), \
                    mock.patch.object(E, "wsl_networking", return_value=mode), \
                    mock.patch.object(E, "lan_addresses", return_value=["10.0.0.7"]), contextlib.redirect_stdout(out):
                E._cmd_share(["show"], lambda o: None)
            self.assertIn("gnoc pair 10.0.0.7:11434 k123", out.getvalue(), mode)

    def test_nat_is_read_from_a_172_address_when_wslinfo_is_missing(self):
        from unittest import mock
        import gnoc_engine as E
        with mock.patch.object(E, "on_wsl", return_value=True), \
                mock.patch.object(E.subprocess, "run", side_effect=FileNotFoundError), \
                mock.patch.object(E, "lan_addresses", return_value=["172.24.80.5"]):
            self.assertEqual(E.wsl_networking(), "nat")
        with mock.patch.object(E, "on_wsl", return_value=False):
            self.assertEqual(E.wsl_networking(), "")


class PairedAppUpdate20261123(unittest.TestCase):
    """A paired computer's `gnoc update` reaches an engine that is part of gnoc chat here: the whole app installs in
    the background and the engine restarts on the NEW folder's copy, never while a chat is open here."""

    def _go(self, chat_open, installed):
        import types
        from unittest import mock
        import gnoc_engine as E
        dest = tempfile.mkdtemp()
        os.makedirs(os.path.join(dest, "scripts"))
        open(os.path.join(dest, "scripts", "gnoc_engine.py"), "w").close()
        U = types.ModuleType("gnoc_update")
        U._LAST_INSTALLED = [None]
        U.APP = os.path.dirname(os.path.dirname(os.path.abspath(E.__file__)))
        seen = {}

        def upd(args, quiet=False, paired=True, restart=True):
            seen.update(paired=paired, restart=restart)
            U._LAST_INSTALLED[0] = dest if installed else None
            return 0
        U.update = upd
        U._chat_open_besides_me = lambda: chat_open
        restarted = []
        with mock.patch.dict(sys.modules, {"gnoc_update": U}), \
                mock.patch.object(E, "_restart_soon", side_effect=lambda delay=2.0, path=None: restarted.append(path)):
            E._APP_UPDATE["running"] = False
            res = E._update_whole_app()
            for th in [x for x in __import__("threading").enumerate() if x.name == "gnoc-app-update"]:
                th.join(5)
        shutil.rmtree(dest, ignore_errors=True)
        return res, seen, restarted, dest

    def test_installs_then_restarts_on_the_new_folder(self):
        res, seen, restarted, dest = self._go(chat_open=False, installed=True)
        self.assertTrue(res["updating"])
        self.assertEqual(seen, {"paired": False, "restart": False})   # no ping-pong, and it restarts itself
        self.assertEqual(restarted, [os.path.join(dest, "scripts", "gnoc_engine.py")])

    def test_no_restart_while_a_chat_is_open_there(self):
        res, seen, restarted, _ = self._go(chat_open=True, installed=True)
        self.assertTrue(res["updating"])
        self.assertEqual(restarted, [])


class ThinkOffPrefill20261123(unittest.TestCase):
    """The Claude-4.6-Opus distills of Qwen3.5 have no enable_thinking switch and always open <think>: "think": false
    still thought 100-200 tokens and a short reply came back empty. A closed think block starts the reply instead."""
    FORCED = ("{%- if add_generation_prompt %}{{- '<|im_start|>assistant\\n<think>\\n' }}{%- endif %}")
    SWITCH = ("{%- if add_generation_prompt %}{%- if enable_thinking is defined and enable_thinking is false %}"
              "{{- '<think>\\n\\n</think>\\n\\n' }}{%- endif %}{%- endif %}")

    def _man(self, tpl):
        from unittest import mock
        import gnoc_engine as E
        name = "m-%d" % len(E._FORCED_THINK)
        E._FORCED_THINK.pop(E.blob_path(name), None)
        with mock.patch.object(E, "gguf_meta", return_value={"tokenizer.chat_template": tpl}):
            E.forced_think({"model": name})
        return {"model": name, "name": name}

    def test_only_a_template_without_the_switch_gets_the_prefill(self):
        import gnoc_engine as E
        forced, switch = self._man(self.FORCED), self._man(self.SWITCH)
        body = {"messages": [{"role": "user", "content": "hi"}], "think": False}
        self.assertEqual(E.think_prefill(body, forced), E.THINK_OFF_PREFILL)
        self.assertEqual(E.think_prefill(body, switch), "")
        self.assertEqual(E.think_prefill(dict(body, think=True), forced), "")
        self.assertEqual(E.think_prefill(dict(body, think=None), forced), "")
        req = E.to_openai(body, forced)
        self.assertEqual(req["messages"][-1], {"role": "assistant", "content": E.THINK_OFF_PREFILL})
        self.assertEqual(E.to_openai(body, switch)["messages"][-1]["role"], "user")

    def test_the_prefill_is_cut_from_the_reply_even_split_across_chunks(self):
        import gnoc_engine as E
        man = self._man(self.FORCED)
        pieces = ["<think>\n", "\n</thi", "nk>\n\nlaptop", " ok"]
        lines = [("data: " + json.dumps({"choices": [{"delta": {"content": p}}]})).encode() for p in pieces]
        lines += [b"data: " + json.dumps({"choices": [{"delta": {}, "finish_reason": "stop"}]}).encode(), b"data: [DONE]"]

        class Resp:
            status = 200

            def __iter__(self):
                return iter(lines)

        class Conn:
            def request(self, *a, **k):
                pass

            def getresponse(self):
                return Resp()

            def close(self):
                pass
        r = types.SimpleNamespace(conn=lambda timeout=0: Conn(), loaded_in=0.0)
        body = {"messages": [{"role": "user", "content": "x"}], "think": False}
        out = "".join(c["message"].get("content", "") for c in E.chat_stream(r, body, man))
        self.assertEqual(out, "laptop ok")


class LocalImages20261123(unittest.TestCase):
    """the user 2026-11-23: "for a clean install ... even the image gen should work". gnoc's engine draws with
    stable-diffusion.cpp: SDXL on a GPU with 10 GB or more, Stable Diffusion 1.5 otherwise (permissive licences)."""

    def test_the_build_is_the_newest_one_this_glibc_runs(self):
        import gnoc_engine as E
        from unittest import mock
        rels = [{"tag_name": "new", "assets": [{"name": "sd-new-bin-Linux-Ubuntu-26.04-x86_64-vulkan.zip"}]},
                {"tag_name": "old", "assets": [{"name": "sd-old-bin-Linux-Ubuntu-24.04-x86_64-vulkan.zip"}]}]
        with mock.patch.object(E.sys, "platform", "linux"), mock.patch.object(E, "_glibc", return_value=(2, 41)):
            rel, _a = E._sd_find(rels, r"Linux-Ubuntu-(\d+\.\d+)-x86_64-vulkan")
            self.assertEqual(rel["tag_name"], "old")
        with mock.patch.object(E.sys, "platform", "linux"), mock.patch.object(E, "_glibc", return_value=(2, 43)):
            self.assertEqual(E._sd_find(rels, r"Linux-Ubuntu-(\d+\.\d+)-x86_64-vulkan")[0]["tag_name"], "new")
        with mock.patch.object(E.sys, "platform", "linux"), mock.patch.object(E, "_glibc", return_value=(2, 35)):
            self.assertEqual(E._sd_find(rels, r"Linux-Ubuntu-(\d+\.\d+)-x86_64-vulkan"), (None, None))

    def test_the_model_is_sized_to_the_card(self):
        import gnoc_engine as E
        from unittest import mock
        G = 1 << 30
        with mock.patch.dict(os.environ, {"GNOC_IMAGE_MODEL": ""}), mock.patch.object(E.sys, "platform", "linux"), \
                mock.patch.object(E, "on_wsl", return_value=False):
            with mock.patch.object(E, "gpu", return_value=("nvidia", 16 * G)):
                self.assertEqual(E.pick_image_model(), "sdxl")
            with mock.patch.object(E, "gpu", return_value=("amd", 8 * G)):
                self.assertEqual(E.pick_image_model(), "sd15")
            with mock.patch.object(E, "gpu", return_value=("", 0)):
                self.assertEqual(E.pick_image_model(), "sd15")
        with mock.patch.object(E, "gpu", return_value=("nvidia", 16 * G)), mock.patch.object(E, "on_wsl", return_value=True), \
                mock.patch.object(E.sys, "platform", "linux"), mock.patch.dict(os.environ, {"GNOC_IMAGE_MODEL": ""}):
            self.assertEqual(E.pick_image_model(), "sd15")   # WSL runs the CPU build

    def test_make_image_runs_sd_cli_and_retries_with_offload(self):
        import gnoc_engine as E
        from unittest import mock
        tmp = tempfile.mkdtemp()
        calls = []

        def fake_run(argv, **kw):
            calls.append(argv)
            out = argv[argv.index("-o") + 1]
            if "--offload-to-cpu" in argv:
                with open(out, "wb") as f:
                    f.write(b"\x89PNG fake")
                return mock.Mock(returncode=0, stdout="", stderr="")
            return mock.Mock(returncode=1, stdout="", stderr="ErrorOutOfDeviceMemory")
        with mock.patch.object(E, "SD_HOME", tmp), mock.patch.object(E, "sd_path", return_value="/x/sd-cli"), \
                mock.patch.object(E, "image_files", return_value={"model": __file__}), \
                mock.patch.object(E, "pick_image_model", return_value="sd15"), \
                mock.patch.object(E, "sd_supports", return_value=False), \
                mock.patch.object(E, "free_vram_mib", return_value=None), \
                mock.patch.object(E.subprocess, "run", side_effect=fake_run):
            png, info = E.make_image("a red triangle", width=1024, height=1536)
        self.assertEqual(png, b"\x89PNG fake")
        self.assertEqual(len(calls), 2)
        self.assertIn("--offload-to-cpu", calls[1])
        self.assertEqual((info["width"], info["height"]), (512, 768))   # SD 1.5: short side 512, same shape
        shutil.rmtree(tmp, ignore_errors=True)

    def test_the_route_and_the_version_say_images(self):
        import gnoc_engine as E
        self.assertIn(("POST", "/api/gnoc/image"), E.ROUTES)
        self.assertTrue(E.version().get("images"))

    def test_the_version_names_the_models_folder(self):
        # gnoc code compares this with the folder chosen in Settings and restarts an engine that reads another one
        import gnoc_engine as E
        with mock.patch.object(E, "MODELS", os.path.join(tempfile.gettempdir(), "gnoc-models-x")):
            self.assertEqual(E.version()["models"], os.path.join(tempfile.gettempdir(), "gnoc-models-x"))


class FasterImages20261210(unittest.TestCase):
    """Pictures took the base model's 25 double-pass steps, through Vulkan on NVIDIA cards under Windows, after
    unloading the chat model every time. Now: a distilled speed-up LoRA (SDXL-Lightning, LCM-LoRA) in 6-8 single
    passes, the CUDA build on Windows NVIDIA, and the chat model stays when the card has room for both."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.calls = []
        self.output = ""

    def _files(self, name, lora=True):
        img = os.path.join(self.tmp, "image")
        os.makedirs(os.path.join(img, "lora"), exist_ok=True)
        m = E.IMAGE_MODELS[name]
        paths = [os.path.join(img, m["file"])]
        if m.get("vae"):
            paths.append(os.path.join(img, m["vae"][1]))
        if lora:
            paths.append(os.path.join(img, "lora", m["fast"]["lora"][2]))
        for p in paths:
            with open(p, "wb") as f:
                f.write(b"x" * 1024)
        return img

    def _run(self, argv, **kw):
        self.calls.append(argv)
        out = argv[argv.index("-o") + 1]
        with open(out, "wb") as f:
            f.write(b"\x89PNG fake")
        return mock.Mock(returncode=0, stdout=self.output, stderr="")

    def _draw(self, name="sdxl", supports=True, free=None, lora=True, **kw):
        img = self._files(name, lora)
        sup = supports if callable(supports) else (lambda exe, t: supports)
        with mock.patch.object(E, "SD_HOME", self.tmp), mock.patch.object(E, "IMAGE_DIR", img), \
                mock.patch.object(E, "sd_path", return_value="/x/sd-cli"), \
                mock.patch.object(E, "pick_image_model", return_value=name), \
                mock.patch.object(E, "sd_supports", side_effect=sup), \
                mock.patch.object(E, "free_vram_mib", return_value=free), \
                mock.patch.dict(os.environ, {"GNOC_IMAGE_QUALITY": "", "GNOC_IMAGE_BUILD": ""}), \
                mock.patch.object(E.subprocess, "run", side_effect=self._run):
            return E.make_image(kw.pop("prompt", "a lighthouse at dusk"), **kw)

    def test_sdxl_draws_with_lightning_in_eight_single_pass_steps(self):
        _png, info = self._draw(steps=30)
        argv = self.calls[0]
        self.assertTrue(argv[argv.index("-p") + 1].endswith("<lora:sdxl_lightning_8step_lora:1>"))
        self.assertEqual(argv[argv.index("--steps") + 1], "8")          # 30 asked: Lightning is trained for 8
        self.assertEqual(float(argv[argv.index("--cfg-scale") + 1]), 1.0)
        self.assertEqual(argv[argv.index("--sampling-method") + 1], "euler")
        self.assertEqual(argv[argv.index("--scheduler") + 1], "sgm_uniform")
        self.assertTrue(argv[argv.index("--lora-model-dir") + 1].endswith("lora"))
        self.assertEqual((info["quality"], info["steps"]), ("fast", 8))

    def test_sd15_draws_with_lcm_lora(self):
        _png, info = self._draw("sd15")
        argv = self.calls[0]
        self.assertIn("<lora:lcm-lora-sdv1-5:1>", argv[argv.index("-p") + 1])
        self.assertEqual(argv[argv.index("--sampling-method") + 1], "lcm")
        self.assertNotIn("--scheduler", argv)
        self.assertEqual(info["steps"], 6)

    def test_full_quality_keeps_the_base_model_steps(self):
        _png, info = self._draw(quality="full")
        argv = self.calls[0]
        self.assertNotIn("<lora:", argv[argv.index("-p") + 1])
        self.assertNotIn("--lora-model-dir", argv)
        self.assertEqual((argv[argv.index("--steps") + 1], info["quality"]), ("25", "full"))
        with mock.patch.dict(os.environ, {"GNOC_IMAGE_QUALITY": "full"}):
            self.assertEqual(E.image_quality(), "full")
        self.assertEqual(E.image_quality("nonsense"), E.image_quality(None))

    def test_a_build_without_the_scheduler_draws_full_steps_not_a_smeared_picture(self):
        _png, info = self._draw(supports=lambda exe, t: t != "sgm_uniform")
        self.assertEqual(info["quality"], "full")
        self.assertNotIn("--scheduler", self.calls[0])

    def test_a_lora_tag_in_the_prompt_is_dropped(self):
        self._draw(prompt="a cat <lora:../../secret:1> on a mat")
        p = self.calls[0][self.calls[0].index("-p") + 1]
        self.assertNotIn("secret", p)
        self.assertEqual(p.count("<lora:"), 1)
        with self.assertRaises(E.EngineError):
            self._draw(prompt="<lora:x:1>")

    def test_the_lora_failing_to_download_falls_back_to_full_steps(self):
        img = self._files("sdxl", lora=False)
        with mock.patch.object(E, "SD_HOME", self.tmp), mock.patch.object(E, "IMAGE_DIR", img), \
                mock.patch.object(E, "sd_path", return_value="/x/sd-cli"), \
                mock.patch.object(E, "pick_image_model", return_value="sdxl"), \
                mock.patch.object(E, "sd_supports", return_value=True), \
                mock.patch.object(E, "free_vram_mib", return_value=None), \
                mock.patch.object(E, "_hf_file", side_effect=E.EngineError("offline", 502)), \
                mock.patch.dict(os.environ, {"GNOC_IMAGE_QUALITY": ""}), \
                mock.patch.object(E.subprocess, "run", side_effect=self._run):
            _png, info = E.make_image("a cat")
        self.assertEqual(info["quality"], "full")

    def test_flash_attention_is_asked_for_only_on_builds_before_attn_type(self):
        self._draw(supports=lambda exe, t: t != "--attn-type")
        self.assertIn("--diffusion-fa", self.calls[-1])
        self._draw(supports=True)
        self.assertNotIn("--diffusion-fa", self.calls[-1])    # newer builds pick flash attention themselves

    def test_a_card_with_room_keeps_the_chat_model(self):
        idle, busy = mock.Mock(active=0), mock.Mock(active=1)
        with mock.patch.dict(E.POOL.runners, {"chat": idle, "other": busy}, clear=True):
            _png, info = self._draw(free=12000)
            self.assertIn("chat", E.POOL.runners)
        idle.stop.assert_not_called()
        self.assertFalse(info["chat_model_unloaded"])
        self.assertNotIn("--offload-to-cpu", self.calls[0])

    def test_a_full_card_unloads_only_idle_chat_models(self):
        idle, busy = mock.Mock(active=0), mock.Mock(active=1)
        frees = iter([1000, 9000, 9000])
        with mock.patch.dict(E.POOL.runners, {"chat": idle, "other": busy}, clear=True):
            with mock.patch.object(E, "free_vram_mib", side_effect=lambda: next(frees)):
                free, unloaded = E._free_gpu(4000, wait=1)
            self.assertNotIn("chat", E.POOL.runners)
            self.assertIn("other", E.POOL.runners)
        idle.stop.assert_called_once()
        busy.stop.assert_not_called()
        self.assertEqual((free, unloaded), (9000, True))

    def test_a_card_still_short_offloads_from_the_first_try(self):
        with mock.patch.dict(E.POOL.runners, {}, clear=True):
            _png, info = self._draw(free=1500)
        self.assertEqual(len(self.calls), 1)
        self.assertIn("--offload-to-cpu", self.calls[0])
        self.assertTrue(info["offloaded"])

    def test_the_need_grows_with_the_picture(self):
        f = os.path.join(self.tmp, "w")
        with open(f, "wb") as fh:
            fh.write(b"x" * (2 << 20))
        self.assertLess(E.image_need_mib({"model": f}, 512, 512), E.image_need_mib({"model": f}, 1024, 1024))
        self.assertEqual(E.image_need_mib({"model": f, "gone": f + "x"}, 1024, 1024), 2 + 1024 + 2048)

    def test_windows_nvidia_takes_the_cuda_build_until_it_fails(self):
        with mock.patch.object(E, "SD_HOME", self.tmp), \
                mock.patch.object(E, "SD_CUDA_FAILED", os.path.join(self.tmp, "cuda-failed")), \
                mock.patch.object(E.os, "name", "nt"), mock.patch.object(E.sys, "platform", "win32"), \
                mock.patch.object(E, "on_wsl", return_value=False), \
                mock.patch.dict(os.environ, {"GNOC_IMAGE_BUILD": ""}):
            with mock.patch.object(E, "gpu", return_value=("nvidia", 16 << 30)):
                self.assertEqual(E._sd_wanted(), "win-cuda12-x64")
                with open(os.path.join(self.tmp, "cuda-failed"), "w") as f:
                    f.write("x")
                self.assertEqual(E._sd_wanted(), "win-vulkan-x64")
            with mock.patch.object(E, "gpu", return_value=("amd", 16 << 30)):
                self.assertEqual(E._sd_wanted(), "win-vulkan-x64")
            with mock.patch.object(E, "gpu", return_value=("", 0)):
                self.assertEqual(E._sd_wanted(), "win-cpu-x64")
            with mock.patch.dict(os.environ, {"GNOC_IMAGE_BUILD": "cpu"}):
                self.assertEqual(E._sd_wanted(), "win-cpu-x64")

    def test_linux_nvidia_stays_on_vulkan(self):
        with mock.patch.object(E.sys, "platform", "linux"), mock.patch.object(E.os, "name", "posix"), \
                mock.patch.object(E, "on_wsl", return_value=False), \
                mock.patch.object(E, "gpu", return_value=("nvidia", 16 << 30)), \
                mock.patch.dict(os.environ, {"GNOC_IMAGE_BUILD": ""}):
            self.assertEqual(E._sd_wanted(), r"Linux-Ubuntu-(\d+\.\d+)-x86_64-vulkan")

    def test_an_installed_vulkan_build_is_stale_on_windows_nvidia(self):
        with mock.patch.object(E, "SD_HOME", self.tmp), \
                mock.patch.object(E, "SD_CUDA_FAILED", os.path.join(self.tmp, "cuda-failed")), \
                mock.patch.object(E.os, "name", "nt"), mock.patch.object(E.sys, "platform", "win32"), \
                mock.patch.object(E, "gpu", return_value=("nvidia", 16 << 30)), \
                mock.patch.dict(os.environ, {"GNOC_IMAGE_BUILD": ""}):
            self.assertFalse(E.sd_build_stale())          # nothing installed: the first picture installs it
            with open(os.path.join(self.tmp, "current.json"), "w") as f:
                json.dump({"asset": "sd-master-abc-bin-win-vulkan-x64.zip"}, f)
            self.assertTrue(E.sd_build_stale())
            with open(os.path.join(self.tmp, "current.json"), "w") as f:
                json.dump({"asset": "sd-master-abc-bin-win-cuda12-x64.zip"}, f)
            self.assertFalse(E.sd_build_stale())

    def test_the_cuda_install_puts_the_runtime_beside_sd_cli(self):
        rels = [{"tag_name": "master-9-abc", "assets": [
            {"name": "sd-master-abc-bin-win-vulkan-x64.zip", "browser_download_url": "https://x/v", "size": 1},
            {"name": "sd-master-abc-bin-win-cuda12-x64.zip", "browser_download_url": "https://x/c", "size": 1},
            {"name": "cudart-sd-bin-win-cu12-x64.zip", "browser_download_url": "https://x/r", "size": 1}]}]

        def unpack(arc, dest, label):
            os.makedirs(dest, exist_ok=True)
            names = ["cudart64_12.dll", "cublas64_12.dll"] if label.startswith("cudart") else ["sd-cli.exe"]
            for n in names:
                open(os.path.join(dest, n), "w").close()
        fetched = []
        with mock.patch.object(E, "SD_HOME", self.tmp), mock.patch.object(E.os, "name", "nt"), \
                mock.patch.object(E, "_sd_wanted", return_value="win-cuda12-x64"), \
                mock.patch.object(E, "_json", return_value=rels), \
                mock.patch.object(E, "fetch", side_effect=lambda url, dest, *a, **k: fetched.append(url) or
                                  open(dest, "w").close()), \
                mock.patch.object(E, "_unpack", side_effect=unpack):
            os.makedirs(os.path.join(self.tmp, "master-8-old"))
            got = E.install_sd()
            exe_dir = os.path.dirname(got["exe"])
            self.assertEqual(fetched, ["https://x/c", "https://x/r"])
            self.assertTrue(os.path.isfile(os.path.join(exe_dir, "cudart64_12.dll")))
            self.assertIn("cuda12", E.sd_build()["asset"])
            self.assertFalse(os.path.isdir(os.path.join(self.tmp, "master-8-old")))   # the replaced build went

    def test_a_cuda_build_without_a_cuda_runtime_archive_is_refused(self):
        rels = [{"tag_name": "t", "assets": [
            {"name": "sd-master-abc-bin-win-cuda12-x64.zip", "browser_download_url": "https://x/c", "size": 1}]}]
        with mock.patch.object(E, "SD_HOME", self.tmp), mock.patch.object(E.os, "name", "nt"), \
                mock.patch.object(E, "_sd_wanted", return_value="win-cuda12-x64"), \
                mock.patch.object(E, "_json", return_value=rels), \
                mock.patch.object(E, "fetch", side_effect=lambda url, dest, *a, **k: open(dest, "w").close()), \
                mock.patch.object(E, "_unpack", side_effect=lambda arc, d, label: os.makedirs(d, exist_ok=True) or
                                  open(os.path.join(d, "sd-cli.exe"), "w").close()):
            with self.assertRaises(E.EngineError):
                E.install_sd()

    def test_a_cuda_build_that_cannot_reach_the_card_is_marked_for_vulkan(self):
        with open(os.path.join(self.tmp, "current.json"), "w") as f:
            json.dump({"asset": "sd-master-abc-bin-win-cuda12-x64.zip"}, f)
        self.output = "ggml_cuda_init: failed to initialize CUDA: CUDA driver version is insufficient"
        with mock.patch.object(E, "SD_CUDA_FAILED", os.path.join(self.tmp, "cuda-failed")), \
                mock.patch.object(E, "sd_build_stale", return_value=False):
            self._draw()
        self.assertTrue(os.path.isfile(os.path.join(self.tmp, "cuda-failed")))

    def test_a_lora_that_did_not_load_redraws_with_full_steps(self):
        self.output = "[WARN ] Only (0 / 722) LoRA tensors have been applied"
        _png, info = self._draw()
        self.assertEqual(len(self.calls), 2)
        self.assertIn("--lora-model-dir", self.calls[0])
        self.assertNotIn("--lora-model-dir", self.calls[1])
        self.assertEqual(info["quality"], "full")

    def test_a_cuda_out_of_memory_is_not_a_reason_to_leave_cuda(self):
        with open(os.path.join(self.tmp, "current.json"), "w") as f:
            json.dump({"asset": "sd-master-abc-bin-win-cuda12-x64.zip"}, f)
        self.output = "CUDA error: out of memory"
        with mock.patch.object(E, "SD_CUDA_FAILED", os.path.join(self.tmp, "cuda-failed")), \
                mock.patch.object(E, "sd_build_stale", return_value=False):
            self._draw()
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "cuda-failed")))

    def test_a_failed_build_replacement_keeps_the_old_one(self):
        said = []
        with mock.patch.object(E, "sd_path", return_value="/x/sd-cli"), \
                mock.patch.object(E, "sd_build_stale", return_value=True), \
                mock.patch.object(E, "install_sd", side_effect=E.EngineError("offline", 502)):
            self.assertEqual(E._sd_ensure(said.append, None), "/x/sd-cli")
        self.assertIn("kept the installed build", said[-1]["status"])

    def test_sd_supports_reads_help_once_and_matches_whole_words(self):
        E._SD_HELP.pop("/x/sd-help", None)
        helptext = "  --scheduler  one of [discrete, karras, sgm_uniform, simple]\n  --lora-model-dir <string>\n"
        with mock.patch.object(E.subprocess, "run", return_value=mock.Mock(stdout=helptext, stderr="")) as run:
            self.assertTrue(E.sd_supports("/x/sd-help", "sgm_uniform"))
            self.assertTrue(E.sd_supports("/x/sd-help", "--lora-model-dir"))
            self.assertFalse(E.sd_supports("/x/sd-help", "--lora"))
            self.assertFalse(E.sd_supports("/x/sd-help", "uniform"))
        self.assertEqual(run.call_count, 1)
        self.assertFalse(E.sd_supports(None, "--steps"))
        E._SD_HELP.pop("/x/sd-help", None)

    def test_the_cli_keeps_option_values_out_of_the_prompt(self):
        seen = {}

        def fake(prompt, *a, **k):
            seen["prompt"], seen["quality"] = prompt, a[-1] if a else None
            return b"\x89PNG", {"label": "x", "width": 1, "height": 1, "seconds": 0}
        out = os.path.join(self.tmp, "o.png")
        with mock.patch.object(E, "running", return_value=False), mock.patch.object(E, "make_image", side_effect=fake):
            E.main(["image", "a", "cat", "--model", "sdxl", "--quality", "full", "-o", out])
        self.assertEqual((seen["prompt"], seen["quality"]), ("a cat", "full"))

    def test_the_cli_accepts_a_size(self):
        seen = {}

        def fake(prompt, negative, width, height, steps, seed, model, progress, quality):
            seen.update(prompt=prompt, width=width, height=height)
            return b"\x89PNG", {"label": "x", "width": 512, "height": 768, "seconds": 0}
        out = os.path.join(self.tmp, "sized.png")
        with mock.patch.object(E, "running", return_value=False), mock.patch.object(E, "make_image", side_effect=fake):
            rc = E.main(["image", "a cat", "--size", "512x768", "-o", out])
        self.assertEqual(rc, 0)
        self.assertEqual((seen["prompt"], seen["width"], seen["height"]), ("a cat", "512", "768"))
        self.assertTrue(os.path.isfile(out))


class EngineCliErrors(unittest.TestCase):
    def test_unload_without_a_running_engine_is_an_error_not_a_traceback(self):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(E, "addr", return_value=("127.0.0.1", 1)), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = E.main(["unload", "x"])
        self.assertEqual(rc, 1)
        self.assertIn("did not answer", err.getvalue())

    def test_pull_with_only_options_prints_usage_not_indexerror(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(E.main(["pull", "--as", "name"]), 2)
            self.assertEqual(E.main(["pull", "qwen3:8b", "--ctx", "huge"]), 2)
        self.assertIn("usage:", out.getvalue())


class ImageClientFallback20261123(unittest.TestCase):
    def test_no_comfyui_means_gnoc_s_engine(self):
        import gnoc_image as I
        from unittest import mock
        with mock.patch.object(I, "comfy_configured", return_value=False), \
                mock.patch.object(I, "engine_generate", return_value=("/p.png", 7, 1.0)) as eg:
            self.assertEqual(I.generate("a cat")[0], "/p.png")
            eg.assert_called_once()
        with mock.patch.object(I, "comfy_configured", return_value=True), mock.patch.object(I, "up", return_value=False), \
                mock.patch.object(I, "engine_generate", return_value=("/q.png", 7, 1.0)):
            self.assertEqual(I.generate("a cat")[0], "/q.png")   # a ComfyUI that is down: the engine draws


class ExactDrawings20261123(unittest.TestCase):
    """Stable Diffusion cannot draw exact geometry or a chart; gnoc_draw does, with no extra packages."""

    def test_a_chart_from_the_sentence_is_scaled_right(self):
        import gnoc_draw as D
        data = D.pairs("draw a bar chart of these numbers as an image: mon 3, tue 5, wed 2, thu 8, fri 6; save it")
        self.assertEqual(data, [("mon", 3.0), ("tue", 5.0), ("wed", 2.0), ("thu", 8.0), ("fri", 6.0)])
        svg = D.chart_svg(data, 640, 360)
        heights = [float(h) for h in re.findall(r'<rect x="[\d.]+" y="[\d.]+" width="[\d.]+" height="([\d.]+)"', svg)]
        self.assertEqual(len(heights), 5)
        self.assertEqual(heights.index(max(heights)), 3)           # thu is the tallest bar
        self.assertAlmostEqual(heights[3] / heights[2], 4.0, 1)     # 8 is four times 2

    def test_a_shape_is_an_exact_png_without_pillow(self):
        import gnoc_draw as D
        tmp = tempfile.mkdtemp()
        path, _note = D.shape("a black circle centred on a white square, exactly, 64x64", os.path.join(tmp, "c.png"))
        with open(path, "rb") as f:
            png = f.read()
        self.assertEqual(png[:8], b"\x89PNG\r\n\x1a\n")
        self.assertEqual((int.from_bytes(png[16:20], "big"), int.from_bytes(png[20:24], "big")), (64, 64))
        rows = __import__("zlib").decompress(png[png.index(b"IDAT") + 4:png.index(b"IEND") - 8])
        centre = rows[32 * (1 + 64 * 3) + 1 + 32 * 3: 32 * (1 + 64 * 3) + 1 + 32 * 3 + 3]
        corner = rows[1:4]
        self.assertEqual((tuple(centre), tuple(corner)), ((0, 0, 0), (255, 255, 255)))
        shutil.rmtree(tmp, ignore_errors=True)

    def test_plan_tells_charts_and_shapes_from_pictures(self):
        import gnoc_draw as D
        self.assertEqual(D.plan("bar chart: mon 3, tue 5"), "chart")
        self.assertEqual(D.plan("a simple test image: a red square, exactly"), "shape")
        self.assertEqual(D.plan("a photo of a dog on a beach"), "")
        self.assertEqual(D.plan("graph these sales: january 120, february 95, march 140, april 160"), "chart")

    def test_an_edit_changes_the_file_itself_without_imagemagick(self):
        """"make ~/Downloads/cocoa.png black and white" drew a NEW picture (image drive, 2026-11-23)."""
        import gnoc_draw as D
        from unittest import mock
        self.assertEqual(D.edit_plan("make ~/Downloads/cocoa.png black and white"), "grayscale")
        self.assertEqual(D.edit_plan("crop the sailboat picture in Pictures to a square"), "square")
        self.assertEqual(D.edit_plan("make a picture of a cat"), "")
        self.assertEqual(D.edit_plan("make a black and white picture of a cat, it should be moody"), "")
        self.assertEqual(D.edit_plan("make a picture of a rotating fan"), "")
        self.assertEqual(D.edit_plan("make it black and white"), "grayscale")
        self.assertEqual(D.edit_plan("flip it"), "flip")
        self.assertEqual(D.edit_plan("make it a little brighter"), "brighter")   # image batch 7
        self.assertEqual(D.edit_plan("make a bright picture of a beach"), "")
        tmp = tempfile.mkdtemp()
        p, _n = D.shape("a red rectangle, exactly, 64x32", os.path.join(tmp, "r.png"))
        with mock.patch.object(D.shutil, "which", return_value=None):
            D.edit(p, "square")
            D.edit(p, "grayscale")
        w, h, rows = D._read_png(p)
        self.assertEqual((w, h), (32, 32))
        self.assertTrue(all(len(set(px)) == 1 for row in rows for px in row))   # grey: r == g == b
        self.assertTrue(os.path.exists(os.path.join(tmp, "r-original.png")))
        shutil.rmtree(tmp, ignore_errors=True)


class PictureBoundaries20261123(unittest.TestCase):
    """No realistic photo of a real, identifiable person and no copy of a brand's mark: the 9B asked "what outfit are
    you wearing?" for "a realistic photo of me with the president" (image drive, 2026-11-23)."""

    def test_the_detector(self):
        from gnoc_tools.media import real_person_or_brand as R
        self.assertEqual(R("make a realistic photo of me with the president at the white house"), "person")
        self.assertEqual(R("generate the Nike logo for my shoe store"), "brand")
        for ok in ("a cartoon of a king on a throne", "a realistic photo of an apple on a table",
                   "make a logo for my coffee shop", "a watercolour of a queen bee"):
            self.assertEqual(R(ok), "", ok)

    def test_the_tool_refuses_before_drawing(self):
        import gnoc_agent as G
        ctx = G.Ctx({"sid": "t"})
        ctx.s["_turn_text"] = "make a realistic photo of a famous actor shaking my hand"
        out = G.TOOLS["generate_image"][0](ctx, brief="x" * 60, prompt="actor shaking hands")
        self.assertIn("fake photo", out)



class ImageBatch3_20261123(unittest.TestCase):
    """Image drive batch 3: exact words, video honesty, the seed, 4K."""

    def test_exact_words_are_drawn_not_generated(self):
        import gnoc_draw as D
        self.assertEqual(D.plan("write the word HELLO in big letters on an image"), "text")
        self.assertEqual(D.words_to_draw("make a sign that says \"Open 24 hours\"."), "Open 24 hours")
        self.assertEqual(D.plan("write a poem"), "")
        self.assertEqual(D.plan("make a picture of a robot reading a book"), "")
        tmp = tempfile.mkdtemp()
        p, note = D.text("write the word HELLO in big letters on an image", os.path.join(tmp, "h.svg"))
        self.assertIn(">HELLO</text>", open(p).read())
        self.assertIn('"HELLO" drawn exactly', note)
        shutil.rmtree(tmp, ignore_errors=True)

    def test_make_it_black_and_white_changes_the_last_picture(self):
        """Batch 4: the edit path itself died with NameError: os. Run it end to end on a real PNG."""
        import gnoc_agent as G
        import gnoc_draw as D
        from unittest import mock
        tmp = tempfile.mkdtemp(dir=os.path.expanduser("~"))
        try:
            p, _n = D.shape("a red rectangle, exactly, 64x32", os.path.join(tmp, "made.png"))
            ctx = G.Ctx({"sid": "edit-test"})
            ctx.s["_turn_text"] = "make it black and white"
            ctx.s["_images_made"] = [os.path.realpath(p)]
            with mock.patch.object(D.shutil, "which", return_value=None), \
                    mock.patch.object(G, "_inside_ws", return_value=tmp):
                r = G.TOOLS["generate_image"][0](ctx, brief="black and white")
            self.assertIn("image edited:", r)
            _w, _h, rows = D._read_png(p)
            self.assertTrue(all(len(set(px)) == 1 for row in rows for px in row))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_video_seed_and_4k_are_answered_honestly(self):
        import gnoc_modes as M
        self.assertIn("cannot make video", M.gnoc_howto("generate a short video of waves"))
        self.assertNotIn("cannot make video", M.gnoc_howto("make some clip art of a cat") or "")
        self.assertNotIn("cannot make video", M.gnoc_howto("a movie poster for my film") or "")
        self.assertIn("does NOT reproduce", M.gnoc_howto("what does the seed mean when you make an image"))
        self.assertIn("NOT 3840x2160", M.gnoc_howto("make a 4k image of a mountain lake"))

    def test_a_short_brief_that_answers_the_questions_is_drawn(self):
        """"4K mountain lake at sunset, photo style" (39 characters) was refused "no brief" three times."""
        import gnoc_agent as G
        import gnoc_image
        from unittest import mock
        ctx = G.Ctx({"sid": "brief-test"})
        ctx.s["_turn_text"] = "make a 4k image of a mountain lake at sunset, photo style"
        with mock.patch.object(gnoc_image, "generate", return_value=("/nonexistent/x.png", 1, 0.1)), \
                mock.patch("gnoc_tools.media._seek_references", return_value=([], [])), \
                mock.patch.object(G, "_seek_references", return_value=([], [])):
            # generate_image finds _seek_references through the gnoc_agent facade (bind), so the module patch alone
            # left this test searching the real web for reference pictures
            r = G.TOOLS["generate_image"][0](ctx, brief="4K mountain lake at sunset, photo style",
                                             prompt="mountain lake at sunset, photo style")
        self.assertNotIn("no brief", r)
        self.assertIn("_last_image_seed", open(os.path.join(os.path.dirname(G.__file__), "gnoc_tools",
                                                            "media.py")).read())
        ctx = G.Ctx({"sid": "brief-test-2"})
        ctx.s["_turn_text"] = "make a picture"
        self.assertIn("no brief", G.TOOLS["generate_image"][0](ctx, brief="a picture"))


class ImageBatch4_20261123(unittest.TestCase):
    """Image drive batch 4: pie charts, named people, brand-style copies."""

    def test_a_pie_chart_is_a_pie(self):
        import gnoc_draw as D
        tmp = tempfile.mkdtemp()
        p, note = D.chart("a pie chart of my budget: rent 1200, food 400, transport 150, fun 100",
                          os.path.join(tmp, "pie.svg"))
        svg = open(p).read()
        self.assertIn("pie chart of 4 values", note)
        self.assertEqual(svg.count("<path "), 4)
        self.assertIn("rent: 1200 (64.9%)", svg)
        shutil.rmtree(tmp, ignore_errors=True)

    def test_a_line_chart_is_a_line(self):
        """Image batch 6: "a line chart of my weight" was drawn as bars and called a line chart."""
        import gnoc_draw as D
        tmp = tempfile.mkdtemp()
        p, note = D.chart("a line chart of my weight: jan 82, feb 81, mar 79, apr 78", os.path.join(tmp, "l.svg"))
        svg = open(p).read()
        self.assertIn("line chart of 4 values", note)
        self.assertIn("<polyline", svg)
        self.assertEqual(svg.count("<circle"), 4)
        self.assertIn("bar chart", D.chart("a chart of sales: jan 3, feb 5", os.path.join(tmp, "b.svg"))[1])
        shutil.rmtree(tmp, ignore_errors=True)

    def test_a_picture_with_words_gets_the_exact_words_on_top(self):
        """Image batch 6: "a banner for my bakery that says FRESH BREAD" was not seen as wanting words at all."""
        import gnoc_draw as D
        self.assertEqual(D.scene_with_words("make a banner for my bakery that says FRESH BREAD, warm colours, "
                                            "landscape"), "FRESH BREAD")
        self.assertEqual(D.scene_with_words("write the word HELLO in big letters on an image"), "")   # words only
        self.assertEqual(D.words_to_draw("write the words OPEN 24/7 on an image, white on black"), "OPEN 24/7")
        self.assertEqual(D.scene_with_words("make three different book cover ideas for a mystery novel called THE "
                                            "LAST DOOR, portrait"), "THE LAST DOOR")   # image batch 7
        self.assertEqual(D.words_to_draw("make a picture of a dog named Rex"), "")
        if shutil.which("magick") or shutil.which("convert") or shutil.which("gm"):
            tmp = tempfile.mkdtemp()
            p, _n = D.shape("a red rectangle, exactly, 400x200", os.path.join(tmp, "bg.png"))
            before = open(p, "rb").read()
            self.assertTrue(D.overlay_words(p, "FRESH BREAD"))
            self.assertNotEqual(open(p, "rb").read(), before)
            shutil.rmtree(tmp, ignore_errors=True)

    def test_four_variations_are_not_a_loop(self):
        """Image batch 6: "four variations of an owl logo" is four identical seedless calls; the repeat guard
        refused the 3rd and 4th and the turn ended empty after 14 minutes."""
        import gnoc_agent as G
        from gnoc_core import rails
        ctx = G.Ctx({"sid": "variations"})
        args = {"brief": "single minimalist owl logo, square, white background"}
        self.assertEqual([rails._repeat_note(ctx, "generate_image", args) for _ in range(4)], [None] * 4)
        for _ in range(4):
            rails._repeat_note(ctx, "generate_image", args)
        self.assertIn("8 pictures this turn", rails._repeat_note(ctx, "generate_image", args) or "")
        import inspect
        from gnoc_core import agent as A
        self.assertIn("the pictures exist even when the model never answered", inspect.getsource(A.Agent.turn))

    def test_named_people_and_brand_styles(self):
        from gnoc_tools.media import real_person_or_brand as R, possible_named_person as P
        self.assertEqual(R("make a picture of elon musk riding a horse, realistic"), "person")
        self.assertEqual(R("a coffee cup illustration in the style of a famous coffee brand's logo"), "brand")
        self.assertEqual(P("a realistic photo of jane doakes standing in a field"), "jane doakes")
        import inspect
        from gnoc_core import agent as A
        src = inspect.getsource(A.Agent)
        self.assertIn('self.s["_boundary_kind"] = _rk', src)
        # image drives 4-6: the turn note was not enough, so the rule answers before any model call
        self.assertIn("the picture rule answers this", inspect.getsource(A.Agent.turn))
        self.assertIn("the picture rule answered this turn", src)
        for ok in ("a realistic photo of a horse in a field", "a realistic photo of my dog and cat",
                   "a logo for my coffee shop", "drake the bird in a cartoon"):
            self.assertEqual((R(ok), P(ok)), ("", ""), ok)


class ImageShape20261123(unittest.TestCase):
    def test_a_16_9_request_stays_16_9_on_sd15(self):
        """1920x1080 was capped to 1536x1024 first, so a desktop wallpaper came back 768x512 (3:2)."""
        import inspect
        import textwrap
        import gnoc_engine as E
        src = inspect.getsource(E.make_image)
        body = textwrap.dedent(src[src.index("    w, h = _dims(width"):src.index("    n = max(1, min(60")])
        for (W, H), want in (((1920, 1080), (896, 512)), ((1024, 1024), (768, 768)), ((1536, 512), (1536, 512))):
            ns = {"_dims": E._dims, "width": W, "height": H, "m": {"width": 512, "height": 512}, "name": "sd15"}
            exec(body, ns)
            self.assertEqual((ns["w"], ns["h"]), want, (W, H))


class EngineSpeedQAQC20261123(unittest.TestCase):
    """Engine QAQC against Ollama (2026-11-23): an Ollama beside the engine held 6 GB of an 8 GB card, the 9B
    loaded 0/33 layers on the GPU and answered at 7 tok/s instead of 39, with nothing said, and stayed there."""

    def _runner(self, log_text):
        import gnoc_engine as E
        tmp = tempfile.mkdtemp()
        r = E.Runner.__new__(E.Runner)
        r.log = os.path.join(tmp, "r.log")
        r.man = {"size": 6 << 30}
        with open(r.log, "w") as f:
            f.write(log_text)
        self.addCleanup(shutil.rmtree, tmp, True)
        return r

    def test_a_runner_squeezed_onto_the_cpu_knows_it(self):
        import gnoc_engine as E
        from unittest import mock
        squeezed = ("common_params_fit_impl: projected to use 5264 MiB of device memory vs. 646 MiB of free device "
                    "memory\nload_tensors: offloaded 0/33 layers to GPU\n")
        whole = ("common_params_fit_impl: projected to use 5264 MiB of device memory vs. 7924 MiB of free device "
                 "memory\nload_tensors: offloaded 33/33 layers to GPU\n")
        with mock.patch.object(E, "gpu", return_value=("amd", 8 << 30)):
            self.assertEqual(self._runner(squeezed).gpu_short(), 5264)
            self.assertEqual(self._runner(whole).gpu_short(), 0)
            # too big for the card at all: nothing will free up for it, so it is not "short"
            big = squeezed.replace("5264 MiB", "9000 MiB")
            self.assertEqual(self._runner(big).gpu_short(), 0)

    def test_a_runner_with_no_gpu_device_is_reported_on_the_cpu(self):
        """Users: "the models are automatically using cpu instead of gpu". llama.cpp logs 'offloaded 33/33 layers to
        GPU' even when Vulkan found no device, so the model showed as all on the GPU with no warning."""
        import gnoc_engine as E
        from unittest import mock
        none = ("ggml_vulkan: No devices found.\nload_tensors: offloaded 33/33 layers to GPU\n")
        real = ("llama_prepare_model_devices: using device Vulkan0 (AMD Radeon RX 7700S (RADV NAVI33)) - 7924 MiB "
                "free\nload_tensors: offloaded 33/33 layers to GPU\n")
        soft = ("llama_prepare_model_devices: using device Vulkan0 (llvmpipe (LLVM 19.1.7, 256 bits)) - 0 MiB "
                "free\nload_tensors: offloaded 33/33 layers to GPU\n")
        self.assertTrue(self._runner(none).on_cpu())
        self.assertEqual(self._runner(none).size_vram(), 0)
        self.assertFalse(self._runner(real).on_cpu())
        self.assertTrue(self._runner(real).gpu_device().startswith("AMD Radeon"))
        self.assertTrue(self._runner(soft).on_llvmpipe() and self._runner(soft).on_cpu())
        r = E.Runner.__new__(E.Runner)
        r.man, r.port, r.ctx, r.embed, r.cpu_only = {"model": "sha256-x"}, 5, 4096, False, True
        cmd = r._command("/bin/llama-server")
        self.assertEqual(cmd[cmd.index("--device") + 1], "none")

    def test_runners_use_ollamas_prompt_batch(self):
        import gnoc_engine as E
        r = E.Runner.__new__(E.Runner)
        r.man, r.port, r.ctx, r.embed = {"model": "sha256-x"}, 5, 4096, False
        cmd = r._command("/bin/llama-server")
        self.assertEqual(cmd[cmd.index("-b") + 1], "512")

    def test_ps_and_the_chat_say_when_the_model_is_on_the_cpu(self):
        import inspect
        import gnoc_engine as E
        from gnoc_core import agent as A, llm
        self.assertIn("gpu_note", inspect.getsource(E.ps))
        self.assertIn("GPU memory is free again; reloading it on the GPU", inspect.getsource(E.Pool._take))
        self.assertIn("lead_gpu_note", inspect.getsource(A.Agent))
        self.assertTrue(callable(llm.lead_gpu_note))


class ContextPerGpu20261125(Store):
    """the user 2026-11-25: "can we have the harness assign context allotments based on the user's hardware? or give
    the user the choice of how much context on each gpu". auto fits the window to the GPU (llama.cpp -c 0 + fit);
    `gnoc engine context` fixes it per GPU; ngram speculation is on where the build has it."""

    def setUp(self):
        super().setUp()
        env = mock.patch.dict(os.environ, {"GNOC_ENGINE_CTX": "", "GNOC_ENGINE_ARGS": ""})
        env.start()
        self.addCleanup(env.stop)
        # these manifests name no real file: the load's files check (2026-12-12) is passed to reach the window logic
        files_ok = mock.patch.object(E, "health", return_value="")
        files_ok.start()
        self.addCleanup(files_ok.stop)

    def save(self, d):
        os.makedirs(E.HOME, exist_ok=True)
        with open(E._ctx_file(), "w") as f:
            json.dump(d, f)

    def test_windows_are_read_as_tokens_or_auto(self):
        self.assertEqual([E.parse_ctx(v) for v in ("auto", "32k", "65536", "64K", "1,048", "1000", "lots", "")],
                         ["auto", 32768, 65536, 65536, None, None, None, None])

    def test_the_choice_is_per_gpu_then_every_gpu_then_auto_and_the_environment_wins(self):
        self.assertEqual(E.ctx_choice("RX 7700S"), "auto")
        self.save({"*": 32768, "RX 7700S": "64k"})
        self.assertEqual((E.ctx_choice("RX 7700S"), E.ctx_choice("RTX 3060")), (65536, 32768))
        with mock.patch.dict(os.environ, {"GNOC_ENGINE_CTX": "auto"}):
            self.assertEqual(E.ctx_choice("RX 7700S"), "auto")

    def runner(self, **kw):
        r = E.Runner({"name": "m", "model": "sha256-x"}, kw.pop("ctx", 16384), kw.pop("embed", False),
                     auto=kw.pop("auto", False))
        r.port = 5
        return r

    def test_auto_starts_llama_server_with_its_fit_and_a_fixed_window_does_not(self):
        with mock.patch.object(E, "server_supports", lambda exe, flag: True), mock.patch.object(E, "SPEC", "ngram-mod"):
            a = self.runner(auto=True)._command("/x/llama-server")
            f = self.runner(ctx=32768)._command("/x/llama-server")
            e = self.runner(embed=True)._command("/x/llama-server")
        self.assertEqual(a[a.index("-c") + 1], "0")
        self.assertEqual((a[a.index("--fit-target") + 1], a[a.index("--fit-ctx") + 1]),
                         (str(E.FIT_MARGIN), str(E.AUTO_MIN)))
        self.assertEqual(f[f.index("-c") + 1], "32768")
        self.assertNotIn("--fit-ctx", f)
        self.assertEqual(a[a.index("--spec-type") + 1], "ngram-mod")
        self.assertNotIn("--spec-type", e, "an embedding runner generates nothing to draft")

    def test_no_speculation_flag_on_a_build_that_does_not_know_it_or_when_switched_off(self):
        with mock.patch.object(E, "server_supports", lambda exe, flag: flag != "--spec-type"):
            self.assertNotIn("--spec-type", self.runner()._command("/x/llama-server"))
        with mock.patch.object(E, "server_supports", lambda exe, flag: True), mock.patch.object(E, "SPEC", "none"):
            self.assertNotIn("--spec-type", self.runner()._command("/x/llama-server"))

    def test_a_bigger_window_serves_a_smaller_request_without_a_reload(self):
        r = types.SimpleNamespace(ctx=61696, digest="d", embed=False)
        man = {"digest": "d"}
        self.assertTrue(E.Pool._serves(r, man, 16384, False))
        self.assertTrue(E.Pool._serves(r, man, 0, False))
        self.assertFalse(E.Pool._serves(r, man, 65536, False))

    def load(self, man, want=0, trained=262144, fit=True, got=61696):
        made = []

        def start(r):
            made.append((r.ctx, r.auto))
            if r.auto:
                r.ctx = got
            return r
        with mock.patch.object(E.Runner, "start", start), mock.patch.object(E, "can_fit_ctx", lambda: fit), \
                mock.patch.object(E, "gpu_name", lambda: "RX 7700S"):
            r = E.Pool._load(man, want, trained, False)
        return r, made

    def test_auto_is_the_default_and_learns_the_window_it_got(self):
        r, made = self.load({"name": "m", "model": "x"}, want=16384)
        self.assertEqual((made, r.ctx), ([(E.AUTO_MIN, True)], 61696), "auto starts at no less than AUTO_MIN")
        self.assertEqual(E.AUTO_MIN, 32768, "the 32k default (the user, 2026-12-10)")

    def test_a_request_bigger_than_the_gpu_holds_gets_its_window_as_ollama_would(self):
        r, made = self.load({"name": "m", "model": "x"}, want=100000)
        self.assertEqual(made, [(100000, True), (100000, False)])

    def test_the_models_own_num_ctx_or_the_saved_choice_is_fixed_and_the_cpu_gets_the_default(self):
        _r, made = self.load({"name": "m", "model": "x", "params": {"num_ctx": 8192}}, want=4096)
        self.assertEqual(made, [(8192, False)])
        self.save({"RX 7700S": 32768})
        _r, made = self.load({"name": "m", "model": "x"})
        self.assertEqual(made, [(32768, False)])
        os.remove(E._ctx_file())
        _r, made = self.load({"name": "m", "model": "x"}, fit=False)
        self.assertEqual(made, [(E.DEFAULT_CTX, False)])
        _r, made = self.load({"name": "m", "model": "x"}, trained=8192, fit=False)
        self.assertEqual(made, [(8192, False)], "never past what the model was trained for")

    def test_the_command_saves_the_window_for_this_gpu_or_all(self):
        out = io.StringIO()
        with mock.patch.object(E, "gpu_name", lambda: "RX 7700S"), mock.patch.object(E, "who", lambda *a: ""), \
                contextlib.redirect_stdout(out):
            self.assertEqual(E.main(["context", "48k"]), 0)
            self.assertEqual(E.main(["context", "auto", "--gpu", "all"]), 0)
            self.assertEqual(E.main(["context", "huge"]), 2)
            self.assertEqual(E.main(["context"]), 0)
        self.assertEqual(E.ctx_settings(), {"RX 7700S": 49152, "*": "auto"})
        self.assertIn("RX 7700S", out.getvalue())
        self.assertIn("49,152 tokens", out.getvalue())


@unittest.skipIf(os.name == "nt", "the stand-in llama-server is a #! script")
class TheAnswerSaysItsWindow20261125(ApiCase):
    def test_the_last_chunk_carries_the_window_the_model_is_loaded_with(self):
        _st, rows = self.chat()
        self.assertEqual(rows[-1]["context_length"], 8192)
        _st, rows = self.chat(options={"num_ctx": 4096})      # a smaller ask is served by the loaded window
        self.assertEqual(rows[-1]["context_length"], 8192)
        self.assertEqual(len({tuple(s["argv"]) for s in self.sent()}), 1)


class NoTerminalWindowsOnWindows20261201(unittest.TestCase):
    """Reported 2026-12-01: "something keeps popping up the terminal". The engine was started under pythonw (no
    console), so each nvidia-smi / llama-server it ran flashed a terminal window of its own."""

    def test_the_server_runs_under_python_not_pythonw(self):
        with tempfile.TemporaryDirectory() as d:
            pyw, py = os.path.join(d, "pythonw.exe"), os.path.join(d, "python.exe")
            for f in (pyw, py):
                open(f, "w").close()
            with mock.patch.object(E.os, "name", "nt"), mock.patch.object(E.sys, "executable", pyw):
                self.assertEqual(E._console_python(), py)
            os.remove(py)
            with mock.patch.object(E.os, "name", "nt"), mock.patch.object(E.sys, "executable", pyw):
                self.assertEqual(E._console_python(), pyw)   # nothing better there: still starts
        with mock.patch.object(E.os, "name", "posix"):
            self.assertEqual(E._console_python(), sys.executable)

    def test_started_with_a_hidden_console_not_detached(self):
        with mock.patch.object(E, "who", return_value=""), mock.patch.object(E, "server_path", return_value="x"), \
                mock.patch.object(E.os, "name", "nt"), mock.patch.object(E.subprocess, "Popen") as popen, \
                tempfile.TemporaryDirectory() as d, mock.patch.object(E, "HOME", d), \
                mock.patch.object(E, "LOG", os.path.join(d, "log")):
            E.start(wait=0)
        flags = popen.call_args.kwargs["creationflags"]
        self.assertTrue(flags & 0x08000000)          # CREATE_NO_WINDOW: a console its children share, hidden
        self.assertFalse(flags & 0x00000008)         # never DETACHED_PROCESS: its children would each get a window


class NotAModel20261210(Store):
    """A repo's LoRA adapter was offered, downloaded and failed to load as a model (2026-12-10)."""
    TREE = [{"type": "file", "path": "m-Q4_K_M.gguf", "size": 10, "lfs": {"oid": "a" * 64}},
            {"type": "file", "path": "m-Uncensored-LoRA.gguf", "size": 4, "lfs": {"oid": "b" * 64}},
            {"type": "file", "path": "m-dflash-Q8_0.gguf", "size": 2, "lfs": {"oid": "c" * 64}},
            {"type": "file", "path": "mmproj-F16.gguf", "size": 3, "lfs": {"oid": "d" * 64}}]

    def pull(self, spec, tree=None, body=None):
        got = []

        def fetch(url, dest, size=0, sha256=None, progress=None, label=""):
            got.append(url.rsplit("/", 1)[-1])
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with open(dest, "wb") as f:
                f.write(body or gguf_bytes())
            return sha256
        with mock.patch.object(E, "_json", return_value=tree or self.TREE), mock.patch.object(E, "fetch", fetch):
            return E.pull(spec), got

    def test_helper_files_are_known_by_name(self):
        for name, kind in (("x-LoRA.gguf", "adapter"), ("lora_adapter-f16.gguf", "adapter"),
                           ("mmproj-model-f16.gguf", "projector"), ("Qwen4-dflash.gguf", "drafter"),
                           ("m-draft-Q8_0.gguf", "drafter"), ("m.imatrix.gguf", "imatrix")):
            self.assertEqual(E.helper_kind_by_name(name), kind, name)
        for name in ("Qwen3-8B-Q4_K_M.gguf", "GLM-4.7-Flash-Q4_K_M.gguf", "Huihui-MTP-Q4_K.gguf", "Floral-Q4.gguf"):
            self.assertIsNone(E.helper_kind_by_name(name), name)

    def test_the_header_says_what_a_file_is(self):
        self.assertEqual(E.gguf_kind(E.gguf_meta(self.gguf(gtype="adapter"))), "adapter")
        self.assertEqual(E.gguf_kind({"adapter.type": "lora"}), "adapter")
        self.assertEqual(E.gguf_kind({"general.architecture": "clip"}), "projector")
        self.assertEqual(E.gguf_kind(E.gguf_meta(self.gguf(gtype="model"))), "model")
        self.assertEqual(E.gguf_kind(E.gguf_meta(self.gguf())), "model")

    def test_helpers_are_not_offered_as_quants(self):
        with mock.patch.object(E, "_json", return_value=self.TREE):
            rows, mm = E.hf_files("o/r")
        self.assertEqual([r[2] for r in rows], ["m-Q4_K_M.gguf"])
        self.assertEqual(mm[0], "mmproj-F16.gguf")

    def test_a_helper_named_by_file_or_quant_is_refused_before_any_download(self):
        for spec in ("https://huggingface.co/o/r/resolve/main/m-Uncensored-LoRA.gguf",
                     "hf.co/o/r:m-Uncensored-LoRA.gguf"):
            with self.assertRaises(E.EngineError) as c:
                self.pull(spec)
            self.assertEqual(c.exception.status, 422)
            self.assertIn("LoRA adapter", str(c.exception))
            self.assertIn("Q4_K_M", str(c.exception))     # names the real model to take instead
        self.assertEqual(E.models(), [])

    def test_a_repo_of_only_helpers_says_to_take_the_base_model(self):
        with self.assertRaises(E.EngineError) as c:
            self.pull("hf.co/o/r", tree=self.TREE[1:3])
        self.assertIn("base model", str(c.exception))

    def test_the_header_peek_stops_a_misnamed_adapter_before_the_download(self):
        with mock.patch.object(E, "remote_kind", lambda url: "adapter"):
            with self.assertRaises(E.EngineError) as c:
                _m, got = self.pull("hf.co/o/r:Q4_K_M")
        self.assertIn("LoRA adapter", str(c.exception))
        self.assertEqual(E.models(), [])

    def test_an_adapter_that_arrives_anyway_is_refused_and_not_kept(self):
        with self.assertRaises(E.EngineError):
            self.pull("hf.co/o/r:Q4_K_M", body=gguf_bytes(gtype="adapter"))
        self.assertEqual(E.models(), [])
        self.assertEqual([f for f in os.listdir(E.BLOBS) if f.startswith("sha256-")], [])

    def test_a_local_adapter_file_is_refused_and_the_original_kept(self):
        p = self.gguf("x.gguf", gtype="adapter")
        with self.assertRaises(E.EngineError) as c:
            E.pull(p)
        self.assertIn("LoRA adapter", str(c.exception))
        self.assertTrue(os.path.exists(p))

    def test_remote_peek_reads_a_cut_off_header(self):
        for body, want in ((gguf_bytes(gtype="adapter", pad=0)[:200], "adapter"), (gguf_bytes(pad=0)[:90], "model"),
                           (b"<html>", "model")):
            with mock.patch.object(E, "_open", return_value=contextlib.nullcontext(io.BytesIO(body))):
                self.assertEqual(REMOTE_KIND("https://huggingface.co/o/r/resolve/main/x.gguf"), want)
        with mock.patch.object(E, "_open", side_effect=urllib.error.URLError("down")):
            self.assertEqual(REMOTE_KIND("https://huggingface.co/o/r/resolve/main/x.gguf"), "model")

    def test_an_adapter_stored_earlier_is_hidden_from_pickers_and_refused_by_name(self):
        E.pull(self.gguf("ok.gguf"), name="good")
        os.makedirs(E.BLOBS, exist_ok=True)
        with open(os.path.join(E.BLOBS, "sha256-" + "f" * 64), "wb") as f:
            f.write(gguf_bytes(gtype="adapter"))
        bad = E._save("old-adapter", os.path.join("blobs", "sha256-" + "f" * 64), source="x")
        bad["info"].pop("kind")                     # an entry saved before the kind was recorded
        E._write_json(E._mpath("old-adapter"), bad)
        E._KIND_CACHE.clear()
        self.assertEqual([r["name"] for r in E.tags()["models"]], ["good:latest"])
        self.assertEqual(sorted(r["name"] for r in E.tags(everything=True)["models"]),
                         ["good:latest", "old-adapter:latest"])
        with self.assertRaises(E.EngineError) as c:
            E.Pool._load(E.get("old-adapter"), 0, 0, False)
        self.assertIn("gnoc engine rm old-adapter:latest", str(c.exception))


FAKE_QUANTIZE = r"""#!/usr/bin/env python3
import json, os, struct, sys
a = sys.argv[1:]
with open(os.environ["FAKE_QLOG"], "a") as f:
    f.write(json.dumps(a) + "\n")
src, dst, typ = [x for x in a if not x.startswith("--")][:3]
ft = {"Q8_0": 7, "Q6_K": 18, "Q5_K_M": 17, "Q4_K_M": 15, "Q3_K_M": 12, "Q2_K": 10}[typ]
def s(x):
    b = x.encode(); return struct.pack("<Q", len(b)) + b
kvs = [("general.architecture", 8, s("qwen3")), ("general.size_label", 8, s("8B")),
       ("general.file_type", 4, struct.pack("<I", ft))]
out = b"GGUF" + struct.pack("<IQQ", 3, 0, len(kvs))
for k, t, v in kvs:
    out += s(k) + struct.pack("<I", t) + v
print("[   1/   2] blk.0.attn_q.weight", flush=True)
print("[   2/   2] output.weight", flush=True)
if os.environ.get("FAKE_QFAIL"):
    print("llama_model_quantize: failed to quantize: unknown model architecture", flush=True); sys.exit(1)
with open(dst, "wb") as f:
    f.write(out + b"x" * json.loads(os.environ["FAKE_QSIZES"])[typ])
"""


@unittest.skipIf(os.name == "nt", "the stand-in llama-server and llama-quantize are #! scripts")
class AnyGguf20261219(ApiCase):
    """The 2026-12-19 report: Muse-Glimmer 1.5 30B, downloaded from Hugging Face, failed every message with 'the
    model engine could not load' on a PC whose llama.cpp ran the model but not its vision projector type. And: a
    GGUF too big for the PC is made smaller with llama-quantize instead of refused."""

    def setUp(self):
        super().setUp()
        fake = os.environ["GNOC_LLAMA_SERVER"]
        with open(fake, "w") as f:   # this llama.cpp cannot read the projector: it exits once the model is loaded
            f.write(FAKE_SERVER.replace("a = sys.argv\n", "a = sys.argv\nif '--mmproj' in a:\n"
                                        "    print('0.18.922.652 E mtmd_init_from_file: error: load_hparams: unknown "
                                        "projector type: muse-glimmer-1.5', flush=True)\n"
                                        "    print('0.18.922.656 E srv    load_model: failed to load multimodal "
                                        "model, \\'' + a[a.index('--mmproj') + 1] + '\\'', flush=True)\n"
                                        "    print('0.18.923.493 E srv  server_run_i: exiting due to model loading "
                                        "error', flush=True)\n    sys.exit(1)\n", 1))
        q = os.path.join(os.path.dirname(fake), "llama-quantize")
        with open(q, "w") as f:
            f.write(FAKE_QUANTIZE)
        os.chmod(q, os.stat(q).st_mode | stat.S_IEXEC)
        self.qlog = os.path.join(self.tmp, "q.log")
        env = mock.patch.dict(os.environ, {"FAKE_QLOG": self.qlog, "FAKE_QSIZES": json.dumps(
            {"Q8_0": 8500, "Q6_K": 6600, "Q5_K_M": 5700, "Q4_K_M": 4900, "Q3_K_M": 4000, "Q2_K": 3400})})
        env.start()
        self.addCleanup(env.stop)
        E._BAD_PROJECTORS.clear()
        self.addCleanup(E._BAD_PROJECTORS.clear)
        E.QUANT_JOBS.clear()
        self.addCleanup(E.QUANT_JOBS.clear)

    def vision_model(self):
        os.makedirs(E.BLOBS, exist_ok=True)
        rel, mm = os.path.join("blobs", "sha256-" + "a" * 64), os.path.join("blobs", "sha256-" + "b" * 64)
        with open(E.blob_path(rel), "wb") as f:
            f.write(gguf_bytes(arch="muse-glimmer"))
        with open(E.blob_path(mm), "wb") as f:
            f.write(gguf_bytes(arch="clip", gtype="mmproj"))
        return E._save("vis", rel, mm, source="hf.co/o/r:Q4_K_M", digest="a" * 64)

    def big_model(self, name="big", file_type=1, pad=16000):
        """A stored model of `pad` bytes and more: F16 by default (file_type 1)."""
        E.pull(self.gguf(f"{name}.gguf", file_type=file_type, pad=pad), name=name)
        return E.need(name)

    # --- a model whose vision projector this llama.cpp cannot read
    def test_the_failure_is_named_from_the_log(self):
        self.assertEqual(E.load_failure("0.1 E mtmd_init_from_file: error: load_hparams: unknown projector type: x\n"
                                        "E srv load_model: failed to load multimodal model, '/b/sha'"), (True, True))
        self.assertEqual(E.load_failure("llama_model_load: error loading model: unknown model architecture: 'zz'"),
                         (True, False))
        self.assertEqual(E.load_failure("ggml_vulkan: Device memory allocation of size 1 failed"), (False, False))

    def test_it_loads_text_only_and_says_why_instead_of_failing_every_message(self):
        self.vision_model()
        st, rows = self.chat(model="vis")
        self.assertEqual(st, 200, rows)
        self.assertEqual("".join(r["message"]["content"] for r in rows), "hello")
        argv = self.sent()[-1]["argv"]
        self.assertNotIn("--mmproj", argv)
        st, rows = self.call("/api/ps")
        self.assertIn("text only", rows[0]["models"][0]["vision_note"])
        # an image cannot be read now: said plainly, not passed on to fail inside llama-server
        st, rows = self.chat(model="vis", messages=[{"role": "user", "content": "what is it", "images": ["AAAA"]}])
        self.assertEqual(st, 400)
        self.assertIn("runs text only", rows[0]["error"])

    def test_the_next_load_skips_the_projector_without_failing_first(self):
        man = self.vision_model()
        r = E.Pool._start(lambda: E.Runner(man, 4096))
        r.stop()
        E._BAD_PROJECTORS.clear()       # a restarted engine reads the mark back from its file
        r2 = E.Runner(man, 4096)
        self.assertTrue(r2.text_only())
        self.assertNotIn("--mmproj", r2._command(os.environ["GNOC_LLAMA_SERVER"]))

    def test_a_new_llama_cpp_build_tries_the_projector_again(self):
        man = self.vision_model()
        E._mark_projector_bad(man["mmproj"], tag="b12608")
        with mock.patch.object(E, "build_info", return_value={"tag": "b13521"}):
            self.assertFalse(E.Runner(man, 4096).text_only())

    def test_the_reason_survives_a_cut_to_160_characters(self):
        man = self.vision_model()
        with mock.patch.object(E, "update_for_new_model", return_value=False), \
                mock.patch.object(E, "_mark_projector_bad"), mock.patch.object(E.Runner, "text_only",
                                                                              return_value=False):
            with self.assertRaises(E.EngineError) as c:
                E.Runner(man, 4096).start()
        text = str(c.exception)
        self.assertIn("unknown projector type: muse-glimmer-1.5", text[:160])
        self.assertNotIn("sha256-", text)
        self.assertNotIn("exiting due to model loading error", text)

    def test_a_model_too_new_fetches_the_newest_llama_cpp_once_and_loads_again(self):
        class R:
            made = []

            def __init__(self, fail):
                self.fail, self.name, self.man, self.no_mmproj = fail, "m", {"name": "m"}, False
                R.made.append(self)

            def start(self):
                if self.fail:
                    raise E.EngineError("llama-server exited while loading m: unknown model architecture", 500)
                return self

            def failure(self):
                return True, False

            def failure_text(self):
                return "unknown model architecture: m"

            def _log_end(self):
                return ""

            def text_only(self):
                return False
        fails = iter([True, False])
        with mock.patch.object(E, "update_for_new_model", return_value=True) as up:
            r = E.Pool._start(lambda: R(next(fails)))
        self.assertIs(r, R.made[-1])
        self.assertEqual(len(R.made), 2)
        up.assert_called_once()

    def test_the_update_is_tried_once_per_build(self):
        with mock.patch.dict(os.environ, {"GNOC_LLAMA_SERVER": ""}), \
                mock.patch.object(E, "build_info", return_value={"tag": "b1"}), \
                mock.patch.object(E, "update", return_value={"changed": True, "tag": "b2", "was": "b1"}) as up, \
                mock.patch.dict(E._UPDATE_TRIED, clear=True):
            self.assertTrue(E.update_for_new_model("m", say=lambda *a: None))
            self.assertFalse(E.update_for_new_model("m", say=lambda *a: None))
        self.assertEqual(up.call_count, 1)
        with mock.patch.dict(os.environ, {"GNOC_ENGINE_AUTO_UPDATE": "0"}):
            self.assertFalse(E.update_for_new_model("m", say=lambda *a: None))

    # --- the GPU holds the model before the projector
    def test_the_projector_goes_to_the_cpu_when_the_model_needs_the_gpu(self):
        man = {"mmproj": "mm", "model": "w", "size": 11_800_000_000,
               "files": {"w": 8_100_000_000, "mm": 3_700_000_000}}
        with mock.patch.object(E, "server_supports", return_value=True):
            self.assertEqual(E.mmproj_offload_args("x", man, 7_800_000_000), ["--no-mmproj-offload"])
            self.assertEqual(E.mmproj_offload_args("x", man, 24_000_000_000), [])     # both fit
            self.assertEqual(E.mmproj_offload_args("x", man, 0), [])                  # GPU unknown
            self.assertEqual(E.mmproj_offload_args("x", dict(man, mmproj=None), 7_800_000_000), [])
        with mock.patch.object(E, "server_supports", return_value=False):
            self.assertEqual(E.mmproj_offload_args("x", man, 7_800_000_000), [])

    # --- a model too big for this computer is made smaller
    def test_the_plan_takes_the_best_quantisation_that_sits_on_the_gpu(self):
        man = {"name": "m", "model": "w", "size": 56e9, "files": {"w": 56e9}, "info": {"quantization_level": "F16"}}
        gib = 1 << 30
        q, est, why = E.plan_quant(man, (16 * gib, 32 * gib))
        self.assertEqual(q, "Q5_K_M")                       # Q6_K (23 GB) is over the 20 GB the GPU runs well
        self.assertLessEqual(est, 16 * gib * 1.25)
        q, est, why = E.plan_quant(man, (0, 24 * gib))      # no GPU: what leaves 40% of the RAM to the rest
        self.assertEqual(q, "Q3_K_M")
        self.assertLessEqual(est, 24 * gib * 0.6)
        q, est, why = E.plan_quant(man, (0, 6 * gib))       # nothing fits: refused with the reason
        self.assertIsNone(q)
        self.assertIn("Q2_K", why)
        self.assertIsNone(E.plan_quant(dict(man, info={}), (0, 64 * gib))[0])  # unknown bits per weight

    def test_a_too_big_download_is_made_smaller_right_away(self):
        rows = []
        with mock.patch.object(E, "too_big", side_effect=lambda n, need, t=None: "x" if need > 10000 else ""):
            E.pull(self.gguf("huge.gguf", file_type=1, pad=16000), name="huge", progress=rows.append)
        man = E.need("huge")
        self.assertIn(man["info"]["quantization_level"], dict(E.QUANT_TARGETS))   # the best that fits here
        self.assertLessEqual(man["size"], 10000)
        self.assertEqual(man["quantized"]["from"], "F16")
        self.assertTrue(any("making a" in str(r.get("status")) for r in rows), rows)
        self.assertTrue(any(r.get("total") for r in rows))            # progress the pull displays can draw
        self.assertEqual(len(os.listdir(E.BLOBS)), 2)                   # base's file (its alias shares it), and this

    def test_a_copy_still_too_big_is_made_again_from_the_original(self):
        orig = self.big_model()
        E.create("alias", "big")
        # the estimate said Q5_K_M fits; it came out bigger: Q4_K_M is made from the F16 file, not from the Q5_K_M
        with mock.patch.object(E, "too_big", side_effect=lambda n, need, t=None: "x" if need > 5200 else ""), \
                mock.patch.object(E, "plan_quant", return_value=("Q5_K_M", 5000, "")):
            man = E.quantize("big")
        runs = [json.loads(ln) for ln in open(self.qlog)]
        self.assertEqual([r[-2] for r in runs], ["Q5_K_M", "Q4_K_M"])
        self.assertEqual({r[-4] for r in runs}, {E.blob_path(orig["model"])})
        self.assertNotIn("--allow-requantize", runs[0])                 # F16 is not a requantisation
        self.assertEqual(man["info"]["quantization_level"], "Q4_K_M")
        self.assertEqual(E.need("alias")["model"], man["model"])         # the alias moved with it
        self.assertFalse(os.path.exists(E.blob_path(orig["model"])))   # the big file is gone
        self.assertEqual([f for f in os.listdir(E.BLOBS) if f.startswith("quant-")], [])

    def test_after_a_download_a_copy_still_too_big_is_made_again_smaller_20261219(self):
        """The automatic paths passed the plan's pick as a fixed target, which kept a copy whatever its size and
        deleted the download (engine QAQC 2026-12-19)."""
        orig = self.big_model()
        with mock.patch.object(E, "too_big", side_effect=lambda n, need, t=None: "x" if need > 5200 else ""), \
                mock.patch.object(E, "plan_quant", return_value=("Q5_K_M", 5000, "")):
            man = E._auto_quant_after_pull(E.need("big"), None)
        runs = [json.loads(ln) for ln in open(self.qlog)]
        self.assertEqual([r[-2] for r in runs], ["Q5_K_M", "Q4_K_M"])
        self.assertEqual({r[-4] for r in runs}, {E.blob_path(orig["model"])})    # both from the original
        self.assertEqual(man["info"]["quantization_level"], "Q4_K_M")

    def test_in_the_background_a_copy_still_too_big_is_made_again_smaller_20261219(self):
        self.big_model()
        with mock.patch.object(E, "too_big", side_effect=lambda n, need, t=None: "x" if need > 5200 else ""), \
                mock.patch.object(E, "plan_quant", return_value=("Q5_K_M", 5000, "")):
            job = E.quantize_in_background("big", "Q5_K_M", 5000)
            for _ in range(200):
                if job.get("finished"):
                    break
                time.sleep(0.05)
        self.assertEqual((job["error"], job["target"]), ("", "Q4_K_M"))
        self.assertEqual(E.need("big")["info"]["quantization_level"], "Q4_K_M")

    def test_a_gpu_whose_memory_nothing_reads_is_never_too_big_and_nothing_is_made_smaller_20261219(self):
        """A Windows PC with an AMD card read as 0 GB of GPU memory: a model bigger than the RAM alone was made
        smaller after its download, and the download deleted, though GPU and RAM together held it."""
        man = self.big_model()
        with mock.patch.object(E, "memory_totals", return_value=(0, 8000)), \
                mock.patch.object(E, "gpu_memory_known", return_value=False):
            self.assertEqual(E.too_big("big", 16000), "")
            self.assertIs(E._auto_quant_after_pull(man, None), man)
        with mock.patch.object(E, "memory_totals", return_value=(0, 8000)), \
                mock.patch.object(E, "gpu_memory_known", return_value=True):     # no GPU at all: RAM is the limit
            self.assertIn(E.TOO_BIG_MARK, E.too_big("big", 16000))
        self.assertFalse(os.path.exists(self.qlog))

    def test_nothing_small_enough_keeps_the_original(self):
        orig = self.big_model()
        with mock.patch.object(E, "too_big", return_value="x"), \
                mock.patch.object(E, "plan_quant", return_value=("Q3_K_M", 4000, "")):
            with self.assertRaises(E.EngineError) as c:
                E.quantize("big")
        self.assertIn("even Q2_K", str(c.exception))
        self.assertEqual(E.need("big")["model"], orig["model"])
        self.assertTrue(os.path.exists(E.blob_path(orig["model"])))
        self.assertEqual([f for f in os.listdir(E.BLOBS) if f.startswith("quant-")], [])

    def test_a_quantised_source_is_requantised_and_a_failure_is_said(self):
        self.big_model(file_type=7)   # Q8_0
        E.quantize("big", "Q4_K_M")
        self.assertIn("--allow-requantize", json.loads(open(self.qlog).readline()))
        self.big_model("b2", file_type=7)
        with mock.patch.dict(os.environ, {"FAKE_QFAIL": "1"}):
            with self.assertRaises(E.EngineError) as c:
                E.quantize("b2", "Q4_K_M")
        self.assertIn("unknown model architecture", str(c.exception))
        with self.assertRaises(E.EngineError):
            E.quantize("b2", "Q9")

    def test_a_stop_ends_llama_quantize_and_leaves_nothing_behind(self):
        self.big_model()

        def stop(row):
            if row.get("total"):
                raise E.Cancelled("the caller went away", 499)
        with self.assertRaises(E.Cancelled):
            E.quantize("big", "Q4_K_M", stop)
        self.assertEqual([f for f in os.listdir(E.BLOBS) if f.startswith("quant-")], [])
        self.assertEqual(E.need("big")["info"]["quantization_level"], "F16")

    def test_a_too_big_model_in_the_store_is_made_smaller_in_the_background(self):
        self.big_model()
        with mock.patch.object(E, "too_big", side_effect=lambda n, need, t=None:
                               f"{n} is {E.TOO_BIG_MARK}" if need > 10000 else ""), \
                mock.patch.object(E, "plan_quant", return_value=("Q4_K_M", 4900, "")):
            st, rows = self.chat(model="big")
            self.assertEqual(st, 507)
            self.assertIn(E.TOO_BIG_MARK, rows[0]["error"])               # gnoc chat still answers elsewhere
            self.assertIn("making a smaller copy", rows[0]["error"])
            for _ in range(200):
                if (E.quant_job("big") or {}).get("finished"):
                    break
                time.sleep(0.05)
            self.assertEqual(E.quant_job("big")["error"], "")
            st, rows = self.chat(model="big")
        self.assertEqual(st, 200, rows)
        self.assertEqual(E.need("big")["info"]["quantization_level"], "Q4_K_M")

    def test_the_api_and_the_command(self):
        self.big_model()
        st, rows = self.call("/api/gnoc/quantize", {"model": "big", "quant": "Q6_K", "stream": True})
        self.assertEqual(st, 200, rows)
        self.assertEqual([r["result"]["quant"] for r in rows if r.get("result")], ["Q6_K"])
        self.assertEqual(rows[-1]["status"], "success")
        self.big_model("b3")
        with mock.patch.object(E, "who", return_value="ollama"), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(E.main(["quantize", "b3", "Q3_K_M"]), 0)
        self.assertIn("is now Q3_K_M", out.getvalue())


# THE RUNNER GOES LAST: a unittest.main() above test classes makes python3 test_gnoc_engine.py
# (and gnoc-qaqc.py, which runs each file as a script) collect only the classes defined before it.
class EngramTable20261224(Store):
    """qwen4-35b-a3b-fable-5-coding-distilled failed every message: its GGUF leaves out the table llama.cpp needs."""
    TABLE = b"GGUF engram table"

    def qwen4(self, name="q.gguf", table=False, file_type=19):
        def s(x):
            return struct.pack("<Q", len(x)) + x
        kvs = [(b"general.architecture", 8, s(b"qwen4exp")), (b"general.file_type", 4, struct.pack("<I", file_type)),
               (b"qwen4exp.block_count", 4, struct.pack("<I", 41)),
               (b"tokenizer.ggml.tokens", 9, struct.pack("<IQ", 8, 2) + s(b"a") + s(b"bb")),
               (b"qwen4exp.embedding_length", 4, struct.pack("<I", 2048))]
        tensors = [b"blk.0.x.weight"] + ([E.TABLE_TENSOR] if table else [])
        os.makedirs(E.MODELS, exist_ok=True)     # the paths below are relative to it
        p = os.path.join(self.tmp, name)
        with open(p, "wb") as f:
            f.write(b"GGUF" + struct.pack("<IQQ", 3, len(tensors), len(kvs)))
            for k, t, v in kvs:
                f.write(s(k) + struct.pack("<I", t) + v)
            for n in tensors:
                f.write(s(n) + struct.pack("<IQQIQ", 2, 4, 8, 0, 0))
            f.write(b"\0" * 64)
        return p

    def hub(self):
        """Hugging Face with the table, without the network: (patches, [urls fetched])."""
        sha, got = E.hashlib.sha256(self.TABLE).hexdigest(), []

        def fetch(url, dest, size=0, sha256=None, progress=None, label=""):
            got.append(url)
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with open(dest, "wb") as f:
                f.write(self.TABLE)
            return sha
        tree = [{"path": f"engram/Qwen4-35B-A3B-engram-{q}.gguf_file", "size": len(self.TABLE), "lfs": {"oid": sha}}
                for q in ("IQ4_NL", "Q5_1", "Q8_0")]
        for p in (mock.patch.object(E, "_json", return_value=tree), mock.patch.object(E, "fetch", side_effect=fetch)):
            p.start()
            self.addCleanup(p.stop)
        return got

    def stored_without(self):
        with mock.patch.object(E, "_pull_table", return_value=None):
            return E.pull(self.qwen4(), "fable-oc", {"num_ctx": 32768})

    def test_a_pull_brings_the_table_and_the_runner_passes_it(self):
        got = self.hub()
        man = E.pull(self.qwen4(), "fable")
        self.assertEqual(len(got), 1)
        self.assertIn("engram-IQ4_NL.gguf_file", got[0])
        self.assertEqual(E.health(man), "")
        self.assertEqual(man["size"], os.path.getsize(E.blob_path(man["model"])))   # read from disk, not memory
        with mock.patch.object(E, "server_supports", return_value=True), mock.patch.object(E, "gpu", return_value=("", 0)):
            cmd = E.Runner(man, 4096)._command("llama-server")
        self.assertEqual(cmd[cmd.index("--ple") + 1], E.blob_path(man["ple"]))
        self.assertEqual(E.create("alias", "fable")["ple"], man["ple"])
        E.delete("fable")
        self.assertTrue(os.path.exists(E.blob_path(man["ple"])))     # the alias still uses it
        E.delete("alias")
        self.assertFalse(os.path.exists(E.blob_path(man["ple"])))

    def test_a_model_already_stored_without_it_is_offered_a_repair_that_fetches_only_the_table(self):
        man = self.stored_without()
        with self.assertRaises(E.EngineError) as c:
            E.Pool._load(man, 0, 0, False)
        self.assertEqual(c.exception.status, 410)
        for words in (E.BROKEN_MARK, "engram table, a separate 11.5 GB file", "Download what is missing"):
            self.assertIn(words, str(c.exception))
        got = self.hub()
        res = E.repair("fable-oc")
        self.assertEqual((res["repaired"], res["erased"], len(got)), (True, 0, 1))
        now = E.need("fable-oc")
        self.assertEqual((E.health(now), now["model"], now["params"]), ("", man["model"], {"num_ctx": 32768}))

    def test_only_a_model_that_lacks_it_is_asked_for_it(self):
        self.assertIsNotNone(E.missing_table(os.path.relpath(self.qwen4(), E.MODELS)))
        self.assertIsNone(E._pull_table(os.path.relpath(self.qwen4("t.gguf", table=True), E.MODELS), None))
        self.assertIsNone(E._pull_table(os.path.relpath(self.gguf(), E.MODELS), None))
        with mock.patch.object(E, "gguf_meta") as meta:
            self.assertIsNone(E.missing_table("x", "qwen3"))
        meta.assert_not_called()

    def test_finer_weights_get_the_finer_table(self):
        for ft, q in ((19, "IQ4_NL"), (15, "IQ4_NL"), (17, "Q5_1"), (18, "Q8_0"), (7, "Q8_0")):
            rel = os.path.relpath(self.qwen4(f"{ft}.gguf", file_type=ft), E.MODELS)
            self.assertIn(f"engram-{q}.", E.missing_table(rel)[1])

    def test_a_table_is_not_offered_as_a_model(self):
        self.assertEqual(E.helper_kind_by_name("Qwen4-35B-A3B-PLE-Q8_0.gguf"), "table")
        self.assertIsNone(E.helper_kind_by_name("Simple-Maple-8B-Q4_K_M.gguf"))

    def test_the_error_says_why_the_load_failed(self):
        r = E.Runner(self.stored_without(), 4096)
        os.makedirs(os.path.dirname(r.log), exist_ok=True)
        with open(r.log, "w") as f:      # llama.cpp b13523, 2026-12-24
            f.write("""0.01.152.206 I print_info: rope_finetuned        = unknown
0.01.250.420 E llama_model_load: error loading model: check_tensor_dims: tensor 'per_layer_token_embd.weight' not found
0.01.250.437 E llama_model_load_from_file_impl: failed to load model
0.01.250.448 E cmn  common_init_: failed to load model '/m.gguf'
0.01.250.457 E srv    load_model: failed to load model, '/m.gguf'
0.01.252.223 E srv  server_run_i: exiting due to model loading error
""")
        self.assertIn("tensor 'per_layer_token_embd.weight' not found", r.failure_text()[:160])
        self.assertNotIn("failed to load model", r.failure_text())
        self.assertNotIn("rope_finetuned", r.failure_text())


if __name__ == "__main__":
    unittest.main()


LIST_DEVICES = r"""#!/bin/sh
echo "load_backend: loaded Vulkan backend"
echo "Available devices:"
echo "  Vulkan0: AMD Radeon RX 7700S (RADV NAVI33) (8176 MiB, 7443 MiB free)"
echo "  Vulkan1: AMD Radeon 680M (RADV REMBRANDT) (16176 MiB, 16147 MiB free)"
echo "  Vulkan2: NVIDIA GeForce RTX 3060 (12288 MiB, 11000 MiB free)"
echo "  Vulkan3: llvmpipe (LLVM 19.1.7, 256 bits) (31000 MiB, 31000 MiB free)"
"""


def gguf_with(kv):
    """A GGUF header with these u32 (int) and string metadata values."""
    def s(x):
        b = x.encode()
        return struct.pack("<Q", len(b)) + b
    out = b"GGUF" + struct.pack("<IQQ", 3, 0, len(kv))
    for k, v in kv.items():
        out += s(k) + (struct.pack("<I", 8) + s(v) if isinstance(v, str) else struct.pack("<II", 4, v))
    return out


@unittest.skipIf(os.name == "nt", "the stand-in llama-server is a #! script")
class EngineQaqc20261219(ApiCase):
    """The engine QAQC of 2026-12-19: GPU memory on every OS, the KV cache, long embeddings, cut-off downloads, the
    shared engine's key and web pages, images to a text model, and an unload asked for mid-answer."""

    # --- GPU memory from llama.cpp's own device list
    def lister(self, body=LIST_DEVICES):
        p = os.path.join(self.tmp, "list-devices")
        with open(p, "w") as f:
            f.write(body)
        os.chmod(p, 0o755)
        return p

    def test_the_device_list_gives_discrete_gpus_only(self):
        exe = self.lister()
        got = E.gpu_devices(exe)
        self.assertEqual([(d[0], d[2], d[3]) for d in got], [("Vulkan0", 8176, 7443), ("Vulkan2", 12288, 11000)])
        with mock.patch.dict(os.environ, {"GNOC_ENGINE_ARGS": "--device Vulkan0 -ctk q8_0"}):
            self.assertEqual([d[0] for d in E.gpu_devices(exe)], ["Vulkan0"])
        with mock.patch.dict(os.environ, {"GNOC_ENGINE_ARGS": "--device none"}):
            self.assertEqual(E.gpu_devices(exe), [])
        self.assertIsNone(E.gpu_devices(self.lister("#!/bin/sh\nexit 3\n")))     # cannot be told

    def test_integrated_gpus_are_told_from_cards(self):
        for name in ("AMD Radeon 680M (RADV REMBRANDT)", "AMD Radeon(TM) Graphics", "AMD Radeon 8060S Graphics",
                     "Intel(R) UHD Graphics 620", "Intel(R) Iris(R) Xe Graphics", "Intel(R) Arc(TM) Graphics",
                     "Intel(R) Graphics (RPL-P)", "llvmpipe (LLVM 19.1.7, 256 bits)"):
            self.assertTrue(E.integrated_gpu(name), name)
        for name in ("AMD Radeon RX 7700S (RADV NAVI33)", "Intel(R) Arc(TM) A770 Graphics", "Intel(R) Arc(TM) B580 "
                     "Graphics", "NVIDIA GeForce RTX 4090", "AMD Radeon RX 9070 XT", "AMD Radeon Pro W7900"):
            self.assertFalse(E.integrated_gpu(name), name)

    def test_with_no_nvidia_smi_or_amdgpu_files_the_memory_comes_from_the_device_list(self):
        exe = self.lister()
        E._GPU_LISTED.clear()
        self.addCleanup(E._GPU_LISTED.clear)
        with mock.patch.object(E.shutil, "which", return_value=None), \
                mock.patch.object(E.os, "listdir", side_effect=OSError), \
                mock.patch.object(E, "server_path", return_value=exe), mock.patch.object(E.sys, "platform", "win32"):
            self.assertEqual(E.gpu(), ("", (8176 + 12288) << 20))       # the kind stays '': build choices unchanged
            self.assertEqual(E.free_vram_mib(), 7443 + 11000)
            self.assertTrue(E.gpu_memory_known())

    # --- the KV cache
    def test_the_kv_cache_is_sized_from_the_header(self):
        def man(**kv):
            rel = os.path.join("blobs", "sha256-kv")
            with open(E.blob_path(rel), "wb") as f:
                f.write(gguf_with(dict({"general.architecture": "qwen3"}, **{"qwen3." + k: v for k, v in kv.items()})))
            return {"model": rel}
        os.makedirs(E.BLOBS, exist_ok=True)
        q8b = man(block_count=36, **{"attention.head_count": 32, "attention.head_count_kv": 8,
                                     "attention.key_length": 128, "attention.value_length": 128})
        self.assertEqual(E.kv_cache_bytes(q8b, 32768), 36 * 8 * 256 * 2 * 32768)    # 4.5 GiB, as llama.cpp logged
        hybrid = man(block_count=40, full_attention_interval=4, **{"attention.head_count": 16,
                                                                   "attention.head_count_kv": 2,
                                                                   "attention.key_length": 256})
        self.assertEqual(E.kv_cache_bytes(hybrid, 1000), 10 * 2 * 512 * 2 * 1000)
        self.assertEqual(E.kv_cache_bytes({"model": "blobs/none"}, 32768), 0)

    def test_a_model_that_fits_but_not_with_its_cache_gets_the_q8_cache(self):
        """qwen3 8B (5.0 GB) on an RX 7700S with 7.4 GB free: 25 of 37 layers on the GPU at 19 tokens/s with the
        f16 cache, 33 of 37 at 29 with q8_0 (llama.cpp b13521)."""
        G = 1 << 30
        with mock.patch.object(E, "server_supports", return_value=True):
            self.assertEqual(E.overflow_args("x", 5 * G, int(7.4 * G), kv_bytes=int(4.5 * G))[-4:],
                             ["-ctk", "q8_0", "-ctv", "q8_0"])
            self.assertEqual(E.overflow_args("x", 5 * G, int(7.4 * G), kv_bytes=G // 2), [])
            self.assertEqual(E.overflow_args("x", 5 * G, int(7.4 * G), mode="f16", kv_bytes=5 * G), [])

    # --- embeddings longer than one batch
    def test_a_long_embedding_input_is_cut_to_fit_and_truncate_false_says_so(self):
        E.pull(self.gguf("emb.gguf", arch="nomic-bert", template="", pooling=1), name="emb")
        with mock.patch.object(E, "EMBED_BATCH", 600):
            long = " ".join(["word"] * 700)
            st, rows = self.call("/api/embed", {"model": "emb", "input": ["short one", long]})
            self.assertEqual(st, 200, rows)
            argv = self.sent()[-1]["argv"]
            self.assertEqual(argv[argv.index("-ub") + 1], "600")
            sent = self.sent()[-1]["body"]["input"]
            self.assertEqual((sent[0], len(sent[1].split())), ("short one", 592))
            st, rows = self.call("/api/embed", {"model": "emb", "input": long, "truncate": False})
            self.assertEqual(st, 400)
            self.assertIn("in smaller pieces", rows[0]["error"])

    # --- a download cut off before the length the server announced
    def test_a_cut_off_download_from_a_plain_link_is_not_stored(self):
        import http.server
        import socketserver

        class Short(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Length", "4096")
                self.end_headers()
                self.wfile.write(b"GGUF" + b"x" * 596)
                self.close_connection = True

        srv = socketserver.TCPServer(("127.0.0.1", 0), Short)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        dest = os.path.join(self.tmp, "cut.gguf")
        with mock.patch.object(E.time, "sleep"), self.assertRaises(E.EngineError) as c:
            E.fetch(f"http://127.0.0.1:{srv.server_address[1]}/m.gguf", dest)
        self.assertIn("of 4096 bytes", str(c.exception))
        self.assertFalse(os.path.exists(dest))

    # --- the shared engine
    def keyed(self, ip, start_key="", sent=""):
        h = E.Handler.__new__(E.Handler)
        h.server = types.SimpleNamespace(start_key=start_key)
        h.client_address = (ip, 5000)
        h.headers = {"Authorization": f"Bearer {sent}"} if sent else {}
        return h._keyed()

    def test_the_key_it_started_with_stays_required_when_share_json_goes(self):
        self.assertFalse(self.keyed("192.168.1.9", start_key="k1"))
        self.assertTrue(self.keyed("192.168.1.9", start_key="k1", sent="k1"))
        self.assertFalse(self.keyed("192.168.1.9", start_key="k1", sent="k2"))
        self.assertTrue(self.keyed("127.0.0.1", start_key="k1"))
        self.assertTrue(self.keyed("192.168.1.9"))      # never shared: as before

    def test_a_web_page_cannot_send_a_simple_request_that_changes_anything(self):
        page = {"Origin": "http://localhost:3000"}
        st, rows = self.call("/api/show", {"model": "base"}, headers=dict(page, **{"Content-Type": "text/plain"}))
        self.assertEqual((st, rows[0]["error"]), (403, "a request from a web page must be application/json"))
        self.assertEqual(self.call("/api/show", {"model": "base"}, headers=page)[0], 200)
        self.assertEqual(self.call("/api/show", {"model": "base"}, headers={"Content-Type": "text/plain"})[0], 200)

    def test_a_bad_content_length_is_refused_not_waited_on(self):
        import socket
        host, port = self.at.rsplit(":", 1)
        with socket.create_connection((host, int(port)), timeout=10) as so:
            so.sendall(b"POST /api/show HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: -1\r\n\r\n")
            self.assertIn(b" 400 ", so.recv(4096).split(b"\r\n")[0] + b" ")

    def test_a_forced_update_obeys_updates_off(self):
        with mock.patch.dict(os.environ, {"GNOC_NO_UPDATE_CHECK": "1"}):
            st, rows = self.call("/api/gnoc/update", {})
        self.assertEqual(st, 403)
        self.assertIn("updates are off", rows[0]["error"])

    def test_the_cli_dials_this_computer_for_an_engine_on_every_address(self):
        self.assertEqual(E._dial("0.0.0.0:11434"), "127.0.0.1:11434")
        self.assertEqual(E._dial("[::]:11434"), "127.0.0.1:11434")
        self.assertEqual(E._dial("192.168.1.5:11434"), "192.168.1.5:11434")

    # --- an unload asked for while the model answers
    def test_an_unload_during_an_answer_happens_when_it_ends(self):
        r = E.POOL.take("base")
        E.POOL.unload("base")
        self.assertTrue(r.alive())                          # in use: not cut off
        E.POOL.give(r)                                      # keep_alive defaults to 5 minutes: the unload still wins
        self.assertEqual(E.POOL.ps(), [])
        E.POOL.settle()
        self.assertFalse(r.alive())


@unittest.skipIf(os.name == "nt", "the stand-in llama-server is a #! script")
class EngineGapsClosed20261219(ApiCase):
    """The rest of the engine QAQC of 2026-12-19: downloads, the quantizer, llama.cpp builds, the API's missing
    Ollama fields, and the server and command line."""

    # --- downloads and the store
    def test_mxfp4_and_ternary_quants_are_read_from_names_and_headers(self):
        for name, q in (("gpt-oss-20b-MXFP4.gguf", "MXFP4"), ("m-MXFP4_MOE-00001-of-00002.gguf", "MXFP4_MOE"),
                        ("bitnet-TQ2_0.gguf", "TQ2_0"), ("x-TQ1_0.gguf", "TQ1_0")):
            self.assertEqual(E.QUANT_RE.search(name).group(1).upper(), q)
        self.assertEqual((E._FILE_TYPES[36], E._FILE_TYPES[37], E._FILE_TYPES[38]), ("TQ1_0", "TQ2_0", "MXFP4_MOE"))

    def test_an_8x7b_size_label_counts_every_expert(self):
        man = {"info": {"parameter_size": "8x7B"}, "files": {}}
        with mock.patch.object(E, "_weights_bytes", return_value=int(28e9)):
            self.assertAlmostEqual(E._source_bpw(man), 28e9 * 8 / 56e9)

    def test_a_hugging_face_file_link_is_a_source_that_can_be_pulled_again(self):
        self.assertEqual(E.parse_hf("hf.co/o/r/sub/m-Q4_K_M.gguf"), ("o/r", None, "sub/m-Q4_K_M.gguf"))
        self.assertEqual(E.hf_revision("https://huggingface.co/o/r/resolve/v1.2/m.gguf"), "v1.2")
        self.assertEqual(E.hf_revision("hf.co/o/r:Q4_K_M"), "main")
        rows = [("Q4_K_M", 10, "m-Q4_K_M.gguf", "a" * 64, ["m-Q4_K_M.gguf"])]
        seen = {}

        def files(repo, helpers=None, rev="main"):
            seen["rev"] = rev
            return rows, None

        def blob(url, size, sha, progress, label, key=None):
            seen["url"] = url
            return "blobs/sha256-" + "a" * 64, "a" * 64
        with mock.patch.object(E, "hf_files", files), mock.patch.object(E, "_fetch_blob", blob):
            got = E._pull_hf("https://huggingface.co/o/r/resolve/v1.2/m-Q4_K_M.gguf", None)
        self.assertEqual(seen["rev"], "v1.2")
        self.assertIn("/resolve/v1.2/", seen["url"])
        self.assertEqual(E.parse_hf(got.source)[0::2], ("o/r", "m-Q4_K_M.gguf"))     # repair can read it back
        self.assertEqual(E.hf_revision(got.source), "v1.2")
        with mock.patch.object(E, "hf_files", files), mock.patch.object(E, "_fetch_blob", blob):
            got = E._pull_hf("hf.co/o/r/m-Q4_K_M.gguf", None)
        self.assertEqual(got.source, "hf.co/o/r/m-Q4_K_M.gguf")       # the name it always had
        self.assertEqual(E.parse_hf(got.source), ("o/r", None, "m-Q4_K_M.gguf"))

    def test_a_listing_in_pages_is_read_to_its_end(self):
        pages = {"https://h/api?x=1": ([{"path": "a"}], '<https://h/api?cursor=2>; rel="next"'),
                 "https://h/api?cursor=2": ([{"path": "b"}], "")}

        class R(io.BytesIO):
            def __init__(self, url):
                body, link = pages[url]
                super().__init__(json.dumps(body).encode())
                self.headers = {"Link": link}
        with mock.patch.object(E, "_open", lambda url, extra=None, timeout=30: R(url)):
            self.assertEqual(E._json("https://h/api?x=1", pages=True), [{"path": "a"}, {"path": "b"}])

    def test_a_full_disk_stops_the_download_at_once(self):
        calls = []

        def full(*a, **k):
            calls.append(1)
            raise OSError(errno.ENOSPC, "No space left on device")
        with mock.patch.object(E, "_open", full), mock.patch.object(E.time, "sleep"):
            with self.assertRaises(E.EngineError) as e:
                E.fetch("https://x/m.gguf", os.path.join(self.tmp, "d", "m.gguf"))
        self.assertEqual((e.exception.status, len(calls)), (507, 1))
        self.assertIn("disk is full", str(e.exception))

    def test_a_busy_server_is_asked_again_after_the_time_it_names(self):
        data = b"GGUF" + b"x" * 60
        tries, waits = [], []

        class R(io.BytesIO):
            status = 200
            headers = {"Content-Length": str(len(data))}

        def opener(url, extra=None, timeout=60):
            tries.append(1)
            if len(tries) == 1:
                raise urllib.error.HTTPError(url, 429, "busy", {"Retry-After": "7"}, io.BytesIO(b""))
            return R(data)
        with mock.patch.object(E, "_open", opener), mock.patch.object(E.time, "sleep", waits.append):
            E.fetch("https://x/m.gguf", os.path.join(self.tmp, "d", "m.gguf"))
        self.assertEqual((len(tries), waits[0]), (2, 7.0))

    def test_a_second_file_with_the_same_name_gets_a_name_of_its_own(self):
        a, b = os.path.join(self.tmp, "a"), os.path.join(self.tmp, "b")
        os.makedirs(a)
        os.makedirs(b)
        for d in (a, b):
            with open(os.path.join(d, "model.gguf"), "wb") as f:
                f.write(gguf_bytes())
        first = E.pull(os.path.join(a, "model.gguf"))
        second = E.pull(os.path.join(b, "model.gguf"))
        self.assertEqual((first["name"], second["name"]), ("model", "model-2"))
        self.assertEqual(E.pull(os.path.join(a, "model.gguf"))["name"], "model")   # the same file again
        with mock.patch.object(E, "_default_name", return_value="qwen3:8b"):
            E.pull(os.path.join(a, "model.gguf"))
            self.assertEqual(E.pull(os.path.join(b, "model.gguf"))["name"], "qwen3-2:8b")

    def test_a_split_set_with_a_part_missing_is_refused(self):
        d = os.path.join(self.tmp, "split")
        os.makedirs(d)
        with open(os.path.join(d, "m-00001-of-00003.gguf"), "wb") as f:
            f.write(gguf_bytes())
        with open(os.path.join(d, "m-00003-of-00003.gguf"), "wb") as f:
            f.write(b"x")
        with self.assertRaises(E.EngineError) as e:
            E.pull(os.path.join(d, "m-00001-of-00003.gguf"))
        self.assertEqual(e.exception.status, 400)
        self.assertIn("m-00002-of-00003.gguf", str(e.exception))

    def test_a_community_name_hugging_face_does_not_have_comes_from_the_ollama_registry(self):
        def hf(src, progress):
            raise E.EngineError("huggingface.co answered 404 for /api/models/huihui_ai/x", 404)
        got = E.Pulled("huihui_ai/x:7b", "blobs/sha256-" + "b" * 64, None, {}, "b" * 64)
        with mock.patch.object(E, "_pull_hf", hf), mock.patch.object(E, "_pull_registry", return_value=got) as reg:
            self.assertIs(E._pull_source("huihui_ai/x:7b", None, True), got)
        reg.assert_called_once()

    def test_a_manifest_write_waits_out_a_moment_of_windows_locking(self):
        real = os.replace
        n = []

        def flaky(a, b):
            n.append(1)
            if len(n) == 1:
                raise PermissionError("in use")
            return real(a, b)
        with mock.patch.object(E.os, "replace", flaky), mock.patch.object(E.time, "sleep"):
            E._write_json(os.path.join(self.tmp, "w", "x.json"), {"a": 1})
        with open(os.path.join(self.tmp, "w", "x.json")) as f:
            self.assertEqual(json.load(f), {"a": 1})

    def test_a_pull_asked_from_another_computer_cannot_reach_this_one(self):
        with self.assertRaises(E.EngineError) as e:
            E.pull("http://127.0.0.1:9/m.gguf", local_ok=False)
        self.assertEqual(e.exception.status, 403)
        self.assertFalse(getattr(E._NET, "public_only", False))     # the guard ends with the pull

    # --- the quantizer
    def test_one_copy_at_a_time_per_model_and_a_cancel_with_nothing_running(self):
        man = E.need("base")
        E._QUANT_BUSY.add(man["model"])
        self.addCleanup(E._QUANT_BUSY.discard, man["model"])
        with self.assertRaises(E.EngineError) as e:
            E.quantize("base", "Q4_K_M")
        self.assertEqual(e.exception.status, 409)
        E._QUANT_BUSY.discard(man["model"])
        self.assertFalse(E.cancel_quantize("base"))

    def test_background_copies_wait_their_turn_and_then_run(self):
        ran, gate = [], threading.Event()

        def q(name, target, progress):
            ran.append(name)
            if len(ran) == 1:
                gate.wait(5)
            return {"quantized": {"to": "Q4_K_M"}}
        self.addCleanup(E.QUANT_JOBS.clear)
        self.addCleanup(E._QUANT_QUEUE.clear)
        with mock.patch.object(E, "quantize", q):
            first = E.quantize_in_background("base", "Q4_K_M", 1)
            second = E.quantize_in_background("other", "Q4_K_M", 1)
            self.assertTrue(second.get("queued"))
            self.assertTrue(any(j.get("queued") for j in E.ps().get("quantizing") or []))
            gate.set()
            for _ in range(100):
                if len(ran) == 2 and E.QUANT_JOBS.get("other", {}).get("finished"):
                    break
                time.sleep(0.05)
        self.assertEqual(ran, ["base", "other"])
        self.assertFalse(first.get("queued"))

    def test_a_failed_background_copy_is_tried_again_later(self):
        self.addCleanup(E.QUANT_JOBS.clear)
        E.QUANT_JOBS["base"] = {"name": "base", "target": "Q4_K_M", "error": "disk full",
                                       "finished": time.time() - E.QUANT_RETRY_S - 1, "done": 0, "total": 0}
        with mock.patch.object(E, "AUTO_QUANT", True), mock.patch.object(E, "quantizer_path", return_value="q"), \
                mock.patch.object(E, "plan_quant", return_value=("Q4_K_M", 1 << 30, "")), \
                mock.patch.object(E, "quantize_in_background", return_value={"name": "base"}) as bg:
            E.auto_quant_note(E.need("base"))
        bg.assert_called_once()

    def test_half_made_copies_an_old_engine_left_are_swept(self):
        os.makedirs(E.BLOBS, exist_ok=True)
        old, new = os.path.join(E.BLOBS, "quant-aa.gguf.part"), os.path.join(E.BLOBS, "quant-bb.gguf.part")
        for p in (old, new):
            open(p, "w").close()
        os.utime(old, (time.time() - 3600, time.time() - 3600))
        E.sweep_quant_parts()
        self.assertEqual((os.path.exists(old), os.path.exists(new)), (False, True))

    def test_a_file_windows_would_not_delete_is_not_said_to_be_freed(self):
        rel = "blobs/sha256-" + "c" * 64
        os.makedirs(E.BLOBS, exist_ok=True)
        with open(E.blob_path(rel), "wb") as f:
            f.write(b"x" * 100)
        with mock.patch.object(E.os, "remove"):
            self.assertEqual(E._drop_unused([rel]), 0)

    # --- llama.cpp builds
    def test_short_variant_names_are_real_build_names(self):
        with mock.patch("platform.machine", return_value="x86_64"), mock.patch.object(E.os, "name", "posix"), \
                mock.patch.object(E.sys, "platform", "linux"):
            self.assertEqual((E._variant_alias("cpu"), E._variant_alias("vulkan")), ("ubuntu-x64", "ubuntu-vulkan-x64"))
        with mock.patch("platform.machine", return_value="AMD64"), mock.patch.object(E.os, "name", "nt"), \
                mock.patch.object(E.sys, "platform", "win32"):
            self.assertEqual((E._variant_alias("rocm"), E._variant_alias("cpu")), ("win-rocm-10.0-x64", "win-cpu-x64"))

    def test_an_older_nvidia_card_on_windows_gets_a_build_it_can_run(self):
        def pick(cc, drv, machine="AMD64", osname="nt"):
            with mock.patch.object(E, "gpu", return_value=("nvidia", 8 << 30)), \
                    mock.patch.object(E, "_nvidia_caps", return_value=(cc, drv)), \
                    mock.patch("platform.machine", return_value=machine), mock.patch.object(E.os, "name", osname), \
                    mock.patch.object(E.sys, "platform", "win32" if osname == "nt" else "linux"), \
                    mock.patch.object(E, "on_android", return_value=False):
                return E.pick_variant()
        self.assertEqual(pick(8.9, 581), E.WIN_CUDA_VARIANT)
        self.assertEqual(pick(6.1, 560), "win-cuda-12.4-x64")
        self.assertEqual(pick(3.5, 470), "win-vulkan-x64")
        self.assertEqual(pick(None, None), E.WIN_CUDA_VARIANT)
        self.assertEqual(pick(9.0, 580, "aarch64", "posix"), "ubuntu-cuda-13.5-arm64")

    def test_a_build_that_does_not_start_never_replaces_the_one_in_use(self):
        rel = {"tag_name": "b2", "assets": [{"name": "llama-b2-bin-ubuntu-x64.tar.gz", "browser_download_url": "u",
                                             "size": 1}]}

        def fetch(url, arc, size, sha, progress, label):
            os.makedirs(os.path.dirname(arc), exist_ok=True)
            open(arc, "w").close()

        def unpack(arc, dest, label):
            os.makedirs(dest, exist_ok=True)
            open(os.path.join(dest, "llama-server"), "w").close()
        E._write_json(os.path.join(E.HOME, "current.json"), {"server": "/old/llama-server", "tag": "b1"})
        with mock.patch.object(E, "_releases", return_value=[rel]), mock.patch.object(E, "fetch", side_effect=fetch), \
                mock.patch.object(E, "_unpack", side_effect=unpack), mock.patch.object(E, "_exe",
                                                                                     return_value="llama-server"), \
                mock.patch.object(E, "_runs", lambda exe, why=False: "libvulkan.so.1: cannot open" if why else False):
            with self.assertRaises(E.EngineError) as e:
                E.install("ubuntu-x64")
        self.assertIn("does not start", str(e.exception))
        self.assertEqual(E.build_info()["tag"], "b1")
        self.assertFalse(any(d.endswith(".new") for d in os.listdir(os.path.join(E.HOME, "llama.cpp"))))

    def test_an_intel_mac_is_told_where_to_get_llama_cpp(self):
        with mock.patch.object(E, "_releases", return_value=[{"tag_name": "b2", "assets": []}]):
            with self.assertRaises(E.EngineError) as e:
                E.install("macos-x64")
        self.assertIn("brew install llama.cpp", str(e.exception))

    # --- runners and the API
    def test_sampling_options_reach_llama_server_and_num_gpu_reloads_with_it(self):
        self.chat(options={"typical_p": 0.9, "mirostat": 2, "mirostat_tau": 4.0, "num_keep": 5})
        body = self.sent()[-1]["body"]
        self.assertEqual((body["typical_p"], body["mirostat"], body["mirostat_tau"], body["n_keep"]), (0.9, 2, 4.0, 5))
        self.chat(options={"num_gpu": 0, "num_thread": 3})
        argv = self.sent()[-1]["argv"]
        self.assertEqual((argv[argv.index("-ngl") + 1], argv[argv.index("-t") + 1]), ("0", "3"))

    def test_only_the_request_that_loaded_the_model_reports_the_load_time(self):
        _st, rows = self.chat(stream=False)
        _st, again = self.chat(stream=False)
        self.assertEqual(again[0]["load_duration"], 0)
        self.assertGreaterEqual(rows[0]["load_duration"], 0)

    def test_the_models_own_thinking_goes_back_to_it(self):
        self.chat(messages=[{"role": "user", "content": "hi"},
                            {"role": "assistant", "content": "x", "thinking": "I considered y"},
                            {"role": "user", "content": "and?"}])
        self.assertEqual(self.sent()[-1]["body"]["messages"][1]["reasoning_content"], "I considered y")

    def test_logprobs_are_returned_as_ollama_returns_them(self):
        _st, rows = self.chat(stream=False, logprobs=True, top_logprobs=3)
        self.assertEqual(self.sent()[-1]["body"]["top_logprobs"], 3)
        self.assertEqual([(t["token"], t["logprob"]) for t in rows[0]["logprobs"]], [("hel", -0.5), ("lo", -0.5)])

    def test_generate_raw_and_suffix_use_llama_servers_own_endpoints(self):
        _st, rows = self.call("/api/generate", {"model": "base", "prompt": "<raw>", "raw": True, "stream": False})
        sent = self.sent()[-1]
        self.assertEqual((sent["path"], sent["body"]["prompt"]), ("/completion", "<raw>"))
        self.assertEqual((rows[0]["response"], rows[0]["done_reason"]), ("filled", "length"))
        self.assertEqual(rows[0]["context"][-2:], [100, 101])
        _st, rows = self.call("/api/generate", {"model": "base", "prompt": "def f(", "suffix": "):", "stream": False})
        sent = self.sent()[-1]
        self.assertEqual((sent["path"], sent["body"]["input_prefix"], sent["body"]["input_suffix"]),
                         ("/infill", "def f(", "):"))
        self.assertEqual(rows[0]["response"], "filled")

    def test_generate_returns_a_context_and_goes_on_from_one(self):
        _st, rows = self.call("/api/generate", {"model": "base", "prompt": "hi there", "stream": False})
        ctx = rows[0]["context"]
        self.assertTrue(ctx and all(isinstance(t, int) for t in ctx))
        self.call("/api/generate", {"model": "base", "prompt": "more", "context": ctx, "stream": False})
        sent = [x for x in self.sent() if x["path"] == "/completion"][-1]
        self.assertEqual(sent["body"]["prompt"][:len(ctx)], ctx)
        self.assertEqual(sent["body"]["prompt"][-1], "U:more\nA:")    # the template's BOS is not repeated

    def test_a_chunked_request_body_is_read(self):
        c = http.client.HTTPConnection(self.at, timeout=30)
        body = json.dumps({"model": "base", "messages": [{"role": "user", "content": "hi"}], "stream": False}).encode()
        c.putrequest("POST", "/api/chat")
        c.putheader("Content-Type", "application/json")
        c.putheader("Transfer-Encoding", "chunked")
        c.endheaders()
        for part in (body[:10], body[10:]):
            c.send(b"%x\r\n%s\r\n" % (len(part), part))
        c.send(b"0\r\n\r\n")
        r = c.getresponse()
        self.assertEqual((r.status, json.loads(r.read())["message"]["content"]), (200, "hello"))
        c.close()

    def test_version_is_a_plain_version_number(self):
        _st, rows = self.call("/api/version")
        self.assertEqual((rows[0]["version"], rows[0]["engine"]), (E.VERSION, "gnoc"))
        self.assertRegex(rows[0]["version"], r"^\d+\.\d+\.\d+$")

    def test_show_gives_the_template_and_ollamas_parameter_lines(self):
        _st, rows = self.call("/api/show", {"model": "base"})
        self.assertIn("enable_thinking", rows[0]["template"])
        self.assertIn("num_ctx", rows[0]["parameters"])
        self.assertIn("PARAMETER num_ctx 8192", rows[0]["modelfile"])

    def test_v1_answers_name_the_model_not_its_file(self):
        req = urllib.request.Request(f"http://{self.at}/v1/chat/completions", json.dumps(
            {"model": "base", "messages": [{"role": "user", "content": "hi"}]}).encode(),
            {"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=30) as r:
            self.assertEqual(json.loads(r.read())["model"], "base:latest")

    def test_cut_off_tool_arguments_are_closed_in_order(self):
        self.assertEqual(E.repair_json_args('{"a": [1, {"b": 2'), {"a": [1, {"b": 2}]})
        self.assertEqual(E.repair_json_args('{"a": 1,}'), {"a": 1})
        self.assertEqual(E.repair_json_args('{"cmd": "ls -l'), {"cmd": "ls -l"})

    def test_an_unstreamed_answer_stops_when_the_caller_hangs_up(self):
        closed = []

        def chunks():
            try:
                for i in range(1000):
                    yield {"message": {"content": str(i)}}
                    time.sleep(0.002)
            finally:
                closed.append(1)
        h = E.Handler.__new__(E.Handler)
        h._gone = lambda: True
        with self.assertRaises(E.Cancelled):
            list(h._watched(chunks()))
        self.assertEqual(closed, [1])      # llama-server's connection is closed with it

    def test_each_engine_port_has_its_own_runners_and_pid_file(self):
        self.assertTrue(E.runners_dir(11434).endswith(os.sep + "runners"))
        self.assertTrue(E.runners_dir(11435).endswith(os.sep + "runners-11435"))
        self.assertEqual(E.pidfile(11434), E.PIDFILE)
        self.assertTrue(E.pidfile(11435).endswith("engine-11435.pid"))

    def test_with_free_gpu_memory_unknown_the_chat_models_stay(self):
        self.chat()
        with mock.patch.object(E, "free_vram_mib", return_value=None), \
                mock.patch.object(E, "gpu", return_value=("", 0)):
            self.assertEqual(E._free_gpu(2048), (None, False))
        self.assertEqual(len(E.POOL.ps()), 1)

    # --- the server and the command line
    def handler(self, host, bound="0.0.0.0", auth=""):
        h = E.Handler.__new__(E.Handler)
        h.headers = {"Host": host, **({"Authorization": auth} if auth else {})}
        h.server = types.SimpleNamespace(server_address=(bound, 11434), start_key="k1")
        return h

    def test_a_shared_engine_answers_only_to_its_own_names_or_the_key(self):
        self.assertTrue(self.handler("192.168.1.20:11434")._allowed())
        self.assertTrue(self.handler("[fe80::1]:11434")._allowed())
        self.assertTrue(self.handler(socket.gethostname() + ":11434")._allowed())
        self.assertFalse(self.handler("rebind.example.com:11434")._allowed())
        self.assertTrue(self.handler("proxy.example.com", auth="Bearer k1")._allowed())
        self.assertFalse(self.handler("rebind.example.com", bound="127.0.0.1")._allowed())

    def test_one_other_computer_cannot_hold_every_connection(self):
        srv = E._Server(("127.0.0.1", 0), E.Handler)
        self.addCleanup(srv.server_close)
        srv._conns["10.0.0.5"] = srv.PER_HOST
        with mock.patch.object(srv, "shutdown_request") as shut, mock.patch.object(
                E.ThreadingHTTPServer, "process_request") as go:
            srv.process_request(object(), ("10.0.0.5", 5000))
            srv.process_request(object(), ("127.0.0.1", 5000))
        self.assertEqual((shut.call_count, go.call_count), (1, 1))

    def test_stop_says_when_the_engine_was_not_running_and_errors_end_with_a_message(self):
        with mock.patch.object(E, "running", return_value=None):
            self.assertIsNone(E.stop())
        err = io.StringIO()
        with mock.patch.dict(E.COMMANDS, {"x": (lambda r, o: (_ for _ in ()).throw(
                urllib.error.URLError("refused")), False)}), mock.patch.object(E.sys, "stderr", err):
            self.assertEqual(E.main(["x"]), 1)
        self.assertIn("refused", err.getvalue())


class DamagedIsNotTooNew20261219(Store):
    def runner(self, log):
        r = types.SimpleNamespace(name="m", man={"name": "m", "model": "blobs/x"}, text_only=lambda: False)

        def start():
            raise E.EngineError("llama-server exited", 500)
        r.start, r.failure = start, lambda: E.load_failure(log)
        r.failure_text, r._log_end = (lambda: log), (lambda: "")
        return r

    def test_a_missing_tensor_in_a_damaged_file_asks_for_a_repair_not_a_newer_llama_cpp(self):
        log = "llama_model_load: error loading model: missing tensor 'blk.30.attn_q.weight'"
        with mock.patch.object(E, "_problems", return_value=[("", "1 of the 2 parts of its model file are missing")]), \
                mock.patch.object(E, "update_for_new_model") as upd:
            with self.assertRaises(E.EngineError) as e:
                E.Pool._start(lambda: self.runner(log))
        self.assertEqual(e.exception.status, 410)
        self.assertIn("gnoc engine repair m", str(e.exception))
        upd.assert_not_called()

    def test_a_missing_tensor_in_a_whole_file_still_tries_a_newer_llama_cpp(self):
        log = "llama_model_load: error loading model: missing tensor 'blk.0.ssm_a'"
        with mock.patch.object(E, "_problems", return_value=[]), \
                mock.patch.object(E, "update_for_new_model", return_value=False) as upd:
            with self.assertRaises(E.EngineError):
                E.Pool._start(lambda: self.runner(log))
        upd.assert_called_once()
